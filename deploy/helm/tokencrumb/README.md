# TokenCrumb Helm chart

Installs TokenCrumb on Kubernetes or OpenShift:

- **console**: one Deployment that runs the admin console and its gateway.
  - Administrators sign in with OpenID Connect.
  - The console holds the authority, audit and approver keys on its volume, and generates the gateway policy.
  - Services: `<release>-tokencrumb-console` (8080) and `<release>-tokencrumb-gateway` (9443).
- **exchange** (optional): turns a user's OIDC access token and a DPoP proof into a mandate anchored to their agent key.
  - Its root key is either created on first start on its volume, or taken from a Secret.
  - Service: `<release>-tokencrumb-exchange` (8787).

The gateway accepts the console's own mandates and the exchange's. The exchange key is pinned either from `exchange.rootKey.publicKey` or on first start. Terminate TLS at your ingress controller or OpenShift router: the pods speak plain HTTP inside the cluster.

## Install

```sh
helm install tokencrumb deploy/helm/tokencrumb -n tokencrumb --create-namespace -f my-values.yaml
```

A minimal `my-values.yaml` (the hostnames are placeholders):

```yaml
console:
  publicUrl: https://console.example.com
  gatewayPublicUrl: https://gateway.example.com
  auth:
    oidc:
      issuer: https://idp.example.com/realms/corp
      clientId: tokencrumb-console
      existingSecret: tokencrumb-console-oidc   # key OIDC_CLIENT_SECRET
      adminGroups: [tokencrumb-admins]
      approverGroups: [tokencrumb-approvers]
exchange:
  publicUrl: https://exchange.example.com
  issuers:
    - name: Corporate SSO
      issuer: https://idp.example.com/realms/corp
      audiences: [tokencrumb-exchange]
      role_rights:
        - { role: tokencrumb-users, tool: search, operation: read }
ingress:
  enabled: true
  className: nginx
  console: {host: console.example.com, tlsSecret: tokencrumb-tls}
  gateway: {host: gateway.example.com, tlsSecret: tokencrumb-tls}
  exchange: {host: exchange.example.com, tlsSecret: tokencrumb-tls}
```

Create the client secret first:

```sh
kubectl -n tokencrumb create secret generic tokencrumb-console-oidc --from-literal=OIDC_CLIENT_SECRET=...
```

The identity provider setup (redirect URI, groups claim, agent client and audience) for Keycloak, Authentik and Entra ID is in the [deployment guide](../../../docs/deploy.md#identity-provider).

## OpenShift

- **No privileged SCC is needed.** The pods set `runAsNonRoot`, drop every capability, use the `RuntimeDefault` seccomp profile and a read-only root filesystem.
- **The chart sets no user or group.** With `openshift: auto` (the default), it detects OpenShift and leaves the user, group and `fsGroup` to the `restricted-v2` SCC. The images work under an arbitrary UID with group 0. Elsewhere it sets `fsGroup: 10001` so the volumes are writable.
- **Routes:** `route.enabled: true` creates edge-terminated Routes, with the router's certificate unless the hosts have their own.
- **Network policy:** `networkPolicy.enabled: true` admits only `networkPolicy.ingressFrom` to the console, gateway and exchange ports, plus the console to the exchange. Example for the OpenShift router: `[{namespaceSelector: {matchLabels: {policy-group.network.openshift.io/ingress: ""}}}]`.

## Keys

| Key | Where | Notes |
| --- | --- | --- |
| Console authority, audit, approver | PVC `<release>-tokencrumb-console` | Created on first start. Kept on `helm uninstall` (`helm.sh/resource-policy: keep`). |
| Exchange root key | PVC `<release>-tokencrumb-exchange`, or `exchange.rootKey.existingSecret` (key `seed`) | With a Secret, also set `exchange.rootKey.publicKey`. |
| Pinned exchange public key | console PVC `pinned/exchange.pub`, or `exchange.rootKey.publicKey` | Pinning on first start reads the key from the exchange inside the cluster. If the key later changes, the console refuses to start. |

To provision the exchange key yourself:

```sh
tokencrumb-exchange keygen --out root.key      # prints public_key: ed25519/...
kubectl -n tokencrumb create secret generic tokencrumb-exchange-root --from-file=seed=root.key
helm upgrade ... --set exchange.rootKey.existingSecret=tokencrumb-exchange-root \
  --set exchange.rootKey.publicKey=ed25519/...
```

Back up the PVCs (Velero, or your storage snapshots) or the Secret: losing a key invalidates every mandate it signed. The [deployment guide](../../../docs/deploy.md#back-up-and-restore) explains backup and restore.

## Values

| Value | Default | |
| --- | --- | --- |
| `audience` | gateway public URL | Name of the deployment in every mandate. The exchange adds it to the mandates it issues. |
| `console.image.tag` | chart `appVersion` | Console image, which bundles the gateway of the same version. |
| `console.publicUrl`, `console.gatewayPublicUrl` | placeholders | External URLs. `ALLOWED_HOSTS` is derived from `console.publicUrl`. |
| `console.auth.mode` | `oidc` | `oidc` or `basic` (with `console.auth.basic.existingSecret` holding `CONSOLE_USER` and `CONSOLE_PASSWORD`). `none` is refused. |
| `console.auth.oidc.*` | | `issuer`, `clientId`, `existingSecret` or `clientSecret`, `scopes`, `groupsClaim`, `adminGroups`, `approverGroups`, `sessionTtl`, `caBundle`. See `console/README.md`. |
| `console.extraEnv` | `[]` | Other console variables, such as the Keycloak SSO tab. |
| `exchange.enabled` | `true` | |
| `exchange.image.tag` | `0.2.0` | |
| `exchange.issuers` | placeholder | The exchange's `issuers[]`, as in its README. |
| `exchange.caBundle` | none | ConfigMap with a CA bundle for providers behind a private CA, applied to every issuer. |
| `exchange.requireDpop`, `tokenTtl`, `tokenRateLimit`, `issuersEndpoint` | `true`, `300`, `120`, `summary` | |
| `exchange.rootKey.existingSecret`, `publicKey` | empty | See [Keys](#keys). |
| `*.persistence` | enabled | `size`, `storageClass`, `accessModes`, `existingClaim`. The console's volume is required. |
| `ingress.*` | disabled | One Ingress with three hosts. |
| `route.*` | disabled | OpenShift Routes. |
| `networkPolicy.*` | disabled | Inbound policy, see [OpenShift](#openshift). |
| `openshift` | `auto` | `true` or `false` to force it. |
| `podSecurityContext`, `containerSecurityContext`, `fsGroup` | restricted | |
| `imagePullSecrets` | `[]` | Needed while the images are private. |

Each component runs one replica with the `Recreate` strategy: the console and the exchange keep state on a ReadWriteOnce volume.

## Checks

`ci/check.sh` runs `helm lint --strict`, renders the main variants, validates them with `kubeconform`, and checks the values the chart must refuse. CI runs it on every pull request.
