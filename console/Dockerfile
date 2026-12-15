# Admin console with the gateway it drives, in one image. Build from the repository root:
#   docker build -f console/Dockerfile -t tokencrumb-console .
# The console runs `tokencrumb serve` itself; both share the version of this repository.
FROM rust:1.89-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates
COPY tools ./tools
COPY vendor/biscuit-auth ./vendor/biscuit-auth
RUN cargo build --release --locked -p tokencrumb-mcp-proxy --bin tokencrumb

FROM python:3.12-slim-bookworm
COPY console/requirements.txt /app/requirements.txt
# Works with a fixed UID (10001) and with the arbitrary UID of group 0 that OpenShift assigns.
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && mkdir /data && chown 10001:0 /data && chmod 2770 /data
COPY --from=build /src/target/release/tokencrumb /usr/local/bin/tokencrumb
COPY LICENSE NOTICE /usr/share/doc/tokencrumb/
COPY vendor/biscuit-auth/LICENSE /usr/share/doc/tokencrumb/biscuit-auth/LICENSE
COPY console/server.py console/keycloak.py console/oidc.py /app/
COPY console/static /app/static
ENV TOKENCRUMB=/usr/local/bin/tokencrumb \
    STATE_DIR=/data \
    CONSOLE_HOST=0.0.0.0 CONSOLE_PORT=8080 \
    GATEWAY_HOST=0.0.0.0 GATEWAY_PORT=9443 \
    PYTHONUNBUFFERED=1
USER 10001
WORKDIR /data
EXPOSE 8080 9443
CMD ["python3", "/app/server.py"]
