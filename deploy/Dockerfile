# Kavach pilot image — kavach-api (console embedded) + kavach-batch + kavach-evidence
# + kavach-probe (the healthcheck)
# + kavach-keys (creates the pilot's checkpoint key on first start)
# Build: docker build -f deploy/Dockerfile -t kavach:pilot .
#
# Supply chain: base images are pinned by digest (Dependabot does not track
# Dockerfiles here; bump them deliberately), the builder matches the pinned
# toolchain (rust-toolchain.toml), and the build uses Cargo.lock (--locked).

FROM node:22-bookworm-slim@sha256:43ac6c60b8f89723f746e8a92ce91abd5017e627ce1ddfe4238355d3a30b772c AS console
WORKDIR /build/console
COPY console/package.json console/package-lock.json ./
RUN npm ci
COPY console/ ./
RUN npm run build

FROM rust:1.98.0-bookworm@sha256:82150a52ec202c1b14d7817e14516c392bb7f5cfebd88f1ed531cb37ebd39922 AS builder
WORKDIR /build
COPY . .
COPY --from=console /build/console/dist ./console/dist
RUN cargo build --release --locked -p kavach-api -p kavach-batch -p kavach-evidence-cli -p kavach-keys

FROM debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251 AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home kavach \
    && install -d -o kavach -g kavach -m 0700 /var/lib/kavach/checkpoint-keys
WORKDIR /app
COPY --from=builder /build/target/release/kavach-api /usr/local/bin/
COPY --from=builder /build/target/release/kavach-probe /usr/local/bin/
COPY --from=builder /build/target/release/kavach-batch /usr/local/bin/
COPY --from=builder /build/target/release/kavach-evidence /usr/local/bin/
COPY --from=builder /build/target/release/kavach-keys /usr/local/bin/
COPY packs/ packs/
COPY models/ models/
COPY tools/ tools/
COPY partner/ partner/
COPY schemas/ schemas/
COPY crates/kavach-auth/policies/ crates/kavach-auth/policies/
USER kavach
EXPOSE 8080 50051
# Liveness with kavach-probe (no curl in the image): one unauthenticated GET
# /health on the operator listener, over TLS when KAVACH_TLS_CERT is set
# (verifying the certificate against KAVACH_PROBE_CA, or the system roots),
# plain HTTP otherwise. `/health` requires an authorised principal, so the
# probe expects 401; 200 is accepted too. Any other status, 5xx included, or
# a certificate it cannot verify, marks the container unhealthy. With
# --tls-client-ca, probe from the orchestrator.
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s --retries=3 \
  CMD ["kavach-probe"]
ENTRYPOINT ["kavach-api"]
# Access control is Cedar by default; policy, entities and OIDC settings come
# from the environment (KAVACH_CEDAR_POLICY, KAVACH_CEDAR_ENTITIES,
# KAVACH_OIDC_*). No example principals are baked into the default command.
# kavach-api starts hardened: it also needs TLS (KAVACH_TLS_CERT,
# KAVACH_TLS_KEY), the database and the checkpoint key from the environment,
# and refuses to start (exit 78) until they are set.
CMD ["--listen", "0.0.0.0:8080", "--grpc-listen", "0.0.0.0:50051", "--pack", "packs/finance/v0.yaml", "--model", "models/finance/credit-underwriting-v1.yaml", "--evidence-store", "postgres"]
