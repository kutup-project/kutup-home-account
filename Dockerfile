# Builds kutup-home-account and its web UI from source into the same image as the published one
# (ghcr.io/kutup-project/kutup-home-account, made by deploy/release.Dockerfile):
#
#   docker build -t kutup-home-account .
#
# distroless, unprivileged (65532); the configuration is mounted at
# /etc/kutup-home-account/config.toml, the database lives in the volume /var/lib/kutup-home-account
# and the key files in the volume /etc/kutup-home-account/keys (made by `kutup-home-account init`).

FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/ ./
RUN npm install -g pnpm@12 >/dev/null 2>&1 && pnpm install --frozen-lockfile --store-dir /tmp/pnpm-store && pnpm build

FROM rust:1-alpine AS account
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked && cp target/release/kutup-home-account /kutup-home-account

FROM alpine:3 AS dirs
RUN install -d -m 700 -o 65532 -g 65532 /out/var/lib/kutup-home-account /out/keys

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=dirs --chown=65532:65532 --chmod=700 /out/var/lib/kutup-home-account /var/lib/kutup-home-account
COPY --from=dirs --chown=65532:65532 --chmod=700 /out/keys /etc/kutup-home-account/keys
COPY --from=account /kutup-home-account /usr/local/bin/kutup-home-account
COPY --from=web /src/web/dist /usr/local/share/kutup-home-account/web
COPY config.example.toml LICENSE THIRD-PARTY-LICENSES.txt /usr/share/doc/kutup-home-account/
USER 65532:65532
VOLUME /var/lib/kutup-home-account /etc/kutup-home-account/keys
EXPOSE 8098
ENTRYPOINT ["/usr/local/bin/kutup-home-account"]
CMD ["/etc/kutup-home-account/config.toml"]
