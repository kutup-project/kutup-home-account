# Builds kutup-home-account and its web UI from source into the same image as the published one
# (ghcr.io/kutup-project/kutup-home-account, made by deploy/release.Dockerfile):
#
#   docker build -t kutup-home-account .
#
# distroless, unprivileged (65532); the configuration is mounted at
# /etc/kutup-home-account/config.toml, the database lives in the volume /var/lib/kutup-home-account
# and the key files in the volume /etc/kutup-home-account/keys (made by `kutup-home-account init`).
#
# Layers go from what changes least to what changes most: the toolchains (the same in every
# Kutup Home app), the dependencies (built from Cargo.lock and the pnpm lock file alone), then
# the sources. The dist stage is what scripts/build-dist.sh exports for a release, from the
# same layers.

# The toolchains: the same text in every Kutup Home app's Dockerfile, so a build of one app
# leaves layers the others start from.
FROM rust:1-alpine AS chef
RUN apk add --no-cache musl-dev && cargo install cargo-chef --locked --version 0.1.78
WORKDIR /src

FROM node:22-alpine AS pnpm
RUN npm install -g pnpm@12.28.0
WORKDIR /src/web

# What the server is built from (and only that: a change to the web app does not rebuild it).
# A file the code embeds with include_str! belongs here too.
FROM scratch AS rust-src
COPY Cargo.toml Cargo.lock /src/
COPY src /src/src
COPY migrations /src/migrations
COPY config.example.toml THIRD-PARTY-LICENSES.txt /src/
COPY web/public/THIRD-PARTY-LICENSES.txt /src/web/public/

FROM chef AS plan
COPY --from=rust-src /src ./
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS server
COPY --from=plan /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json
COPY --from=rust-src /src ./
RUN cargo build --release --locked && install -D target/release/kutup-home-account /out/kutup-home-account

# The packages are fetched from the lock file alone, so they stay
# cached until it changes.
FROM pnpm AS web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm fetch --store-dir /pnpm-store
COPY web/ ./
RUN pnpm install --offline --frozen-lockfile --store-dir /pnpm-store && pnpm build

# What a release installs (scripts/build-dist.sh exports it): the same server and web app as
# the image.
FROM scratch AS dist
COPY LICENSE README.md THIRD-PARTY-LICENSES.txt config.example.toml deploy/kutup-home-account.service /
COPY --from=web /src/web/dist /web
COPY --from=server /out/kutup-home-account /

FROM alpine:3 AS dirs
RUN install -d -m 700 -o 65532 -g 65532 /out/var/lib/kutup-home-account /out/keys

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=dirs --chown=65532:65532 --chmod=700 /out/var/lib/kutup-home-account /var/lib/kutup-home-account
COPY --from=dirs --chown=65532:65532 --chmod=700 /out/keys /etc/kutup-home-account/keys
COPY --from=web /src/web/dist /usr/local/share/kutup-home-account/web
COPY config.example.toml LICENSE THIRD-PARTY-LICENSES.txt /usr/share/doc/kutup-home-account/
COPY --from=server /out/kutup-home-account /usr/local/bin/kutup-home-account
USER 65532:65532
VOLUME /var/lib/kutup-home-account /etc/kutup-home-account/keys
EXPOSE 8098
ENTRYPOINT ["/usr/local/bin/kutup-home-account"]
CMD ["/etc/kutup-home-account/config.toml"]
