# The published images, made from the files scripts/build-dist.sh left in dist/<arch>/ for each
# architecture (no compiling here, so every platform builds in seconds):
#
#   docker buildx build -f deploy/release.Dockerfile --platform linux/amd64,linux/arm64 .
#
# The same layout as the Dockerfile at the top of the repository, which builds from source:
# distroless, unprivileged (65532), /etc/kutup-home-account/config.toml, the volumes
# /var/lib/kutup-home-account (database) and /etc/kutup-home-account/keys (key files).

FROM --platform=$BUILDPLATFORM alpine:3 AS dirs
RUN install -d -m 700 -o 65532 -g 65532 /out/var/lib/kutup-home-account /out/keys

FROM gcr.io/distroless/static-debian13:nonroot
ARG TARGETARCH
COPY --from=dirs --chown=65532:65532 --chmod=700 /out/var/lib/kutup-home-account /var/lib/kutup-home-account
COPY --from=dirs --chown=65532:65532 --chmod=700 /out/keys /etc/kutup-home-account/keys
COPY --chmod=755 dist/${TARGETARCH}/kutup-home-account /usr/local/bin/kutup-home-account
COPY dist/${TARGETARCH}/web /usr/local/share/kutup-home-account/web
COPY dist/${TARGETARCH}/config.example.toml dist/${TARGETARCH}/LICENSE dist/${TARGETARCH}/THIRD-PARTY-LICENSES.txt /usr/share/doc/kutup-home-account/
USER 65532:65532
VOLUME /var/lib/kutup-home-account /etc/kutup-home-account/keys
EXPOSE 8098
ENTRYPOINT ["/usr/local/bin/kutup-home-account"]
CMD ["/etc/kutup-home-account/config.toml"]
