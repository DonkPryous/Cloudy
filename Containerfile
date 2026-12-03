# The image must be built from locally verified pinned artifacts, never latest.
# Pass an inspected immutable Alpine ARM64 base digest at build time.
ARG BASE_IMAGE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${BASE_IMAGE}
COPY --chmod=0555 dist/cloudy-linux-arm64 /usr/local/bin/cloudy
COPY --chmod=0555 dist/cloudy-net-linux-arm64 /usr/local/bin/cloudy-net
COPY --chmod=0555 dist/cloudy-gost-linux-arm64 /usr/local/bin/cloudy-gost
COPY --chmod=0555 dist/cloudy-provision-linux-arm64 /usr/local/bin/cloudy-provision
COPY licenses /usr/share/licenses/cloudy
USER 65532:65532
WORKDIR /var/lib/cloudy
ENTRYPOINT ["/usr/local/bin/cloudy"]
# The serve command (bridge, panel and timeout options) is composed by packaging/podroid/run.sh.
