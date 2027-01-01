# The image around the static Linux binaries. The build folder holds arm64/hemux and amd64/hemux, or the one in use.
FROM registry.access.redhat.com/hi/static:latest@sha256:a40de62106cb9a119a7877dd1ebfa91ba7a3e6f1b300ee6cb299eaa48e348d3d
# These replace the labels of the base image.
LABEL org.opencontainers.image.title=hemux name=hemux vendor=quer3q \
    org.opencontainers.image.vendor=quer3q \
    org.opencontainers.image.description="A compact, fast DNS resolver for home routers and servers" \
    org.opencontainers.image.source=https://github.com/quer3q/hemux \
    org.opencontainers.image.url=https://github.com/quer3q/hemux \
    org.opencontainers.image.licenses=MIT
ARG TARGETARCH
COPY $TARGETARCH/hemux /hemux
# hemux has nothing to save at the end, and the first process of a container does not get the default SIGTERM.
STOPSIGNAL SIGKILL
ENTRYPOINT ["/hemux"]
CMD ["/etc/hemux/hemux.toml"]
