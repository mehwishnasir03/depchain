# SBOM sandbox: Syft reads a fetched source tree and emits CycloneDX JSON.
#
# Syft is a trusted, open-source tool, but it parses untrusted files from a
# repository we do not control, so it is run with the same defence-in-depth
# posture as the fetch sandbox: unprivileged user, no capabilities, read-only
# root filesystem, memory and PID ceilings, and no network at all (analysing a
# directory needs no egress).
#
# The image adds no shell or script on purpose. Its entrypoint is Syft itself,
# so the backend controls the exact argument vector and there is no shell in
# which untrusted filenames could ever be interpreted.
FROM anchore/syft:v1.54.0

# 65532 is the "nonroot" user baked into anchore/syft. The backend passes a
# tmpfs for /tmp with the same uid/gid so Syft's cache directory is writable.
USER 65532:65532

# SYFT_CACHE_DIR keeps Syft off the read-only root filesystem.
# SYFT_CHECK_FOR_APP_UPDATE=false silences its (non-fatal) startup call home,
# which would otherwise log an error while the container has no network.
ENV HOME=/tmp \
    SYFT_CACHE_DIR=/tmp/.cache \
    SYFT_CHECK_FOR_APP_UPDATE=false

ENTRYPOINT ["/syft"]