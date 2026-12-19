# Sandbox for running govulncheck over a fetched source volume.
#
# govulncheck reports known vulnerabilities in Go dependencies and, unlike
# Syft, can tell us which functions are actually reachable (symbol-level
# analysis). DepChain runs it with NO network: the backend copies the Go
# vulnerability database (vuln.go.dev/vulndb.zip) into a volume mounted at
# /vulndb, and modules come read-only from the shared module cache. It also
# runs with no capabilities, a read-only root filesystem and a small tmpfs.
#
# Pinned to the Go release that Geth v1.17.x declares in its go directive.
FROM golang:1.25.0-alpine3.22

# git is only the fallback transport for GOPROXY=direct; ca-certificates is
# what makes the HTTPS call to vuln.go.dev work at all.
RUN apk add --no-cache git ca-certificates

# The source tree is mounted read-only, so every writable path has to live in
# /tmp or in the shared cache volume. GOMODCACHE deliberately points at the
# volume rather than /tmp: a cold run fetches several hundred MB of modules, so
# an ephemeral cache would re-download all of it on every single scan.
ENV HOME=/tmp \
    GOCACHE=/tmp/.cache/go-build \
    GOMODCACHE=/modcache \
    GOFLAGS=-mod=readonly \
    CGO_ENABLED=0 \
    GOTOOLCHAIN=local

# Pin the govulncheck release: v1.7.0 is the latest whose go directive
# (go 1.25.0) is satisfied by the base image toolchain without a toolchain
# download. Verified with `go install ...@v1.7.0` and `govulncheck -version`.
RUN go install golang.org/x/vuln/cmd/govulncheck@v1.7.0

# 65532 is the conventional "nonroot" id. No /etc/passwd entry is needed
# because nothing in the image resolves a home directory by name.
USER 65532:65532

WORKDIR /src/repo

ENTRYPOINT ["govulncheck"]
CMD ["-format=json", "-mode=source", "-scan=symbol", "./..."]
