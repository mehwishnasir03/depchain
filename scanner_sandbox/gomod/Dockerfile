# Sandbox for reading Go module metadata out of a fetched source volume.
#
# Syft (scanner_sandbox/sbom) catalogues a Go project's dependencies but does
# not emit a dependency graph, so it cannot tell us which packages are direct
# requirements or how deep they sit. `go mod graph` can: it reads only the
# module's go.mod files, never compiles anything, and resolves the graph in a
# couple of seconds for a project as large as Geth.
#
# Unlike Syft this container DOES need the network, to fetch those go.mod files
# from the module proxy. It is therefore the one sandbox that cannot use
# network_mode "none". It is still run with no capabilities, a read-only root
# filesystem and an ephemeral writable tmpfs.
#
# Pinned to the Go release that Geth v1.17.x declares in its go directive.
FROM golang:1.25.0-alpine3.22

# git is only the fallback transport for GOPROXY=direct; ca-certificates is
# what makes the HTTPS call to proxy.golang.org work at all.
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

# 65532 is the conventional "nonroot" id. No /etc/passwd entry is needed
# because nothing in the image resolves a home directory by name.
USER 65532:65532

WORKDIR /src/repo

ENTRYPOINT ["go"]
CMD ["mod", "graph"]