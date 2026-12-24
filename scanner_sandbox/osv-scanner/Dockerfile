# Sandbox for OSV-Scanner, Google's open-source vulnerability scanner.
#
# DepChain runs it as a BASELINE: the same lock file, the same OSV data, and a
# flat list as output. Comparing that list with DepChain's ranked one shows
# what DepChain adds and checks that it does not miss what the baseline finds.
#
# It needs network access to api.osv.dev. It runs with no capabilities, a
# read-only root filesystem, a small tmpfs, and the source volume read-only.
# Call analysis is switched off at run time (--no-call-analysis=all), so the
# baseline is the plain lock-file scan most teams run.
#
# Built from source: OSV-Scanner v2.8.1 declares go 1.27.3, so the build lets
# the Go command fetch that toolchain (GOTOOLCHAIN=go1.27.3).
FROM golang:1.25.0-alpine3.22 AS build
RUN GOTOOLCHAIN=go1.27.3 go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.8.1

FROM alpine:3.22
RUN apk add --no-cache ca-certificates
COPY --from=build /go/bin/osv-scanner /usr/local/bin/osv-scanner
ENV HOME=/tmp
USER 65532:65532
WORKDIR /src/repo
ENTRYPOINT ["osv-scanner"]
