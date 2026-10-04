# Fetch sandbox: clones exactly one pinned commit and nothing else.
#
# This image's only capability is `git fetch`. It does not contain a compiler,
# an SBOM tool, a shell pipeline for untrusted input, or any runtime for the
# fetched project. The cloned source is never executed, built, or installed.
FROM alpine:3.20

# git + ca-certificates (HTTPS) + tzdata (sane commit dates). Nothing else.
RUN apk add --no-cache git ca-certificates tzdata \
    && addgroup -g 10001 -S fetch \
    && adduser -u 10001 -S -G fetch -H -s /sbin/nologin fetch

# Source is written to a volume mounted here; it is the only writable path
# besides /tmp.
VOLUME ["/out"]

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

USER fetch:fetch
ENV HOME=/tmp \
    GIT_TERMINAL_PROMPT=0 \
    GIT_ASKPASS=/bin/true

WORKDIR /out

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]