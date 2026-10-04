#!/bin/sh
# Clone exactly one pinned commit into $OUTPUT_DIR/repo.
#
# Fetching a single commit by SHA (rather than cloning) keeps the download to a
# shallow snapshot: these repositories have very large histories and we only
# ever analyse one tree. GitHub enables uploadpack.allowAnySHA1InWant, so a
# SHA fetch is allowed even for a commit that is not a branch tip.
#
# Nothing from the fetched repository is built, installed, or executed here.
set -eu

: "${REPO_URL:?REPO_URL is required}"
: "${COMMIT_SHA:?COMMIT_SHA is required}"
: "${OUTPUT_DIR:=/out/repo}"

if ! git --version >/dev/null 2>&1; then
    echo "fatal: git is not available in this image" >&2
    exit 127
fi

case "$COMMIT_SHA" in
    *[!0-9a-fA-F]*|"")
        echo "fatal: COMMIT_SHA must be a hexadecimal commit SHA, got '$COMMIT_SHA'" >&2
        exit 2
        ;;
esac

if [ "${#COMMIT_SHA}" -lt 7 ]; then
    echo "fatal: COMMIT_SHA must be an unabbreviated commit SHA, got '$COMMIT_SHA'" >&2
    exit 2
fi

mkdir -p "$OUTPUT_DIR"
cd "$OUTPUT_DIR"

# git needs a HOME for its config even with a read-only root filesystem.
export HOME="${HOME:-/tmp}"
export XDG_CONFIG_HOME="$HOME/.config"
mkdir -p "$XDG_CONFIG_HOME"

# Fail loudly instead of falling back to an interactive credential prompt.
export GIT_TERMINAL_PROMPT=0

echo "fetch: initialising empty repository"
git init -q .

echo "fetch: adding origin $REPO_URL"
git remote add origin "$REPO_URL"

echo "fetch: fetching single commit $COMMIT_SHA"
if ! git fetch --depth 1 --no-tags origin "$COMMIT_SHA"; then
    echo "fatal: could not fetch commit $COMMIT_SHA from $REPO_URL" >&2
    echo "hint: the commit may not exist, may be unreachable, or the repository may be private" >&2
    exit 3
fi

echo "fetch: checking out FETCH_HEAD"
git checkout -q --detach FETCH_HEAD

resolved=$(git rev-parse HEAD)
echo "fetch: checked out $resolved"
if [ "$resolved" != "$COMMIT_SHA" ]; then
    echo "fatal: checked out $resolved but expected $COMMIT_SHA" >&2
    exit 4
fi

count=$(find . -path ./.git -prune -o -type f -print | wc -l)
echo "fetch: done, $count files in $OUTPUT_DIR"