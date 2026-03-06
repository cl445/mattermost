#!/usr/bin/env bash
# Syncs the fork with upstream: fast-forwards master, rebases the feature branch onto
# it, verifies the result and pushes it to origin.
#
#   ./scripts/sync-upstream.sh          # asks before pushing
#   ./scripts/sync-upstream.sh --yes    # pushes without asking once all checks pass
#   ./scripts/sync-upstream.sh --no-push
#
# Conflicts in server/go.mod and server/go.sum are resolved automatically: upstream's
# version wins and the go-oidc dependency is added back on top. Any other conflict
# stops the script with the rebase left in progress.
#
# The checks build the server, vet the custom packages and run the provider tests and
# the client config tests. The latter need PostgreSQL, which runs in a throwaway
# Docker container; without Docker they are skipped with a warning.
set -euo pipefail

UPSTREAM_REMOTE="upstream"
UPSTREAM_BRANCH="master"
FEATURE_BRANCH="feature/openid-keycloak-sso"
OIDC_MODULE="github.com/coreos/go-oidc/v3"
CUSTOM_GO_PACKAGES=(./channels/app/oauthproviders/openid/ ./config/ ./cmd/mattermost/)

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}==> $*${NC}"; }
warn()  { echo -e "${YELLOW}==> $*${NC}"; }
error() { echo -e "${RED}==> $*${NC}" >&2; exit 1; }

PUSH_MODE="ask"
for arg in "$@"; do
    case "$arg" in
        --yes|-y)  PUSH_MODE="yes" ;;
        --no-push) PUSH_MODE="no" ;;
        *) error "Unknown argument: $arg" ;;
    esac
done

REPO_ROOT=$(git rev-parse --show-toplevel)
cd "$REPO_ROOT"

if ! git diff --quiet || ! git diff --cached --quiet; then
    error "Working tree is not clean. Commit or stash your changes first."
fi

ORIGINAL_BRANCH=$(git branch --show-current)

# Pin the go-oidc version the feature branch currently uses, so a conflict resolution
# re-adds exactly that version instead of whatever is latest.
OIDC_VERSION=$(git show "$FEATURE_BRANCH:server/go.mod" | awk -v m="$OIDC_MODULE" '$1 == m {print $2; exit}')
[ -n "$OIDC_VERSION" ] || error "Could not find $OIDC_MODULE in $FEATURE_BRANCH:server/go.mod"

# Re-adds go-oidc to upstream's go.mod/go.sum. `go mod tidy` cannot run here because
# the enterprise packages are not available, so `go get` adds the module and its
# dependencies, and the go-oidc line is then moved from the indirect block into the
# direct one, where it belongs since the provider imports it.
add_oidc_dependency() {
    (
        cd server
        GOWORK=off go get "$OIDC_MODULE/oidc@$OIDC_VERSION" >/dev/null
        local line=$'\t'"$OIDC_MODULE $OIDC_VERSION"
        LC_ALL=C awk -v mod="$OIDC_MODULE" -v line="$line" '
            $1 == mod { next }                                   # drop the line go get wrote
            # LC_ALL=C: compare bytes like Go does, not by locale collation
            !done && /^require \($/ { inblock = 1; print; next }
            inblock && !done && ($0 == ")" || $1 > mod) { print line; done = 1 }
            inblock && $0 == ")" { inblock = 0 }
            { print }
        ' go.mod > go.mod.tmp
        mv go.mod.tmp go.mod
        grep -q "^"$'\t'"$OIDC_MODULE $OIDC_VERSION\$" go.mod || { echo "go-oidc not in go.mod" >&2; exit 1; }
    )
}

# Resolves the conflicts of a stopped rebase step if they are limited to go.mod/go.sum.
resolve_go_mod_conflicts() {
    local conflicted
    conflicted=$(git diff --name-only --diff-filter=U)
    [ -n "$conflicted" ] || return 0

    local other
    other=$(echo "$conflicted" | grep -vxE 'server/go\.(mod|sum)' || true)
    if [ -n "$other" ]; then
        warn "Conflicts that need manual resolution:"
        echo "$other"
        error "Resolve them, run 'git rebase --continue', then rerun this script."
    fi

    info "Resolving go.mod/go.sum conflict: taking upstream, re-adding $OIDC_MODULE $OIDC_VERSION"
    # During a rebase, "ours" is the branch being rebased onto, i.e. upstream.
    git checkout --ours server/go.mod server/go.sum
    add_oidc_dependency
    git add server/go.mod server/go.sum
}

run_checks() {
    info "Checking the Dockerfile's Node version against .nvmrc..."
    local nvmrc dockerfile_node
    nvmrc=$(tr -d '[:space:]' < .nvmrc)
    dockerfile_node=$(sed -n 's/^ARG NODE_VERSION=//p' Dockerfile.openid)
    [ "$nvmrc" = "$dockerfile_node" ] || \
        error "Upstream now builds the webapp with Node $nvmrc, Dockerfile.openid pins $dockerfile_node. Update ARG NODE_VERSION and amend."

    info "Regenerating go.work..."
    make -C server setup-go-work >/dev/null

    info "Building and vetting..."
    (cd server && go build "${CUSTOM_GO_PACKAGES[@]}" && go vet "${CUSTOM_GO_PACKAGES[@]}")

    info "Running OpenID provider tests..."
    (cd server && go test -count=1 ./channels/app/oauthproviders/openid/)

    if ! docker info >/dev/null 2>&1; then
        warn "Docker is not available, skipping the client config tests (they need PostgreSQL)."
        return 0
    fi

    info "Running client config tests against a throwaway PostgreSQL..."
    local container="mm-sync-test-pg-$$"
    docker run -d --rm --name "$container" -p 127.0.0.1::5432 \
        -e POSTGRES_USER=mmuser -e POSTGRES_PASSWORD=mostest_password -e POSTGRES_DB=mattermost_test \
        postgres:15-alpine >/dev/null
    trap 'docker rm -f "'"$container"'" >/dev/null 2>&1 || true' EXIT

    local port ready=false
    port=$(docker port "$container" 5432 | head -1 | cut -d: -f2)
    for _ in $(seq 30); do
        if docker exec "$container" pg_isready -U mmuser -h 127.0.0.1 -q; then ready=true; break; fi
        sleep 1
    done
    $ready || error "PostgreSQL did not become ready."

    (cd server && TEST_DATABASE_POSTGRESQL_DSN="postgres://mmuser:mostest_password@127.0.0.1:$port/mattermost_test?sslmode=disable&connect_timeout=10" \
        go test -count=1 -run 'ClientConfig|OpenID' ./config/)

    docker rm -f "$container" >/dev/null 2>&1 || true
    trap - EXIT
}

info "Fetching upstream..."
git fetch "$UPSTREAM_REMOTE" "$UPSTREAM_BRANCH"

LOCAL_MASTER=$(git rev-parse "$UPSTREAM_BRANCH")
REMOTE_MASTER=$(git rev-parse "$UPSTREAM_REMOTE/$UPSTREAM_BRANCH")

if [ "$LOCAL_MASTER" = "$REMOTE_MASTER" ]; then
    info "master is already up to date."
else
    NEW_COMMITS=$(git rev-list --count "$LOCAL_MASTER".."$REMOTE_MASTER")
    info "Updating master ($NEW_COMMITS new commits)..."
    git checkout -q "$UPSTREAM_BRANCH"
    git merge --ff-only "$UPSTREAM_REMOTE/$UPSTREAM_BRANCH"
fi

info "Rebasing $FEATURE_BRANCH onto $UPSTREAM_BRANCH..."
git checkout -q "$FEATURE_BRANCH"
if ! git rebase "$UPSTREAM_BRANCH"; then
    while [ -d "$(git rev-parse --git-path rebase-merge)" ] || [ -d "$(git rev-parse --git-path rebase-apply)" ]; do
        resolve_go_mod_conflicts
        if ! GIT_EDITOR=true git rebase --continue && [ -z "$(git diff --name-only --diff-filter=U)" ]; then
            error "'git rebase --continue' failed without leaving conflicts; resolve the rebase manually."
        fi
    done
fi

CUSTOM_COMMITS=$(git log --oneline "$UPSTREAM_BRANCH".."$FEATURE_BRANCH")
info "Feature branch has these custom commits:"
echo "$CUSTOM_COMMITS"
[ "$(echo "$CUSTOM_COMMITS" | wc -l | tr -d ' ')" = "1" ] || warn "Expected exactly one custom commit; squash before pushing."

run_checks
info "All checks passed."

case "$PUSH_MODE" in
    yes) answer=y ;;
    no)  answer=n ;;
    *)   read -rp "Push with --force-with-lease to origin? [y/N] " answer ;;
esac
if [[ "$answer" =~ ^[Yy]$ ]]; then
    git push --force-with-lease origin "$FEATURE_BRANCH"
    info "Pushed!"
else
    warn "Skipped push. You can push manually with:"
    echo "  git push --force-with-lease origin $FEATURE_BRANCH"
fi

if [ "$ORIGINAL_BRANCH" != "$FEATURE_BRANCH" ]; then
    git checkout -q "$ORIGINAL_BRANCH"
fi

info "Done!"
