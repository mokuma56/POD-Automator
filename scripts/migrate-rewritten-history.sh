#!/usr/bin/env bash
# migrate-rewritten-history.sh — one-time move of a pre-2026-11-21 copy onto the
# rewritten history, so "Check for Updates" works again.
#
# The history was rewritten on 2026-11-21 to purge leaked credentials
# (STE0217780). A copy cloned before then shares no commits with GitHub, and its
# own (old) update.sh stops with "diverged". This script fixes that in place,
# without a re-clone, and keeps everything local: data/ (DB, SCC keys, profiles),
# .env, and any files the rewrite stopped tracking.
#
# Run it once, from anywhere:
#   curl -fsSL https://raw.githubusercontent.com/mokuma56/POD-Automator/main/scripts/migrate-rewritten-history.sh | bash -s -- ~/path/to/pod-automator
# or, inside the copy:
#   bash scripts/migrate-rewritten-history.sh .
#
# Safe to re-run: on a copy already on the new history it says so and exits.
# It refuses (and changes nothing) if the copy has commits of its own that are
# not on GitHub, if a run is in progress, or if .env is missing.

set -euo pipefail

REPO_URL="https://github.com/mokuma56/POD-Automator.git"
DIR="${1:-.}"
die() { echo "ERROR: $*" >&2; exit 1; }
log() { echo "[migrate] $*"; }

cd "$DIR" 2>/dev/null || die "no such directory: $DIR"
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || die "$PWD is not a git checkout of POD Automator"
TOP=$(git rev-parse --show-toplevel); cd "$TOP"
[ -f dashboard.py ] || die "$TOP does not look like POD Automator (no dashboard.py)"

# ── 1. origin must be the one public repo ────────────────────────────────────
# Older copies point at a private mirror that no longer exists.
CUR=$(git remote get-url origin 2>/dev/null || echo "")
if [ "$CUR" != "$REPO_URL" ]; then
    log "origin was '${CUR:-unset}' — setting it to $REPO_URL"
    git remote remove origin 2>/dev/null || true
    git remote add origin "$REPO_URL"
fi
log "Fetching $REPO_URL ..."
git fetch origin main --quiet || die "git fetch failed — check network / GitHub access"

LOCAL=$(git rev-parse HEAD)
REMOTE=$(git rev-parse origin/main)
if git merge-base --is-ancestor "$LOCAL" "$REMOTE" || git merge-base --is-ancestor "$REMOTE" "$LOCAL"; then
    log "This copy is already on the new history — use Check for Updates as normal."
    exit 0
fi

# ── 2. Refuse while a run is in flight (the restart below would kill it) ─────
DB="$TOP/data/pod_state.db"
if command -v sqlite3 >/dev/null 2>&1 && [ -f "$DB" ]; then
    BUSY=$(sqlite3 -readonly "$DB" "SELECT group_concat(pod_id||':'||step_name, ', ') FROM (
        SELECT pod_id, step_name FROM duo_steps WHERE status='running'
        UNION ALL SELECT pod_id, step_name FROM ise_steps WHERE status='running'
        UNION ALL SELECT pod_id, step_name FROM pipeline_steps WHERE status='running');" 2>/dev/null || true)
    [ -z "$BUSY" ] || die "runs in progress ($BUSY) — try again when they finish (nothing was changed)"
fi

# ── 3. Any local work made after the rewrite? ────────────────────────────────
# Everything authored before the rewrite is covered by it, even where the
# rewrite changed it on purpose (it redacted a password from one message,
# rewrote quoted SHAs, and dropped the commits that only touched the now-
# untracked proctor guide), so commit subjects are no use for matching. A
# commit authored on this old copy AFTER the rewrite has no counterpart on
# GitHub unless its author timestamp is there, and must never be discarded.
REWRITE_EPOCH=1795219200   # 2026-11-21T00:00:00Z
REMOTE_TIMES=$(git log --format='%at' origin/main)
OWN=""
while IFS=' ' read -r c at; do
    [ "$at" -ge "$REWRITE_EPOCH" ] || continue
    grep -qxF "$at" <<<"$REMOTE_TIMES" || OWN="$OWN $(git rev-parse --short "$c")"
done < <(git log --format='%H %at' HEAD)
if [ -n "$OWN" ]; then
    die "this copy has commits that are not on GitHub:$OWN
  They would be lost. Move them across by hand (git format-patch / git am onto origin/main),
  or ask the maintainer. Nothing was changed."
fi

# ── 4. .env must exist before the code that reads it ─────────────────────────
MISSING=""
for n in LAB_PASS CATC_PASS; do
    grep -qE "^${n}=.+" .env 2>/dev/null || MISSING="$MISSING $n"
done
if [ -n "$MISSING" ]; then
    [ -f .env ] || git show origin/main:.env.example > .env
    die "the new code reads lab passwords from .env, and these are not set:$MISSING
  Fill them in: $TOP/.env (ask the maintainer for the values), then run this again.
  Nothing else was changed."
fi

# ── 5. Back up, outside the repo ─────────────────────────────────────────────
BK="$HOME/pod-automator-pre-rewrite-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BK"
git bundle create "$BK/old-history.bundle" --all --quiet 2>/dev/null || git bundle create "$BK/old-history.bundle" HEAD
git diff HEAD > "$BK/uncommitted.patch" || true
# Files tracked in the old commit but not in the new one (the rewrite untracked
# data/scc_keys/*.json and the proctor guide). reset --hard would DELETE them.
KEEP=$(comm -23 <(git ls-tree -r --name-only HEAD | sort) <(git ls-tree -r --name-only origin/main | sort))
if [ -n "$KEEP" ]; then
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        mkdir -p "$BK/keep/$(dirname "$f")"; cp -p "$f" "$BK/keep/$f"
    done <<<"$KEEP"
fi
CHANGED_LOCAL=$(git diff --name-only HEAD)
if [ -n "$CHANGED_LOCAL" ]; then
    while IFS= read -r f; do
        [ -f "$f" ] || continue
        mkdir -p "$BK/modified/$(dirname "$f")"; cp -p "$f" "$BK/modified/$f"
    done <<<"$CHANGED_LOCAL"
fi
log "Backup: $BK  (it contains the OLD history — keep it local, never push or share it)"

# ── 6. Move onto the new history ─────────────────────────────────────────────
OLD_SHORT=$(git rev-parse --short HEAD)
git checkout -q -f -B main origin/main
git branch -q --set-upstream-to=origin/main main 2>/dev/null || true
if [ -d "$BK/keep" ]; then
    (cd "$BK/keep" && find . -type f) | while IFS= read -r f; do
        f="${f#./}"; [ -e "$f" ] || { mkdir -p "$(dirname "$f")"; cp -p "$BK/keep/$f" "$f"; log "kept untracked: $f"; }
    done
fi
# Drop the old (credential-bearing) objects from this checkout, so nothing can
# push them back. The bundle above still has them.
git for-each-ref --format='%(refname)' refs/heads refs/tags refs/remotes \
  | while IFS= read -r r; do
        case "$r" in refs/heads/main|refs/remotes/origin/main) ;; *)
            git merge-base --is-ancestor "$r" origin/main 2>/dev/null || { git update-ref -d "$r"; log "removed old ref $r"; } ;;
        esac
    done
git stash clear 2>/dev/null || true
git reflog expire --expire=now --all
git gc --prune=now --quiet
log "Moved $OLD_SHORT (old history) -> $(git rev-parse --short HEAD) (origin/main)"
[ -n "$CHANGED_LOCAL" ] && log "Your uncommitted edits were NOT re-applied; they are in $BK/uncommitted.patch and $BK/modified/"

# ── 7. Dependencies, image, restart ──────────────────────────────────────────
if command -v uv >/dev/null 2>&1; then log "uv sync ..."; uv sync --quiet || log "WARNING: uv sync failed — run it by hand"; fi
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    log "Rebuilding the Docker image (2-4 minutes; it now copies .env) ..."
    docker compose -f docker-compose.yml build >/dev/null || log "WARNING: image build failed — run: docker compose -f docker-compose.yml build"
else
    log "Docker is not running — rebuild later: docker compose -f docker-compose.yml build"
fi
# Only THIS checkout's dashboard: other apps (e.g. Lab Guide Automator) also run
# a "python3 dashboard.py".
ours() {
    for pid in $(pgrep -f "python3 dashboard.py" 2>/dev/null); do
        cwd=$(readlink "/proc/$pid/cwd" 2>/dev/null || lsof -a -p "$pid" -d cwd -Fn 2>/dev/null | sed -n 's/^n//p')
        [ "$cwd" = "$TOP" ] && echo "$pid"
    done
}
PIDS=$(ours)
if [ -n "$PIDS" ]; then
    log "Restarting the dashboard ..."
    kill $PIDS 2>/dev/null || true
    sleep 5
    if [ -z "$(ours)" ]; then   # no service manager relaunched it
        nohup uv run python3 "$TOP/dashboard.py" >> "$TOP/data/dashboard.log" 2>&1 &
    fi
else
    log "Dashboard not running — start it as usual (uv run python3 dashboard.py)"
fi
log "Done. From now on, Check for Updates works normally."
