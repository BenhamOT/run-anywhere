#!/bin/sh
# Claude Code Stop hook: if source files are newer than CLAUDE.md, block the
# stop once and ask Claude to review CLAUDE.md before ending the turn.
# When no doc change is needed, `touch CLAUDE.md` records the review and
# clears the check. Self-terminating: once CLAUDE.md is the newest file,
# the hook exits silently.

root="${CLAUDE_PROJECT_DIR:-$(pwd)}"
cd "$root" || exit 0
[ -f CLAUDE.md ] || exit 0

# Never loop: if this stop already follows a block from a Stop hook,
# let it through.
input=$(cat)
if printf '%s' "$input" | grep -Eq '"stop_hook_active"[[:space:]]*:[[:space:]]*true'; then
  exit 0
fi

changed=$(find cmd internal scripts build go.mod -type f -newer CLAUDE.md -print 2>/dev/null | head -3 | tr '\n' ' ')
[ -z "$changed" ] && exit 0

printf '{"decision":"block","reason":"Source files changed after CLAUDE.md was last updated (e.g. %s). Review CLAUDE.md and update anything the changes made stale (status, build order, commands, conventions). If it is already accurate, run: command touch CLAUDE.md (use the command prefix — this machine has a shell function shadowing touch) — then stop."}' "$changed"
