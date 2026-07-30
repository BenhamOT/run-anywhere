#!/bin/sh
# Update the installed runanywhere binary with the one in this repo.
#
# By default this rebuilds first (scripts/build.sh), because on macOS the
# binary is useless without the com.apple.security.virtualization entitlement
# and build.sh is the only thing that applies it — installing a stale or
# unsigned binary is the failure mode this script exists to avoid. Pass
# --no-build to install ./runanywhere exactly as it stands.
#
# Usage:
#   scripts/install.sh [--no-build] [--prefix DIR]
#
#   --no-build      install the existing ./runanywhere without rebuilding
#   --prefix DIR    install into DIR instead of /usr/local/bin
set -eu
cd "$(dirname "$0")/.."

prefix=${RUNANYWHERE_PREFIX:-/usr/local/bin}
build=1

while [ $# -gt 0 ]; do
    case "$1" in
        --no-build) build=0 ;;
        --prefix)
            [ $# -ge 2 ] || { echo "install.sh: --prefix needs a directory" >&2; exit 2; }
            prefix=$2
            shift
            ;;
        --prefix=*) prefix=${1#--prefix=} ;;
        -h|--help)
            awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"
            exit 0
            ;;
        *) echo "install.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

if [ "$build" -eq 1 ]; then
    ./scripts/build.sh
fi

[ -f ./runanywhere ] || {
    echo "install.sh: ./runanywhere not found — run scripts/build.sh first" >&2
    exit 1
}

dest=$prefix/runanywhere

[ -d "$prefix" ] || { echo "install.sh: $prefix does not exist" >&2; exit 1; }
[ -w "$prefix" ] || {
    echo "install.sh: $prefix is not writable — re-run with sudo, or --prefix DIR" >&2
    exit 1
}

# Warn about sessions still being served by the old binary. Their daemons keep
# running the code they were launched with; the new one takes over on restart.
if [ -x "$dest" ] && "$dest" sandbox list 2>/dev/null | grep -q running; then
    echo "note: sessions are running under the current $dest;" >&2
    echo "      they keep the old binary until they are stopped and restarted." >&2
fi

# Write beside the target and rename, so the swap is atomic and a process
# already executing the old binary is never modified underneath itself.
tmp=$dest.new.$$
trap 'rm -f "$tmp"' EXIT INT TERM
cp ./runanywhere "$tmp"
chmod 755 "$tmp"
mv -f "$tmp" "$dest"
trap - EXIT INT TERM

if [ "$(uname -s)" = "Darwin" ]; then
    codesign --verify "$dest" || {
        echo "install.sh: installed binary failed signature verification" >&2
        exit 1
    }
    codesign -d --entitlements - "$dest" 2>/dev/null |
        grep -q com.apple.security.virtualization || {
            echo "install.sh: installed binary lacks the virtualization entitlement" >&2
            echo "            (the vz backend will not start) — build with scripts/build.sh" >&2
            exit 1
        }
fi

echo "installed: $dest ($("$dest" version 2>/dev/null || echo 'version unknown'))"

# A different runanywhere anywhere on PATH can shadow what we just installed --
# not only one this shell would find first. PATH order is not the same in every
# shell: a ~/.zshrc that prepends ~/.local/bin puts it ahead of /usr/local/bin
# in a fresh login shell while leaving it behind in the shell running this
# script, so `command -v` alone reports the winner *here* and says nothing about
# the copy that wins *there*. Walk the whole PATH instead.
here=$(command -v runanywhere 2>/dev/null || true)
others=
on_path=0
saved_ifs=$IFS
IFS=:
for dir in $PATH; do
    case $dir in
        "") dir=. ;;
        ?*/) dir=${dir%/} ;;
    esac
    cand=$dir/runanywhere
    [ -f "$cand" ] && [ -x "$cand" ] || continue
    if [ "$cand" = "$dest" ]; then
        on_path=1
    else
        case ":$others:" in
            *":$cand:"*) ;;
            *) others=${others:+$others:}$cand ;;
        esac
    fi
done
IFS=$saved_ifs

if [ -n "$others" ]; then
    echo "warning: other 'runanywhere' binaries are on your PATH and can shadow $dest:" >&2
    IFS=:
    for other in $others; do
        if [ "$other" = "$here" ]; then
            echo "           $other  (wins in this shell)" >&2
        else
            echo "           $other" >&2
        fi
    done
    IFS=$saved_ifs
    echo "         Which one wins depends on the shell's PATH order, so a login shell" >&2
    echo "         may pick a different one than this check just did. Remove the copies" >&2
    echo "         you do not want, then run 'hash -r' in open shells." >&2
fi

if [ "$on_path" -eq 0 ]; then
    echo "warning: $prefix is not on this shell's PATH — 'runanywhere' will not run $dest" >&2
fi
