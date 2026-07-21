#!/bin/sh
# Build the runanywhere binary. On macOS, Virtualization.framework refuses
# to work unless the binary carries the com.apple.security.virtualization
# entitlement, so we ad-hoc codesign after building (a real Developer ID
# signature replaces this for distribution).
set -eu
cd "$(dirname "$0")/.."

go build -o runanywhere ./cmd/runanywhere

if [ "$(uname -s)" = "Darwin" ]; then
    codesign --force --entitlements build/vz.entitlements --sign - runanywhere
    echo "built + signed: ./runanywhere"
else
    echo "built: ./runanywhere"
fi
