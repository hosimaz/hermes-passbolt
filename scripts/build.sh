#!/usr/bin/env sh
# Build passbolt-helper into ../bin/ for every supported platform.
# Needs a Go toolchain (see helper/go.mod for the version).
#
#   scripts/build.sh            # all platforms
#   scripts/build.sh native     # only this machine
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
version=$(sed -n 's/^version: *//p' "$root/plugin.yaml" | head -1)
cd "$root/helper"
go test ./...

if [ "${1:-}" = native ]; then
  targets="$(go env GOOS)/$(go env GOARCH)"
else
  targets="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64"
fi
for target in $targets; do
  os=${target%/*}; arch=${target#*/}
  GOOS="$os" GOARCH="$arch" CGO_ENABLED=0 \
    go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$version" \
      -o "$root/bin/passbolt-helper-$os-$arch" .
done
cd "$root/bin"
ls -1 passbolt-helper-* | grep -v '\.sha256$' | while read -r f; do
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$f"; else shasum -a 256 "$f"; fi
done > SHA256SUMS
cat SHA256SUMS
