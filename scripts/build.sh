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

# License texts of everything compiled into the binaries, as those licenses require.
cd "$root/helper"
out="$root/bin/THIRD_PARTY_LICENSES.txt"
modcache=$(go env GOMODCACHE)
{
  echo "Third-party software in the passbolt-helper binaries"
  echo "===================================================="
  echo
  echo "The binaries in this folder are built from ../helper (GPL-3.0-only)"
  echo "and contain the Go modules listed below and the Go standard library."
  go list -m -f '{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}' all | while read -r path ver dir; do
    go version -m "$root/bin/passbolt-helper-linux-amd64" | grep -q "[[:space:]]$path[[:space:]]" || continue
    printf '\n\n--------------------------------------------------------------------------------\n%s %s\n--------------------------------------------------------------------------------\n\n' "$path" "$ver"
    for f in LICENSE LICENSE.txt LICENSE.md COPYING NOTICE PATENTS; do
      [ -f "$dir/$f" ] && { [ "$f" = LICENSE ] || printf '\n[%s]\n\n' "$f"; cat "$dir/$f"; }
    done
  done
  printf '\n\n--------------------------------------------------------------------------------\nThe Go programming language and standard library\n--------------------------------------------------------------------------------\n\n'
  cat "$root/scripts/GO_LICENSE"
} > "$out"
