#!/usr/bin/env bash
set -euo pipefail
dst="${1:?SDK destination required}"
test ! -e "$dst"
mkdir -p "$dst"
name="openwrt-sdk-25.12.6-x86-64_gcc-14.3.0_musl.Linux-x86_64.tar.zst"
sha="1864152619092e781fa36a401960c8e9ae42d6a364c44ee5f0b197ca5f3c0fcc"
f="$(mktemp)"; trap 'rm -f "$f"' EXIT
curl --fail --location --retry 3 --connect-timeout 20 --max-time 600  "https://downloads.openwrt.org/releases/25.12.6/targets/x86/64/$name" -o "$f"
printf '%s  %s\n' "$sha" "$f" | sha256sum -c -
tar --zstd -xf "$f" -C "$dst" --strip-components=1
test -x "$dst/staging_dir/host/bin/apk"
"$dst/staging_dir/host/bin/apk" --version
