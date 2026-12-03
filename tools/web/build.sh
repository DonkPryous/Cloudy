#!/bin/sh
# Runs INSIDE the pinned Node image (tools/web/build.py): --network=none, read-only root, no
# capabilities. Mounts: /web (sources, read-only), /tools (locked tool files, read-only), /out
# (the only writable directory). Nothing is installed or downloaded.
set -eu

# The lock's hashes, checked once more inside the sandbox before anything runs.
(cd /tools && sha256sum -c SHA256SUMS)

mkdir /tmp/typescript
tar -xzf /tools/typescript-*.tgz -C /tmp/typescript
tsc="node /tmp/typescript/package/bin/tsc"
# Bind mounts from Windows carry no reliable execute bit: run private copies.
cp /tools/bin/esbuild /tmp/esbuild
cp /tools/tailwindcss-linux-x64-musl /tmp/tailwindcss
chmod +x /tmp/esbuild /tmp/tailwindcss
esbuild=/tmp/esbuild
tailwind=/tmp/tailwindcss

echo "== type check"
$tsc -p /web/tsconfig.json

echo "== bundle"
$esbuild /web/src/main.ts --bundle --minify --format=iife --target=es2022 --legal-comments=none --log-level=warning --outfile=/out/app.js
cd /web && $tailwind -i src/app.css -o /out/style.css --minify

echo "== tests"
$esbuild /web/src/tests/*.test.ts --bundle --platform=node --format=cjs --target=es2022 --log-level=warning --outdir=/tmp/tests --out-extension:.js=.cjs
node --test /tmp/tests/*.cjs
