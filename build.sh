#!/usr/bin/env bash
set -euo pipefail

# Optional build-time overrides for private WhatsApp relay configuration:
#   WA_RELAY_URL="http://your-vps:3998/wa-alert" \
#   WA_RELAY_KEY="your-secret-key" \
#   WA_TARGET="628xxxxxxxxxx" \
#   ./build.sh

LDFLAGS="-H=windowsgui -s -w"
if [[ -n "${WA_RELAY_URL:-}" ]]; then
  LDFLAGS+=" -X main.waRelayURL=${WA_RELAY_URL}"
fi
if [[ -n "${WA_RELAY_KEY:-}" ]]; then
  LDFLAGS+=" -X main.waRelaySecret=${WA_RELAY_KEY}"
fi
if [[ -n "${WA_TARGET:-}" ]]; then
  LDFLAGS+=" -X main.defaultWATarget=${WA_TARGET}"
fi

echo "[1/3] Running unit tests..."
go test -v ./...

echo "[2/3] Generating Windows PE icon & VERSIONINFO resource (rsrc_windows_amd64.syso)..."
go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@latest -64 -o rsrc_windows_amd64.syso

echo "[3/3] Cross-compiling Cerberus.exe (Windows x86-64 GUI)..."
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags "${LDFLAGS}" -o Cerberus.exe .

echo "Done: $(ls -lh Cerberus.exe)"
