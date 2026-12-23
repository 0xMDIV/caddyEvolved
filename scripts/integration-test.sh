#!/bin/sh
# Integrationstests gegen echte caddy-Builds (Coraza mit verschiedenen
# CRS-Versionen). Läuft in Docker, braucht kein lokales Go.
#   scripts/integration-test.sh              # baut bei Bedarf und testet
# Binaries landen im Docker-Volume cev-caddybin.
set -eu
cd "$(dirname "$0")/.."
SRC=$(pwd)
docker run --rm -v "$SRC:/src" -v cev-gomod:/go/pkg/mod -v cev-gocache:/root/.cache/go-build -v cev-caddybin:/out -w /src golang:1.27 sh -c '
set -e
export PATH=$PATH:/go/bin
P="--with github.com/caddy-dns/cloudflare --with pkg.jsn.cam/caddy-defender --with github.com/mholt/caddy-ratelimit --with github.com/porech/caddy-maxmind-geolocation"
if [ ! -x /out/caddy-full ] || [ ! -x /out/caddy-full-oldcrs ]; then
  go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
  [ -x /out/caddy-full ] || xcaddy build v2.11.9 --output /out/caddy-full $P --with github.com/corazawaf/coraza-caddy/v2
  [ -x /out/caddy-full-oldcrs ] || xcaddy build v2.11.9 --output /out/caddy-full-oldcrs $P --with github.com/corazawaf/coraza-caddy/v2@v2.0.0
fi
# CrowdSec-Bouncer separat: seine Abhängigkeiten vertragen sich nicht mit Coraza.
if [ ! -x /out/caddy-crowdsec ]; then
  go install github.com/caddyserver/xcaddy/cmd/xcaddy@latest
  xcaddy build v2.11.9 --output /out/caddy-crowdsec --with github.com/hslatman/caddy-crowdsec-bouncer/http
fi
CEV_CADDY_CROWDSEC=/out/caddy-crowdsec CEV_CADDY_BINS=/out/caddy-full,/out/caddy-full-oldcrs go test -tags integration -count=1 -run Integration ./internal/sites ./internal/builder ./internal/api
'
