#!/usr/bin/env bash
# Only run on disposable GitHub runners. Use temporary credentials and loopback.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
umask 077
work=$(mktemp -d)
password=$(openssl rand -hex 20)
url=https://127.0.0.1:18484
jar=$work/cookies
cleanup() {
  if [[ -n ${pid:-} ]]; then kill "$pid" || true; fi
  if [[ -n ${container:-} ]]; then docker rm -f "$container" >/dev/null; fi
}
trap cleanup EXIT

login() {
  curl -kfsS --retry 20 --retry-all-errors --retry-delay 1 --max-time 5 "$url/" -o /dev/null
  curl -kfsS -H 'X-CaddyEvolved: 1' -H 'Content-Type: application/json' -c "$jar" \
    -d "{\"password\":\"$password\"}" "$url/api/login" -o /dev/null
}

diagnostics() {
  local endpoint=$url/api/diagnostics
  [[ $(curl -ksS -o /dev/null -w '%{http_code}' "$endpoint") == 401 ]]
  if [[ $1 == save ]]; then
    curl -kfsS -b "$jar" -H 'X-CaddyEvolved: 1' -H 'Content-Type: application/json' \
      -X PUT -d '{"hours":7,"changes":true,"ai":false,"language":"en"}' "$endpoint" -o /dev/null
  fi
  curl -kfsS -b "$jar" "$endpoint" | jq -e '.options | .hours == 7 and .changes and (.ai == false)'
  curl -kfsS -b "$jar" -H 'X-CaddyEvolved: 1' -H 'Content-Type: application/json' \
    -d '{"ai":false}' "$endpoint" | jq -e '.checked == 0 and (.last != null)'
}

case "$1" in
  native)
    # Native loopback listeners use HTTP. Container listeners use TLS.
    url=http://127.0.0.1:18484
    root=$work/root
    mkdir -p "$root/etc/caddyevolved" "$root/var/lib/caddyevolved"
    printf '%s' "$password" > "$work/password"
    old=$RUNNER_TEMP/old
    new=dist/release/caddyevolved_0.24.0-ci_linux_$(go env GOARCH)/caddyevolved
    "$old" passwd --root "$root" --password-file "$work/password"
    for phase in previous save restart rollback restore; do
      echo "Native phase: $phase"
      bin=$new
      if [[ $phase == previous || $phase == rollback ]]; then bin=$old; fi
      "$bin" serve --root "$root" --bind 127.0.0.1 --port 18484 --insecure-dev >"$work/server.log" 2>&1 &
      pid=$!
      login
      kill -0 "$pid"
      if [[ $bin == "$new" ]]; then diagnostics "$phase"; fi
      kill "$pid"
      wait "$pid" || [[ $? == 143 ]]
      unset pid
    done
    ;;
  docker)
    container=$(docker run -d -p 127.0.0.1:18484:8484 -v ci-data:/data \
      -e CADDYEVOLVED_PASSWORD="$password" caddyevolved:ci)
    login
    diagnostics save
    docker restart "$container"
    login
    diagnostics restart
    ;;
  *) exit 2 ;;
esac
