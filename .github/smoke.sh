#!/bin/sh
# Start a release binary and go through it: smoke.sh <binary>
set -eu

core=$(realpath "$1")
cd "$(mktemp -d)"
cat > config.yaml <<'CONFIG'
mixed-port: 17890
external-controller: 127.0.0.1:19090
hosts: {core.test: 127.0.0.1}
dns: {enable: true, nameserver: [system]}
rules: ['MATCH,DIRECT']
CONFIG

"$core" -v
"$core" -d . -t
"$core" -d . > log 2>&1 &
trap 'kill $! || true; cat log' EXIT

through() {
  echo "== $*"
  curl -sSf --max-time 20 --retry 5 --retry-delay 1 --retry-all-errors -o answer "$@"
}
proxy=127.0.0.1:17890
through -x "http://$proxy" http://127.0.0.1:19090/version
grep version answer
# The core looks the names up, in its config and by the nameservers of the system.
through -x "socks5h://$proxy" http://core.test:19090/version
through -x "socks5h://$proxy" https://github.com/robots.txt
