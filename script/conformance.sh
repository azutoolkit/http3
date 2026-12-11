#!/bin/sh
# Runs h3spec (https://github.com/kazu-yamamoto/h3spec) against the sample
# server: QUIC transport, TLS, HTTP/3 and QPACK error handling.
# Needs an OpenSSL 3.5 or newer to build against, and `openssl` for the
# certificate. H3SPEC names the h3spec binary; it is downloaded when absent.
set -eu

H3SPEC_VERSION=v0.1.15
PORT=${PORT:-4443}
dir=$(mktemp -d)
trap 'kill $pid 2>/dev/null || true; rm -rf "$dir"' EXIT

h3spec=${H3SPEC:-bin/h3spec}
if [ ! -x "$h3spec" ]; then
  mkdir -p bin
  curl -fsSL -o bin/h3spec "https://github.com/kazu-yamamoto/h3spec/releases/download/$H3SPEC_VERSION/h3spec-linux-x86_64"
  chmod +x bin/h3spec
  h3spec=bin/h3spec
fi

env -u LD_LIBRARY_PATH openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$dir/key.pem" -out "$dir/cert.pem" -days 2 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost 2>/dev/null

crystal build samples/server.cr -o "$dir/server"

status=0
for mode in "" retry; do
  "$dir/server" "$dir/cert.pem" "$dir/key.pem" "$PORT" $mode >"$dir/server.log" 2>&1 &
  pid=$!
  sleep 1
  echo "h3spec${mode:+ (with Retry)}"
  "$h3spec" -n 127.0.0.1 "$PORT" || status=1
  kill $pid
  wait $pid 2>/dev/null || true
done
exit $status
