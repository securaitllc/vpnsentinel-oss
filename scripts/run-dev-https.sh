#!/usr/bin/env bash
# Run the dev server with HTTPS as well as HTTP. Useful for testing the blocklist feed over TLS the way
# FortiGate pulls it. Generates a self-signed cert on first run (stored in App_Data, gitignored, never
# published). Accept the browser warning for the self-signed cert.
#
#   http://localhost:8080      (plain, convenience)
#   https://localhost:8443     (self-signed TLS)
set -e
cd "$(dirname "$0")/.."

PFX="App_Data/devcert.pfx"
PW="devcert"
if [ ! -f "$PFX" ]; then
  echo "Generating self-signed dev certificate -> $PFX"
  mkdir -p App_Data
  LANIP="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.' | grep -v '^127\.' | head -1)"
  SAN="DNS:localhost,DNS:$(hostname),IP:127.0.0.1${LANIP:+,IP:$LANIP}"
  openssl req -x509 -newkey rsa:2048 -keyout /tmp/_dk.pem -out /tmp/_dc.pem -days 825 -nodes \
    -subj "/CN=vpnsentinel-dev" -addext "subjectAltName=$SAN" >/dev/null 2>&1
  openssl pkcs12 -export -out "$PFX" -inkey /tmp/_dk.pem -in /tmp/_dc.pem -passout "pass:$PW" >/dev/null 2>&1
  rm -f /tmp/_dk.pem /tmp/_dc.pem
fi

export ASPNETCORE_ENVIRONMENT=Development
export ASPNETCORE_URLS="http://localhost:8080;https://0.0.0.0:8443"
export Kestrel__Certificates__Default__Path="$PFX"
export Kestrel__Certificates__Default__Password="$PW"

echo "Dev dashboard:  http://localhost:8080  |  https://localhost:8443"
exec dotnet run -c Debug --no-launch-profile
