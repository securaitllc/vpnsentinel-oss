#!/usr/bin/env bash
# Run the dev server. Reachable on localhost and, if Tailscale is up, on your Tailscale IP too —
# so you can open the dashboard from another device on your tailnet without exposing it to the LAN.
set -e
cd "$(dirname "$0")/.."

TS=""
if command -v tailscale >/dev/null 2>&1; then
  TS="$(tailscale ip -4 2>/dev/null | head -1)"
fi

export ASPNETCORE_ENVIRONMENT=Development
export ASPNETCORE_URLS="http://localhost:8080${TS:+;http://$TS:8080}"

echo "Dev dashboard: http://localhost:8080${TS:+   |   http://$TS:8080 (Tailscale)}"
# --no-launch-profile so ASPNETCORE_URLS is honored (launchSettings.json would otherwise pin localhost).
exec dotnet run -c Debug --no-launch-profile
