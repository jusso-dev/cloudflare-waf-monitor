#!/usr/bin/env bash
# Validates every config file in the repository. CI runs the same checks.
# Needs Docker. Does not need a Cloudflare token or a running stack.
#
# Usage: scripts/check.sh [compose|prometheus|alertmanager|dashboards|shell]...
#        With no arguments, runs them all in parallel.

# shellcheck disable=SC2329 # the check_ functions are called by name

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

SHELLCHECK_IMAGE=koalaman/shellcheck:v0.12.0

# Placeholders for the two required settings. These override any local .env, and
# .env.example supplies the rest, so results do not depend on this machine.
export CF_API_TOKEN=placeholder GRAFANA_ADMIN_PASSWORD=placeholder

compose() { docker compose --env-file .env.example "$@"; }

# image NAME: the pinned image from docker-compose.yml.
image() { compose config --images | grep "^$1:"; }

check_compose() { compose config --quiet; }

check_prometheus() {
  docker run --rm -v "$PWD/prometheus:/etc/prometheus:ro" --entrypoint sh "$(image prom/prometheus)" -ec '
    promtool check config /etc/prometheus/prometheus.yml
    promtool check rules /etc/prometheus/rules/*.yml /etc/prometheus/alerts/*.yml
    promtool test rules /etc/prometheus/tests/*.yml'
}

# Checks the file as committed, then again with every channel turned on.
check_alertmanager() {
  docker run --rm --tmpfs /tmp -v "$PWD/alertmanager:/etc/alertmanager:ro" \
    -e NTFY_TOPIC=topic -e NTFY_TOKEN=token \
    -e DISCORD_WEBHOOK_URL=https://discord.example/hook \
    -e SLACK_WEBHOOK_URL=https://slack.example/hook \
    -e PUSHOVER_USER_KEY=user -e PUSHOVER_API_TOKEN=token \
    -e SMTP_SMARTHOST=smtp.example:587 -e SMTP_FROM=from@example.com -e SMTP_TO=to@example.com \
    -e SMTP_USERNAME=user -e "SMTP_PASSWORD=it's a \"test\" #1" \
    -e WEBHOOK_URL=https://webhook.example/hook -e WEBHOOK_BEARER_TOKEN=token \
    --entrypoint sh "$(image prom/alertmanager)" -ec '
      amtool check-config /etc/alertmanager/alertmanager.yml
      NOTIFY_CHANNELS=ntfy,discord,slack,pushover,email,webhook sh /etc/alertmanager/entrypoint.sh check'
}

check_dashboards() {
  local file
  for file in grafana/dashboards/*.json; do
    jq -e '.uid and .title and (.panels | length > 0)' "$file" >/dev/null \
      || { echo "$file is not a valid dashboard"; return 1; }
    echo "$file: OK"
  done
}

check_shell() {
  local files=(setup.sh test-alert.sh scripts/check.sh alertmanager/entrypoint.sh)
  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck "${files[@]}"
  else
    docker run --rm -v "$PWD:/mnt:ro" "$SHELLCHECK_IMAGE" "${files[@]}"
  fi
}

[ $# -gt 0 ] || set -- compose prometheus alertmanager dashboards shell
for name in "$@"; do
  declare -F "check_$name" >/dev/null || { echo "Unknown check: $name" >&2; exit 2; }
done

logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT
pids=()
for name in "$@"; do
  # Not run inside "if" or "||", where bash would ignore set -e in the function.
  (set -e; "check_$name") >"$logs/$name" 2>&1 &
  pids+=($!)
done

result=0
i=0
for name in "$@"; do
  if wait "${pids[$i]}"; then
    echo "PASS  $name"
  else
    echo "FAIL  $name"
    sed 's/^/      /' "$logs/$name"
    result=1
  fi
  i=$((i + 1))
done
exit "$result"
