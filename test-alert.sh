#!/usr/bin/env bash
# Sends a test alert through the running Alertmanager and reports whether each
# notification channel accepted it.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

WAIT_SECONDS=60

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

in_alertmanager() { docker compose exec -T alertmanager "$@"; }

# requests METRIC: prints "integration count" for each channel.
requests() {
  in_alertmanager wget -q -O - http://127.0.0.1:9093/metrics \
    | awk -v metric="alertmanager_notification_$1" '
        index($0, metric "{") == 1 {
          match($0, /integration="[^"]*"/)
          total[substr($0, RSTART + 13, RLENGTH - 14)] += $NF
        }
        END { for (name in total) print name, total[name] }' \
    | sort
}

# count LIST NAME: prints the count for one channel, or 0.
count() { awk -v name="$2" '$1 == name { n = $2 } END { print n + 0 }' <<<"$1"; }

[ -n "$(docker compose ps --status running --quiet alertmanager 2>/dev/null)" ] \
  || die "Alertmanager is not running. Start the stack with: docker compose up -d"

channels=$(in_alertmanager sed -n \
  -e 's/^    webhook_configs:.*/webhook/p' -e 's/^    discord_configs:.*/discord/p' \
  -e 's/^    slack_configs:.*/slack/p' -e 's/^    pushover_configs:.*/pushover/p' \
  -e 's/^    email_configs:.*/email/p' /tmp/alertmanager.yml)
[ -n "$channels" ] \
  || die "No notification channel is set up. Run ./setup.sh, or set NOTIFY_CHANNELS in .env and run: docker compose up -d"

# ntfy and the generic webhook share Alertmanager's webhook integration, so with
# both turned on, one alert causes two webhook deliveries.
webhooks=$(in_alertmanager grep -c '^      - url:' /tmp/alertmanager.yml || true)

sent_before=$(requests requests_total)
failed_before=$(requests requests_failed_total)

# A unique zone name puts each test in its own group, so it is sent right away
# rather than being held back as a repeat of an earlier test.
zone="test-$(date +%H%M%S).example"
end=$(in_alertmanager date -u -d "@$(($(date +%s) + 300))" +%Y-%m-%dT%H:%M:%SZ)
in_alertmanager amtool --alertmanager.url=http://127.0.0.1:9093 alert add \
  alertname=CloudflareWafMonitorTest severity=critical component=test "zone=$zone" \
  --annotation='summary="Test alert from cloudflare-waf-monitor"' \
  --annotation='description="If you can read this, notifications are working. It clears itself in 5 minutes."' \
  --end="$end"
echo "Test alert sent for $zone. Waiting up to $WAIT_SECONDS seconds for delivery."

deadline=$(($(date +%s) + WAIT_SECONDS))
while :; do
  sent=$(requests requests_total)
  failed=$(requests requests_failed_total)
  waiting=''
  for channel in $channels; do
    needed=1
    [ "$channel" != webhook ] || needed=$webhooks
    [ "$(($(count "$sent" "$channel") - $(count "$sent_before" "$channel")))" -ge "$needed" ] || waiting=1
  done
  [ -n "$waiting" ] || break
  [ "$(date +%s)" -lt "$deadline" ] || break
  sleep 3
done

result=0
for channel in $channels; do
  # ntfy is delivered through Alertmanager's webhook integration.
  label=$channel
  [ "$channel" != webhook ] || label="webhook (includes ntfy)"
  if [ "$(count "$failed" "$channel")" -gt "$(count "$failed_before" "$channel")" ]; then
    echo "  FAILED   $label"
    result=1
  elif [ "$(count "$sent" "$channel")" -gt "$(count "$sent_before" "$channel")" ]; then
    echo "  accepted $label"
  else
    echo "  NO REPLY $label"
    result=1
  fi
done

if [ "$result" -eq 0 ]; then
  echo "Every channel accepted the alert. Check that it reached you."
else
  echo "Recent Alertmanager errors:"
  docker compose logs --no-log-prefix --since 2m alertmanager 2>&1 | grep -E 'level=(ERROR|WARN)' | tail -n 5 || true
fi
exit "$result"
