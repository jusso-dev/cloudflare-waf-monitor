#!/bin/sh
# Runs inside the Alertmanager container. Builds the final config from
# alertmanager.yml plus the channels named in NOTIFY_CHANNELS, checks it, and
# then starts Alertmanager.
#
# Usage: entrypoint.sh          render, check and start
#        entrypoint.sh check    render and check only

set -eu
umask 077

BASE=/etc/alertmanager/alertmanager.yml
CONFIG=/tmp/alertmanager.yml
CHANNELS_FILE=/tmp/channels.yml

die() {
  echo "alertmanager config error: $*" >&2
  exit 1
}

# need CHANNEL VAR: fail unless the variable named VAR has a value.
need() {
  eval "value=\${$2:-}"
  [ -n "$value" ] || die "channel '$1' needs $2 to be set in .env"
}

# Print a value as a single-quoted YAML string.
quote() {
  printf "'%s'" "$(printf '%s' "$1" | sed "s/'/''/g")"
}

bearer_auth() {
  [ -n "$1" ] || return 0
  echo "        http_config:"
  echo "          authorization:"
  echo "            credentials: $(quote "$1")"
}

want_ntfy='' want_discord='' want_slack='' want_pushover='' want_email='' want_webhook=''
for channel in $(printf '%s' "${NOTIFY_CHANNELS:-}" | tr ',' ' ' | tr '[:upper:]' '[:lower:]'); do
  case "$channel" in
    ntfy) need ntfy NTFY_TOPIC; want_ntfy=1 ;;
    discord) need discord DISCORD_WEBHOOK_URL; want_discord=1 ;;
    slack) need slack SLACK_WEBHOOK_URL; want_slack=1 ;;
    pushover) need pushover PUSHOVER_USER_KEY; need pushover PUSHOVER_API_TOKEN; want_pushover=1 ;;
    email) need email SMTP_SMARTHOST; need email SMTP_FROM; need email SMTP_TO; want_email=1 ;;
    webhook) need webhook WEBHOOK_URL; want_webhook=1 ;;
    *) die "unknown channel '$channel' in NOTIFY_CHANNELS (use ntfy, discord, slack, pushover, email or webhook)" ;;
  esac
done

{
  if [ -n "$want_ntfy$want_webhook" ]; then
    echo "    webhook_configs:"
  fi
  if [ -n "$want_ntfy" ]; then
    ntfy_url=${NTFY_URL:-https://ntfy.sh}
    echo "      - url: $(quote "${ntfy_url%/}/$NTFY_TOPIC?template=alertmanager")"
    bearer_auth "${NTFY_TOKEN:-}"
  fi
  if [ -n "$want_webhook" ]; then
    echo "      - url: $(quote "$WEBHOOK_URL")"
    bearer_auth "${WEBHOOK_BEARER_TOKEN:-}"
  fi
  if [ -n "$want_discord" ]; then
    echo "    discord_configs:"
    echo "      - webhook_url: $(quote "$DISCORD_WEBHOOK_URL")"
  fi
  if [ -n "$want_slack" ]; then
    echo "    slack_configs:"
    echo "      - api_url: $(quote "$SLACK_WEBHOOK_URL")"
    echo "        send_resolved: true"
  fi
  if [ -n "$want_pushover" ]; then
    echo "    pushover_configs:"
    echo "      - user_key: $(quote "$PUSHOVER_USER_KEY")"
    echo "        token: $(quote "$PUSHOVER_API_TOKEN")"
    # Pushover's default would make every alert an emergency that repeats until
    # acknowledged. Use high priority for critical alerts and normal for the rest.
    # shellcheck disable=SC2016 # Go template, not shell variables
    echo '        priority: '\''{{ if and (eq .Status "firing") (eq .CommonLabels.severity "critical") }}1{{ else }}0{{ end }}'\'
  fi
  if [ -n "$want_email" ]; then
    echo "    email_configs:"
    echo "      - to: $(quote "$SMTP_TO")"
    echo "        from: $(quote "$SMTP_FROM")"
    echo "        smarthost: $(quote "$SMTP_SMARTHOST")"
    echo "        require_tls: ${SMTP_REQUIRE_TLS:-true}"
    echo "        send_resolved: true"
    if [ -n "${SMTP_USERNAME:-}" ]; then
      echo "        auth_username: $(quote "$SMTP_USERNAME")"
      echo "        auth_password: $(quote "${SMTP_PASSWORD:-}")"
    fi
  fi
} > "$CHANNELS_FILE"

if [ -s "$CHANNELS_FILE" ]; then
  grep -q '^    # @CHANNELS@$' "$BASE" \
    || die "the '# @CHANNELS@' line is missing from alertmanager.yml"
  sed -e "/^    # @CHANNELS@\$/r $CHANNELS_FILE" "$BASE" > "$CONFIG"
  echo "notification channels: $NOTIFY_CHANNELS"
else
  cp "$BASE" "$CONFIG"
  echo "NOTIFY_CHANNELS is empty, using alertmanager.yml as it is"
fi

amtool check-config "$CONFIG"

[ "${1:-}" = check ] && exit 0

# An empty cluster address turns off clustering, which a single instance does
# not need.
exec /bin/alertmanager \
  --config.file="$CONFIG" \
  --storage.path=/alertmanager \
  --web.external-url="${ALERTMANAGER_EXTERNAL_URL:-http://localhost:9093}" \
  --cluster.listen-address=
