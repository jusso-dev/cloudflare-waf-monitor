#!/usr/bin/env bash
# Sets up the Cloudflare WAF monitoring stack: fills in .env, checks the
# Cloudflare token, sets up notifications, validates everything and starts it.
# Safe to run again. Press Enter at any prompt to keep the current value.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

ENV_FILE=.env
CF_API=https://api.cloudflare.com/client/v4
FREE_PLAN_ID=0feeeeeeeeeeeeeeeeeeeeeeeeeeeeee

usage() {
  cat <<'USAGE'
Usage: ./setup.sh [options]

  --check      Validate the current .env without prompting, changing or starting
               anything
  --no-start   Do everything except start the stack
  --offline    Skip the Cloudflare API checks
  -h, --help   Show this help
USAGE
}

check_only='' no_start='' offline=''
while [ $# -gt 0 ]; do
  case "$1" in
    --check) check_only=1 ;;
    --no-start) no_start=1 ;;
    --offline) offline=1 ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

heading() { printf '\n== %s\n' "$*"; }
info() { printf '   %s\n' "$*"; }
warn() { printf '   WARNING: %s\n' "$*" >&2; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

# --- Reading and writing .env ----------------------------------------------

env_get() {
  local line value
  line=$(grep -E "^$1=" "$ENV_FILE" | tail -n 1) || return 0
  value=${line#*=}
  value=${value%$'\r'}
  case "$value" in
    \'*\') value=${value#\'}; value=${value%\'}; value=$(printf '%s' "$value" | sed "s/\\\\'/'/g") ;;
    \"*\") value=${value#\"}; value=${value%\"} ;;
    *) value=$(printf '%s' "$value" | sed -e 's/[[:space:]]#.*$//' -e 's/[[:space:]]*$//') ;;
  esac
  printf '%s' "$value"
}

# Values are single-quoted so that $ and # are taken literally.
env_set() {
  local tmp quoted
  quoted="'$(printf '%s' "$2" | sed "s/'/\\\\'/g")'"
  tmp=$(mktemp .env.XXXXXX)
  KEY="$1" QUOTED="$quoted" awk '
    BEGIN { key = ENVIRON["KEY"]; quoted = ENVIRON["QUOTED"] }
    index($0, key "=") == 1 { if (!done) print key "=" quoted; done = 1; next }
    { print }
    END { if (!done) print key "=" quoted }
  ' "$ENV_FILE" > "$tmp"
  mv "$tmp" "$ENV_FILE"
}

# --- Prompts ----------------------------------------------------------------

# ask KEY "Question" [suggestion]: prompt for a value and save it to .env.
ask() {
  local current reply
  current=$(env_get "$1")
  current=${current:-${3:-}}
  read -r -p "   $2${current:+ [$current]}: " reply || true
  env_set "$1" "${reply:-$current}"
}

# As ask, but hides what is typed and never shows the current value.
ask_secret() {
  local current reply
  current=$(env_get "$1")
  read -r -s -p "   $2${current:+ [press Enter to keep the current value]}: " reply || true
  echo
  env_set "$1" "${reply:-$current}"
}

confirm() {
  local reply
  read -r -p "   $1 [Y/n]: " reply || true
  case "$reply" in [Nn]*) return 1 ;; esac
}

random_string() {
  head -c 1024 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | cut -c "1-$1"
}

has_channel() {
  case ",$(env_get NOTIFY_CHANNELS | tr -d ' ' | tr '[:upper:]' '[:lower:]')," in
    *",$1,"*) return 0 ;;
  esac
  return 1
}

# --- Cloudflare checks ------------------------------------------------------

# cf_get PATH: sets cf_status and cf_body. The token goes to curl on standard
# input so that it does not show up in the process list.
cf_get() {
  local response
  response=$(printf 'header = "Authorization: Bearer %s"\n' "$token" \
    | curl -sS --max-time 20 -K - -w '\n%{http_code}' "$CF_API/$1" 2>/dev/null) || true
  cf_status=${response##*$'\n'}
  cf_body=${response%$'\n'*}
}

check_cloudflare() {
  local page=1 pages=1 zones='' total free account_ids
  cf_get "zones?per_page=50&page=1"
  case "$cf_status" in
    200) info "Cloudflare accepted the token." ;;
    400 | 401 | 403) die "Cloudflare rejected the token (HTTP $cf_status). Check that it was copied in full, has not expired, and has Zone:Read." ;;
    *) warn "Could not reach the Cloudflare API, so the token was not checked."; return 0 ;;
  esac

  if ! command -v jq >/dev/null 2>&1; then
    info "Install jq to have this script list which zones will be monitored."
    return 0
  fi

  pages=$(jq -r '.result_info.total_pages // 1' <<<"$cf_body")
  while :; do
    zones+=$(jq -r '.result[] | [.name, .plan.id, .plan.name, .account.id] | @tsv' <<<"$cf_body")$'\n'
    page=$((page + 1))
    [ "$page" -le "$pages" ] || break
    cf_get "zones?per_page=50&page=$page"
    [ "$cf_status" = 200 ] || { warn "Could not list every zone (HTTP $cf_status)."; break; }
  done
  zones=$(sed '/^$/d' <<<"$zones")
  [ -n "$zones" ] || die "The token is valid but cannot see any zones. Set its zone resources to include your zones."

  total=$(wc -l <<<"$zones" | tr -d ' ')
  free=$(awk -F '\t' -v id="$FREE_PLAN_ID" '$2 == id' <<<"$zones" | wc -l | tr -d ' ')
  info "Zones this token can see:"
  awk -F '\t' -v id="$FREE_PLAN_ID" '{ printf "     %-40s %-18s %s\n", $1, $3, ($2 == id ? "NOT monitored" : "monitored") }' <<<"$zones"
  if [ "$free" -gt 0 ]; then
    warn "$free of $total zones are on the Free plan. The exporter cannot collect WAF events for Free zones, but the report Worker can. See worker/README.md."
  fi

  # Without Account Settings:Read the exporter cannot list accounts, and then
  # finds no zones. Naming the accounts in CF_ACCOUNTS avoids that.
  if [ -z "$(env_get CF_ACCOUNTS)" ]; then
    cf_get "accounts?per_page=50"
    if [ "$cf_status" != 200 ] || [ "$(jq '.result | length' <<<"$cf_body")" -eq 0 ]; then
      account_ids=$(cut -f 4 <<<"$zones" | sort -u | paste -sd , -)
      if [ -n "$check_only" ]; then
        warn "This token cannot list accounts. Set CF_ACCOUNTS=$account_ids in .env."
      else
        env_set CF_ACCOUNTS "$account_ids"
        info "This token cannot list accounts, so CF_ACCOUNTS has been set from your zones."
      fi
    fi
  fi
}

# --- Main -------------------------------------------------------------------

heading "Checking requirements"
command -v docker >/dev/null 2>&1 || die "Docker is not installed. See https://docs.docker.com/get-docker/"
docker compose version >/dev/null 2>&1 || die "The Docker Compose plugin is not installed. See https://docs.docker.com/compose/install/"
docker info >/dev/null 2>&1 || die "Docker is installed but not running, or you do not have permission to use it."
info "Docker and Compose are ready."

if [ ! -f "$ENV_FILE" ]; then
  [ -z "$check_only" ] || die "There is no .env file. Run ./setup.sh without --check to create one."
  (umask 077 && cp .env.example "$ENV_FILE")
  info "Created .env from .env.example."
fi
[ -n "$check_only" ] || chmod 600 "$ENV_FILE"

interactive=''
if [ -z "$check_only" ] && [ -t 0 ]; then interactive=1; fi

heading "Cloudflare"
if [ -n "$interactive" ]; then
  if [ -z "$(env_get CF_API_TOKEN)" ]; then
    info "You need a read-only API token. README.md lists the steps and permissions."
    info "Create one at https://dash.cloudflare.com/profile/api-tokens"
  fi
  ask_secret CF_API_TOKEN "Cloudflare API token"
fi
token=$(env_get CF_API_TOKEN)
[ -n "$token" ] || die "CF_API_TOKEN is empty. Set it in .env, then run this again."
case "$token" in *[!A-Za-z0-9_-]*) die "CF_API_TOKEN contains characters that are not valid in a Cloudflare token. Check for stray spaces or quotes." ;; esac
if [ -n "$offline" ]; then
  info "Skipping the Cloudflare API checks (--offline)."
elif ! command -v curl >/dev/null 2>&1; then
  warn "curl is not installed, so the token was not checked."
else
  check_cloudflare
fi

heading "Grafana"
if [ -z "$(env_get GRAFANA_ADMIN_PASSWORD)" ]; then
  [ -z "$check_only" ] || die "GRAFANA_ADMIN_PASSWORD is empty. Set it in .env."
  env_set GRAFANA_ADMIN_PASSWORD "$(random_string 24)"
  info "Generated an admin password and saved it in .env as GRAFANA_ADMIN_PASSWORD."
else
  info "Admin password is set."
fi

heading "Notifications"
if [ -n "$interactive" ]; then
  info "Channels: ntfy, discord, slack, pushover, email, webhook"
  info "Enter one or more, separated by commas, or 'none'."
  ask NOTIFY_CHANNELS "Channels" none
  if [ "$(env_get NOTIFY_CHANNELS)" = none ]; then env_set NOTIFY_CHANNELS ''; fi

  if has_channel ntfy; then
    ask NTFY_URL "ntfy server" https://ntfy.sh
    ask NTFY_TOPIC "ntfy topic (keep it hard to guess)" "cf-waf-$(random_string 12)"
    ask_secret NTFY_TOKEN "ntfy access token (leave empty if the topic is open)"
  fi
  if has_channel discord; then ask_secret DISCORD_WEBHOOK_URL "Discord webhook URL"; fi
  if has_channel slack; then ask_secret SLACK_WEBHOOK_URL "Slack webhook URL"; fi
  if has_channel pushover; then
    ask_secret PUSHOVER_USER_KEY "Pushover user key"
    ask_secret PUSHOVER_API_TOKEN "Pushover application token"
  fi
  if has_channel email; then
    ask SMTP_SMARTHOST "SMTP server and port, such as smtp.example.com:587"
    ask SMTP_FROM "Send from"
    ask SMTP_TO "Send to"
    ask SMTP_USERNAME "SMTP username (leave empty for none)"
    ask_secret SMTP_PASSWORD "SMTP password (leave empty for none)"
  fi
  if has_channel webhook; then
    ask_secret WEBHOOK_URL "Webhook URL"
    ask_secret WEBHOOK_BEARER_TOKEN "Webhook bearer token (leave empty for none)"
  fi
fi
channels=$(env_get NOTIFY_CHANNELS)
if [ -n "$channels" ]; then
  info "Channels turned on: $channels"
else
  warn "No notification channel is set. Alerts will only show in Grafana and Alertmanager."
fi

heading "Validating (the first run downloads the images)"
docker compose config --quiet || die "docker-compose.yml or .env is not valid. See the message above."
info "Compose file: OK"
output=$(docker compose run --rm --no-deps -T alertmanager check 2>&1) \
  || die "The Alertmanager config is not valid:"$'\n'"$output"
info "Alertmanager config: OK"
output=$(docker compose run --rm --no-deps -T --entrypoint promtool prometheus check config /etc/prometheus/prometheus.yml 2>&1) \
  || die "The Prometheus config is not valid:"$'\n'"$output"
info "Prometheus config and rules: OK"

if [ -n "$check_only" ]; then
  heading "All checks passed"
  exit 0
fi

start=''
if [ -z "$no_start" ] && [ -n "$interactive" ]; then
  heading "Ready"
  if confirm "Start the stack now?"; then start=1; fi
fi
if [ -z "$start" ]; then
  heading "Setup complete"
  info "Start the stack with: docker compose up -d"
  exit 0
fi

docker compose up -d --wait --wait-timeout 180 \
  || die "Something did not start properly. Check: docker compose ps, then docker compose logs"

heading "Running"
info "Grafana:      $(env_get GRAFANA_EXTERNAL_URL)  (user $(env_get GRAFANA_ADMIN_USER), password in .env)"
info "Prometheus:   $(env_get PROMETHEUS_EXTERNAL_URL)"
info "Alertmanager: $(env_get ALERTMANAGER_EXTERNAL_URL)"
info ""
info "Cloudflare data takes about 5 minutes to appear."
if [ -n "$channels" ]; then info "Send yourself a test notification with: ./test-alert.sh"; fi
