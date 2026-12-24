# cloudflare-waf-monitor

Self-hosted monitoring for Cloudflare WAF and firewall activity. It finds your zones automatically, shows what is being blocked and challenged, and sends you an alert when something looks wrong.

There are two versions. Use either one, or both:

| | Docker stack (this page) | [Report Worker](worker/README.md) |
| --- | --- | --- |
| Runs on | Your own machine, in Docker Compose | Cloudflare Workers, with no server |
| Gives you | A live dashboard, and alerts within minutes | A daily report by email, covering traffic, risks and threat intelligence |
| Free plan zones | No | Yes |
| Source IP addresses | No | Yes |

The Docker stack is made of [lablabs/cloudflare-exporter](https://github.com/lablabs/cloudflare-exporter), Prometheus, Alertmanager and Grafana. The dashboard and alert rules load on first start, with nothing to import by hand.

> **The Docker stack does not monitor zones on Cloudflare's Free plan.** The exporter only collects WAF events from zones on Pro or higher. See [Free and paid plans](#free-and-paid-plans) before you install.

## Quickstart

You need Docker with the Compose plugin, and a [read-only Cloudflare API token](#create-a-cloudflare-api-token).

```sh
git clone https://github.com/jusso-dev/cloudflare-waf-monitor.git
cd cloudflare-waf-monitor
./setup.sh
```

`setup.sh` asks for your token, checks it, lists which zones will be monitored, sets up notifications and starts the stack. You can run it again at any time to change something.

Then open Grafana at <http://localhost:3000>. The user is `admin` and the password is `GRAFANA_ADMIN_PASSWORD` in `.env`. The dashboard is the home page. The first data takes about 5 minutes to appear.

To confirm that notifications reach you:

```sh
./test-alert.sh
```

### Without the setup script

```sh
cp .env.example .env
# Edit .env: set CF_API_TOKEN and GRAFANA_ADMIN_PASSWORD
docker compose up -d
```

## Create a Cloudflare API token

1. Open [API Tokens](https://dash.cloudflare.com/profile/api-tokens) in your Cloudflare profile and select **Create Token**.
2. Start from scratch with a custom token.
3. Add these permissions. All of them are **Read**.

   | Scope | Permission | Why | Needed? |
   | --- | --- | --- | --- |
   | Zone | Zone | Find your zones | Yes |
   | Zone | Analytics | Read firewall and traffic data | Yes |
   | Zone | Firewall Services | Read the names of zone rules | Yes |
   | Account | Account Rulesets | Read the names of account rules | Yes |
   | Account | Account Settings | Find your accounts automatically | Recommended |
   | Account | Account Analytics | Lets the `CloudflareApiErrors` alert work | Recommended |

4. Apply the zone permissions to all zones, and the account permissions to your account.
5. Create the token and paste it into `setup.sh`. Cloudflare only shows it once.

Without **Account Settings: Read**, the exporter cannot list your accounts and finds no zones. In that case set `CF_ACCOUNTS` to your account ID. `setup.sh` does this for you if `jq` is installed. Account-owned tokens always need `CF_ACCOUNTS`.

Cloudflare's own guide is [Create an API token](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/).

## Free and paid plans

Cloudflare offers firewall events through two datasets, and [their availability depends on the zone's plan](https://developers.cloudflare.com/analytics/graphql-api/limits/#dataset-availability-by-plan):

| Dataset | Free | Pro | Business | Enterprise |
| --- | --- | --- | --- | --- |
| `firewallEventsAdaptive` (individual events) | Yes | Yes | Yes | Yes |
| `firewallEventsAdaptiveGroups` (counts), per zone | No | Yes | Yes | Yes |
| `firewallEventsAdaptiveGroups` (counts), per account | No | No | No | Yes |

The exporter uses only the second dataset, one zone at a time. That means:

- **Pro, Business and Enterprise zones** work fully. You do not need an Enterprise account.
- **Free zones are skipped completely**, including their traffic figures. The exporter's `FREE_TIER` option does not help. It turns off zone metrics altogether, so this stack keeps it set to `false`.

For Free zones, use the [report Worker](worker/README.md). It reads `firewallEventsAdaptive`, so it covers every plan, but it sends a daily report rather than alerts. You can also look at [Security Events](https://developers.cloudflare.com/waf/analytics/security-events/) in the Cloudflare dashboard.

If you have a mix of plans, your paid zones are monitored and your Free zones are ignored. If every zone is on the Free plan, the `CloudflareNoZoneData` alert will fire, because there is nothing to monitor.

### Metrics used

Every `cloudflare_zone_` metric below needs Pro or higher.

| Metric | Used for |
| --- | --- |
| `cloudflare_zone_firewall_events_count` | Blocks, challenges, managed and OWASP hits. Labels: `zone`, `account`, `action`, `source`, `rule`, `host`, `country` |
| `cloudflare_zone_threats_country` | Threats by zone |
| `cloudflare_zone_requests_total`, `cloudflare_zone_bandwidth_total` | Traffic, and detecting when data stops updating |
| `cloudflare_zone_requests_asn` | Top networks |
| `cloudflare_r2_traffic_scrape_timestamp_seconds` | Detecting API failures. This one is per account, not per zone |

### What it cannot show

- **Source IP addresses.** The exporter does not collect them. The report Worker does, and the dashboard links to Security Events, which also shows them.
- **Networks (ASNs) for blocked requests.** The network panel covers all traffic, not only blocks.
- **Bot scores.** There is no bot score metric. Bot Fight Mode and Bot Management actions do appear, as the `botFight` and `botManagement` services.
- **Some rule names.** Names are looked up for custom and managed rules only. Rate limiting, Bot Fight Mode and similar products appear as `unnamed`, with the service shown beside them.

### Logpush

This stack does not use [Logpush](https://developers.cloudflare.com/logs/logpush/). It polls the API once a minute and stores counts, not individual requests. If you need full detail for each event, such as IP address, path and user agent, Logpush can send the [firewall events dataset](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/zone/firewall_events/) to your own storage. Check Cloudflare's [pricing](https://developers.cloudflare.com/logs/logpush/pricing/) first.

## Alerts

| Alert | Fires when | Severity |
| --- | --- | --- |
| `CloudflareWafBlockFlood` | A zone has over 1,000 blocks in 5 minutes | critical |
| `CloudflareWafBlockSpike` | A zone has over 50 blocks in 5 minutes, and over 5 times its 6 hour average | warning |
| `CloudflareWafHighBlockRateZone` | A zone averages over 20 blocks a minute, for 15 minutes | warning |
| `CloudflareWafHighBlockRateRule` | One rule averages over 10 blocks a minute, for 15 minutes | warning |
| `CloudflareHighChallengeRate` | A zone averages over 10 challenges a minute, for 10 minutes | warning |
| `CloudflareManagedWafHits` | A managed rule matches over 25 requests in 15 minutes | info |
| `CloudflareOwaspHits` | The OWASP ruleset matches over 10 requests in 15 minutes | info |
| `CloudflareExporterDown` | Prometheus cannot reach the exporter for 3 minutes | critical |
| `CloudflareExporterScrapeFailures` | Under 90% of scrapes worked in the last 30 minutes | warning |
| `CloudflareNoZoneData` | The exporter is running but has returned no zones for 15 minutes | warning |
| `CloudflareZoneDataStale` | No zone has had new data for 30 minutes | warning |
| `CloudflareApiErrors` | Account queries worked before, but have failed for over 10 minutes | warning |

The spike alert needs an hour of history before it starts working.

### Changing thresholds

1. Open `prometheus/alerts/cloudflare-waf.yml`. Each number you might want to change is marked `# threshold`.
2. Edit it.
3. Run `make reload`.

The defaults suit small sites. If you get too many alerts, raise the numbers in the noisy rule. To turn a rule off, delete it.

`make check` validates your edits. It also runs tests that expect the default numbers, so those tests will fail if you change a threshold they cover.

### How often you are notified

Alerts for the same zone are combined into one message. While a problem continues, you are reminded every 2 hours for critical alerts, every 12 hours for warnings and once a day for info. When the exporter is down, or a zone is being flooded, the lesser alerts it causes are muted. All of this is set in `alertmanager/alertmanager.yml`.

## Notifications

Run `./setup.sh`, or set `NOTIFY_CHANNELS` in `.env` and fill in the values for each channel. You can use several at once, for example `NOTIFY_CHANNELS=ntfy,email`.

| Channel | Settings | Where to get them |
| --- | --- | --- |
| `ntfy` | `NTFY_TOPIC`, and optionally `NTFY_URL` and `NTFY_TOKEN` | Pick any topic name and subscribe to it in the [ntfy](https://ntfy.sh) app. On the public server, anyone who knows the name can read it. A self-hosted server must support [message templates](https://docs.ntfy.sh/publish/#message-templating) |
| `discord` | `DISCORD_WEBHOOK_URL` | Server Settings > Integrations > Webhooks |
| `slack` | `SLACK_WEBHOOK_URL` | [Incoming webhooks](https://api.slack.com/messaging/webhooks) |
| `pushover` | `PUSHOVER_USER_KEY`, `PUSHOVER_API_TOKEN` | [Pushover](https://pushover.net) user page, and an application you create there |
| `email` | `SMTP_SMARTHOST`, `SMTP_FROM`, `SMTP_TO`, and usually `SMTP_USERNAME` and `SMTP_PASSWORD` | Your mail provider. Many need an app password |
| `webhook` | `WEBHOOK_URL`, and optionally `WEBHOOK_BEARER_TOKEN` | Any service that accepts [Alertmanager's JSON](https://prometheus.io/docs/alerting/latest/configuration/#webhook_config) |

After editing `.env` by hand, apply it with `docker compose up -d`, then run `./test-alert.sh`.

For anything more specific, such as sending critical alerts to a different place, leave `NOTIFY_CHANNELS` empty and edit `alertmanager/alertmanager.yml` directly. It has commented examples for each channel.

## Settings

Every setting is explained in [.env.example](.env.example). The ones you are most likely to change:

| Setting | Default | Notes |
| --- | --- | --- |
| `PROMETHEUS_RETENTION_TIME` | `30d` | How long to keep metrics |
| `PROMETHEUS_RETENTION_SIZE` | `5GB` | Upper limit on disk use for metrics |
| `BIND_ADDRESS` | `127.0.0.1` | Which address the web interfaces listen on. Prometheus and Alertmanager have no login, so keep them private |
| `CF_EXCLUDE_ZONES` | empty | Zone IDs to ignore |
| `GRAFANA_PORT`, `PROMETHEUS_PORT`, `ALERTMANAGER_PORT` | `3000`, `9090`, `9093` | Change these if a port is taken. Update the matching `_EXTERNAL_URL` too |

## Commands

| Command | What it does |
| --- | --- |
| `make setup` | Run the setup script |
| `make up`, `make down` | Start or stop the stack. Stopping keeps your data |
| `make status`, `make logs` | Show container health, or follow the logs |
| `make reload` | Apply edits to alert rules or `alertmanager.yml` |
| `make test-alert` | Send a test notification |
| `make check` | Validate every config file |
| `make clean` | Stop the stack and delete all stored data. Asks first |

## Troubleshooting

**The dashboard is empty.** Wait 5 minutes after the first start, then run `./setup.sh --check` to test the token and list your zones. The exporter also logs every API error:

```sh
docker compose logs cloudflare-exporter
```

- `Invalid request headers` or `Authentication error`: the token is wrong, expired or missing a permission.
- `does not have access to the path`: the zone's plan does not include that dataset. If it names load balancing, Logpush or health checks, you can ignore it. The exporter always asks for those, whether you use them or not.
- `rate limiter budget depleted`: see "Lots of zones" below.
- No errors but no zones: set `CF_ACCOUNTS`, and check that the zones are not all on the Free plan.

**The numbers do not match the Cloudflare dashboard.** Expect small differences. Data is about 5 minutes behind, Cloudflare samples busy zones, and one request can raise several events. The exporter also keeps reporting a zone's last active minute after it goes quiet. The rules in `prometheus/rules/cloudflare-recording.yml` correct for that, but if a zone has two active minutes in a row with exactly the same counts, the second is missed. For your own queries, use `cloudflare:firewall_events:new`, not the raw metric:

```promql
sum by (zone, rule) (sum_over_time(cloudflare:firewall_events:new{outcome="blocked"}[1h]))
```

**OWASP hits show up as managed rule hits.** The two are told apart by rule name. If the exporter cannot look up the name, the event is counted as a managed rule called `unnamed`. Check that the token has Firewall Services: Read and Account Rulesets: Read.

**No notifications arrive.** Run `./test-alert.sh`. It reports whether each channel accepted the message, and shows recent errors. If Alertmanager keeps restarting, `docker compose logs alertmanager` says which setting is missing.

**The Grafana password does not work.** `GRAFANA_ADMIN_PASSWORD` is only read the first time Grafana starts. To change it later:

```sh
docker compose exec grafana grafana cli admin reset-admin-password 'new-password'
```

**Lots of zones.** Cloudflare allows [300 GraphQL queries every 5 minutes](https://developers.cloudflare.com/analytics/graphql-api/limits/#user-limits). Each minute the exporter makes about 5 for every 10 paid zones, plus 3 for each account. That is enough for roughly 100 zones. Past that, exclude some with `CF_EXCLUDE_ZONES`.

**The exporter shows no health status.** That is expected. Its image contains nothing that could run a health check, so Prometheus watches it instead.

## Updating

```sh
git pull
docker compose up -d
```

Image versions are pinned in `docker-compose.yml`, so they only change when you pull an update or edit them yourself.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE). The container images have their own licences. This project is not affiliated with Cloudflare.
