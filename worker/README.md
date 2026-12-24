# cloudflare-waf-report

A small Cloudflare Worker that emails you a daily security report covering every zone in your Cloudflare account. It runs entirely on Cloudflare, so there is no server to look after, and it works for zones on every plan, **including Free**.

Each report shows:

- **What needs attention**, at the top, with new problems first: exposed files, DNS records someone could take over, unencrypted traffic, failing sites, and blocked addresses that also got in
- **Traffic**: total requests, how many were permitted, blocked and challenged, and how that compares with the day before, for each zone
- **Most-blocked addresses**: what threat intelligence says about them, and how many of their other requests were let in
- **Settings to fix**, from Cloudflare Security Center and each zone's encryption mode, with what to do about each one
- **Firewall changes**: blocks and rules that were added, changed or removed. Lost protection is also raised at the top
- **What was permitted**: responses, busiest sites, busiest visitors and countries
- **What was stopped**: rules, most attacked sites and countries
- **Anything that could not be checked**, and why

You can also open the same report in a browser, from IP addresses you choose.

It sends reports, not alerts. If you want to know about an attack while it is happening, use the [Docker stack](../README.md) in this repository, or run both.

## Set up

You need [Node.js](https://nodejs.org) 22 or later and a domain on Cloudflare to send from.

1. **Turn on email sending for your domain.** In the Cloudflare dashboard go to **Compute > Email Service > Email Sending**, select **Onboard Domain** and pick your domain. Cloudflare adds the DNS records for you. See [Domain configuration](https://developers.cloudflare.com/email-service/configuration/domains/).

2. **Verify the address that will receive reports.** Go to **Compute > Email Service > Email Routing > Destination Addresses**, add your address, and click the link you are sent. Email to a [verified address](https://developers.cloudflare.com/email-service/configuration/destination-addresses/) is free on every plan. Sending to anyone else needs the Workers Paid plan.

3. **Create a read-only API token** at [API Tokens](https://dash.cloudflare.com/profile/api-tokens). Give it these permissions, on all zones and on your account:

   | Scope | Permission | Access | Used for |
   | --- | --- | --- | --- |
   | Zone | Zone | Read | Finding your zones |
   | Zone | Analytics | Read | Traffic and firewall events |
   | Zone | Zone Settings | Read | Checking the encryption mode |
   | Zone | Zone Security Center Insights | Read | Settings to fix |
   | Account | Account Security Center Insights | Read | Settings to fix |
   | Account | Account Firewall Access Rules | Read | Blocks that cover every zone. If your login does not offer it, the next one is enough |
   | Zone | Firewall Services | Read | Blocks on single zones |
   | Zone | Zone WAF | Read | Recording changes to firewall rules |

   Only the first two are essential. Without the others, the report lists what it could not check.

4. **Deploy it:**

   ```sh
   cd worker
   npm install
   cp .env.example .env     # then fill it in
   npx cf auth login
   npm run deploy
   ```

   This uploads the values in `.env` to Cloudflare as encrypted secrets and prints the address of your Worker.

5. **Check that it works.** Open that address in a browser and select **Email this report now**. If you see "Not allowed", the page shows your IP address. Add it to `ALLOWED_IPS` in `.env` and deploy again.

A new schedule can take up to 15 minutes to become active.

## Settings

These are in `cloudflare.config.ts`. Run `npm run deploy` after changing them. To leave the file alone, set environment variables with the same names when you deploy, such as `TIME_ZONE=Australia/Sydney npm run deploy`. For the schedule, the name is `SCHEDULE`.

| Setting | Default | Notes |
| --- | --- | --- |
| `schedule` | `0 21 * * *` | When to send, as a cron expression in UTC |
| `REPORT_NAME` | empty | Whose report it is. Shown in the subject and title |
| `REPORT_HOURS` | `24` | How many hours each report covers, up to 360 |
| `TIME_ZONE` | `UTC` | Time zone for dates in the report, such as `Australia/Sydney` |
| `MAX_EVENTS` | `3000` | How many firewall events to read from Free zones. See [Good to know](#good-to-know) |

For a weekly report, set `schedule` to `0 21 * * 1` and `REPORT_HOURS` to `168`.

The private values are in `.env`, which explains each one. Separate several `EMAIL_TO` addresses with commas. Run `npm run deploy` after changing these too.

You can also send a report from the command line, from an allowed address:

```sh
curl -X POST https://YOUR-WORKER-ADDRESS/send
```

### Who can open the page

`ALLOWED_IPS` lists the IP addresses and ranges that can open the report or send it, separated by commas. For example:

```sh
ALLOWED_IPS=203.0.113.7,198.51.100.0/24,2001:db8:1:2::/64
```

- This is not a login. Anyone on an allowed network can see the report, unless you [add a login](#add-a-login) as well.
- If your connection uses IPv6, allow your whole network (usually a `/64`), because devices change address often.
- Home connections can change IP address. If the page stops opening, it shows your new address so you can update the list.
- Leave `ALLOWED_IPS` empty to turn the page off. Reports are still emailed.

### Add a login

The report lists your weak spots, so it is worth asking people to sign in too. [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/applications/configure-apps/self-hosted-public-app/) does this without any change to the Worker, and is free for small teams:

1. In the Cloudflare dashboard, open **Zero Trust > Access > Applications** and add a **self-hosted** application.
2. Set its hostname to your Worker's address, such as `cloudflare-waf-report.YOUR-SUBDOMAIN.workers.dev`.
3. Add an **Allow** policy that lists the email addresses that may see the report.

People then need to be on an allowed network and signed in. Scheduled emails are not affected, but the `curl` command above stops working, because it cannot sign in.

### Past results

Every scheduled report is also saved to a [D1](https://developers.cloudflare.com/d1/) database, which is created the first time you deploy and has the same name as the Worker. Reports that you view or send by hand are not saved, because they overlap the scheduled ones. Nothing is deleted automatically. A year of daily reports takes up only a few megabytes.

There is one row for each report, with its totals in columns and everything else as JSON in `data`: zones, attackers, findings, failing sites, rules, countries, and what needed attention. Ordinary visitors' IP addresses are not kept.

Run these in the dashboard, under **Storage & databases > D1**, in the database's **Console** tab.

Totals for each month:

```sql
SELECT substr(period_end, 1, 7) AS month, count(*) AS days,
	sum(requests) AS requests, sum(permitted) AS permitted, sum(blocked) AS blocked
FROM reports GROUP BY month ORDER BY month
```

Busiest sites over the last 30 reports:

```sql
SELECT zone.value ->> 'name' AS site, sum(zone.value ->> 'requests') AS requests,
	sum(zone.value ->> 'blocked') AS blocked, sum(zone.value ->> 'serverErrors') AS server_errors
FROM (SELECT data FROM reports ORDER BY period_end DESC LIMIT 30), json_each(data, '$.zones') AS zone
GROUP BY site ORDER BY requests DESC
```

Addresses that keep coming back:

```sql
SELECT attacker.value ->> 'address' AS address, count(*) AS days,
	sum(attacker.value ->> 'blocked') AS blocked, sum(attacker.value ->> 'permitted') AS let_in
FROM reports, json_each(data, '$.attackers') AS attacker
GROUP BY address ORDER BY days DESC, blocked DESC LIMIT 20
```

#### Firewall changes

Each scheduled report also compares the firewall with the one before, and saves every difference to `firewall_changes`: IP Access Rules, custom rules, rate limiting rules and managed rulesets that were added, changed or removed.

```sql
SELECT at, zone, kind, change, name, coalesce(after, before) ->> 'notes' AS notes
FROM firewall_changes ORDER BY at DESC LIMIT 50
```

- `before` and `after` hold the full rule as JSON, so you can see exactly what was edited.
- `at` is when Cloudflare says the change was made. Cloudflare does not say when a rule was deleted, so for those it is when the report noticed.
- Rules that were there before the first report are marked `existing`. Blocks are marked `added`, with their real date.
- Changes that were made and undone between two reports are not seen. Neither is who made a change. Cloudflare's audit log has both.
- Rules are stored as written, so do not put passwords or secret header values in them.

### Reporting on more than one account

Deploy a separate copy for each account, each with its own token. Their data and past results stay apart, and each sends its own email. Give every copy its own name, and leave a few minutes between their schedules so that they do not share the rate limits of the threat intelligence services:

```sh
WORKER_NAME=waf-report-example REPORT_NAME="Example Pty Ltd" SCHEDULE="15 21 * * *" \
  npx cf deploy --secrets-file .env.example-pty-ltd
```

Limit each token to one account. A token that can read several will put all of their zones in one report.

### Threat intelligence

Each service is optional. Set its values in `.env` to turn it on.

| Service | Settings | What it adds |
| --- | --- | --- |
| [AbuseIPDB](https://www.abuseipdb.com) | `ABUSEIPDB_API_KEY` | Abuse score, number of reports, network owner |
| [Shodan](https://www.shodan.io) | `SHODAN_API_KEY` | Network owner, open ports, and tags such as VPN or compromised |
| Your own | `INTEL_NAME`, `INTEL_URL`, `INTEL_KEY` | Your verdict on each address |

The report looks up the 15 addresses that Cloudflare blocked most. An address counts as hostile when AbuseIPDB scores it 75% or more, Shodan tags it as compromised or running malware, or your own service calls it malicious.

**Privacy.** AbuseIPDB and Shodan are only sent addresses that Cloudflare blocked at least 10 times in the period. Your own addresses (`ALLOWED_IPS`) are never sent anywhere. Ordinary visitors are only checked against your own service, up to 100 of the busiest.

#### Your own lookup service

The Worker sends one `POST` request to `INTEL_URL`, with `INTEL_KEY` as a bearer token:

```json
{ "observables": [{ "type": "ipv4", "value": "203.0.113.7" }], "include": ["reputation", "network"] }
```

It expects this reply. `classification` is `malicious`, `suspicious`, `benign` or `unknown`:

```json
{ "results": [{ "input": "203.0.113.7", "reputation": { "classification": "malicious" }, "network": { "as_org": "Example Hosting" } }] }
```

## Good to know

- **The Workers Free plan suits about 7 zones.** It allows [50 outgoing requests and 10 ms of CPU time](https://developers.cloudflare.com/workers/platform/limits/) per run. Each zone takes about 5 requests, and each threat intelligence service takes up to 15. With more zones, use the Workers Paid plan.
- **Rule counts can be partial on busy Free zones.** Cloudflare has no ready-made counts of rules for Free zones, so the Worker reads their newest events one at a time, up to `MAX_EVENTS` shared between them. The report says when it ran out. Every other figure is complete. On Workers Paid you can raise `MAX_EVENTS` to `100000`.
- **Blocks are recognised when they cover every zone**, through an **IP Access Rule** for the whole account or one on each zone. An address blocked on only some zones, or in another way such as a custom rule, can still be suggested.
- **Exposed files are a prompt to check, not proof.** The report looks for paths that attackers commonly try, such as `/.env`, where a site answered with something other than a web page.
- **Figures can differ slightly from the dashboard.** Cloudflare samples busy zones and estimates the totals. One request can also cause several events.
- **If a report cannot be produced, you get an email saying why.** If no email arrives at all, check the Worker's logs in the Cloudflare dashboard. The usual cause is `EMAIL_FROM` being on a domain that is not set up for sending.

## Development

```sh
npm test            # runs in the Workers runtime, with no network access or token needed
npm run typecheck
npm run dev         # runs locally with the values in .env, and saves emails to files instead of sending them
```

To open the page while running locally, add `127.0.0.1` to `ALLOWED_IPS`.

## Remove it

Delete the `cloudflare-waf-report` Worker in the Cloudflare dashboard, then its D1 database and its API token.
