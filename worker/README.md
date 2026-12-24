# cloudflare-waf-report

A small Cloudflare Worker that emails you a daily summary of what Cloudflare blocked and challenged across your zones. It runs entirely on Cloudflare, so there is no server to look after, and it works for zones on every plan, **including Free**.

Each report shows:

- how many requests were blocked and challenged, and how that compares with the day before
- the same figures for each zone
- the rules, source IP addresses, countries and hosts behind the most events
- any zone that could not be read, and why

You can also open the same report in a browser, from IP addresses you choose.

It sends reports, not alerts. If you want to know about an attack while it is happening, use the [Docker stack](../README.md) in this repository, or run both.

## Set up

You need [Node.js](https://nodejs.org) 22 or later and a domain on Cloudflare to send from.

1. **Turn on email sending for your domain.** In the Cloudflare dashboard go to **Compute > Email Service > Email Sending**, select **Onboard Domain** and pick your domain. Cloudflare adds the DNS records for you. See [Domain configuration](https://developers.cloudflare.com/email-service/configuration/domains/).

2. **Verify the address that will receive reports.** Go to **Compute > Email Service > Email Routing > Destination Addresses**, add your address, and click the link you are sent. Email to a [verified address](https://developers.cloudflare.com/email-service/configuration/destination-addresses/) is free on every plan. Sending to anyone else needs the Workers Paid plan.

3. **Create a read-only API token** at [API Tokens](https://dash.cloudflare.com/profile/api-tokens), with these permissions on all zones:

   | Scope | Permission | Access |
   | --- | --- | --- |
   | Zone | Zone | Read |
   | Zone | Analytics | Read |

4. **Deploy it:**

   ```sh
   cd worker
   npm install
   cp .env.example .env     # then fill in all four values
   npx cf auth login
   npm run deploy
   ```

   This uploads the values in `.env` to Cloudflare as encrypted secrets and prints the address of your Worker.

5. **Check that it works.** Open that address in a browser and select **Email this report now**. If you see "Not allowed", the page shows your IP address. Add it to `ALLOWED_IPS` in `.env` and deploy again.

A new schedule can take up to 15 minutes to become active.

## Settings

These are in `cloudflare.config.ts`. Run `npm run deploy` after changing them.

| Setting | Default | Notes |
| --- | --- | --- |
| `schedule` | `0 21 * * *` | When to send, as a cron expression in UTC |
| `REPORT_HOURS` | `24` | How many hours each report covers, up to 360 |
| `TIME_ZONE` | `UTC` | Time zone for dates in the report, such as `Australia/Sydney` |
| `MAX_EVENTS` | `3000` | How many events to read from Free zones in each report. See [Good to know](#good-to-know) |

For a weekly report, set `schedule` to `0 21 * * 1` and `REPORT_HOURS` to `168`.

The private values are in `.env`: `CF_API_TOKEN`, `EMAIL_FROM`, `EMAIL_TO` and `ALLOWED_IPS`. Separate several `EMAIL_TO` addresses with commas. Run `npm run deploy` after changing these too.

You can also send a report from the command line, from an allowed address:

```sh
curl -X POST https://YOUR-WORKER-ADDRESS/send
```

### Who can open the page

`ALLOWED_IPS` lists the IP addresses and ranges that can open the report or send it, separated by commas. For example:

```sh
ALLOWED_IPS=203.0.113.7,198.51.100.0/24,2001:db8:1:2::/64
```

- There is no password. Anyone on an allowed network can see the report.
- If your connection uses IPv6, allow your whole network (usually a `/64`), because devices change address often.
- Home connections can change IP address. If the page stops opening, it shows your new address so you can update the list.
- Leave `ALLOWED_IPS` empty to turn the page off. Reports are still emailed.

## Good to know

- **Busy Free zones are only partly counted.** Free zones have no dataset with ready-made counts, so the Worker reads their events one at a time. `MAX_EVENTS` is shared between all your Free zones and both periods, so with 3 Free zones the default reads the newest 500 events from each zone for each period. Past that, the figure is marked with a `+` and the report says so. Zones on Pro and higher are always counted in full.
- **The Workers Free plan suits up to about 48 zones.** It allows [50 outgoing requests and 10 ms of CPU time](https://developers.cloudflare.com/workers/platform/limits/) per run, and each zone takes one request. The default `MAX_EVENTS` is set low to stay within the CPU time. On the Workers Paid plan you can raise it to `100000`.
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

Delete the `cloudflare-waf-report` Worker in the Cloudflare dashboard, then delete its API token.
