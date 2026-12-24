# Contributing

Bug reports, fixes and improvements are welcome.

## Before you open a pull request

Run the same checks as CI. They need Docker and jq, but not a Cloudflare token:

```sh
make check
```

You can also run one group at a time: `./scripts/check.sh compose`, `prometheus`, `alertmanager`, `dashboards` or `shell`.

For the report Worker, run `npm install`, `npm run typecheck` and `npm test` in `worker/`.

## Changing things

- **Alert and recording rules.** Add or update a test in `prometheus/tests/cloudflare-waf_test.yml`. Read the comment at the top of `prometheus/rules/cloudflare-recording.yml` first. The exporter's gauges do not behave the way you might expect.
- **Dashboard.** Grafana will not save over a provisioned dashboard. Use "Save as copy", make your changes, then export the JSON over `grafana/dashboards/cloudflare-waf-firewall.json`. Keep the `uid` the same.
- **Image versions.** Pin exact versions in `docker-compose.yml`, never `latest`. When updating the exporter, check that its metric names and labels have not changed.
- **Notification channels.** A new channel needs changes in `alertmanager/entrypoint.sh`, `docker-compose.yml`, `.env.example`, `setup.sh`, `scripts/check.sh` and the README.

Never commit `.env`, tokens or webhook URLs. If you include logs or screenshots, remove zone names and account IDs you would rather keep private.
