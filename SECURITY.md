# Security

## Reporting a problem

Please report security problems privately through [GitHub security advisories](https://github.com/jusso-dev/cloudflare-waf-monitor/security/advisories/new), not in a public issue.

For problems in the exporter, Prometheus, Alertmanager or Grafana themselves, report them to that project.

## Running this safely

- **Use a read-only token.** The stack never needs an Edit permission. If a token leaks, roll or delete it in the Cloudflare dashboard.
- **Protect `.env`.** It holds your Cloudflare token, Grafana password and notification secrets. `setup.sh` makes it readable only by you, and git ignores it.
- **Anyone who can use Docker on the host can read these secrets**, because they are passed to the containers as environment variables.
- **Keep the ports private.** Everything listens on `127.0.0.1` by default. Prometheus and Alertmanager have no login. If you need remote access, use a VPN or an authenticating reverse proxy instead of setting `BIND_ADDRESS=0.0.0.0`.
