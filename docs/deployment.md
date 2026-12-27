# Deployment and upgrades

See the [quick start](../README.md#quick-start) to run the container.

## Requirements

| Requirement | Notes |
| --- | --- |
| Outbound port 25 | Often blocked by providers. Otherwise set a relay in **Server settings**. |
| Static IP with PTR | The reverse DNS must name `UNOMAIL_HOSTNAME`. Set it at your hosting provider. |
| Inbound ports | 25, 80, 143, 443, 465, 587, 993, 995 (4190 for ManageSieve) |
| Memory | Over 1 GB for ClamAV, or set `CLAMAV_ENABLED=false` |
| DNS resolver | Your own, if you use Spamhaus |

## DNS

Create an A (and AAAA) record for `UNOMAIL_HOSTNAME`. For each domain,
**Administration → Domains** shows the records to publish and checks them:

| Record | Purpose |
| --- | --- |
| MX | Routes mail to the server |
| SPF | Authorizes the server to send |
| DKIM | Signing key |
| DMARC | Policy and reports. Start with `p=none`. |
| MTA-STS, TLS-RPT | Optional TLS enforcement and reports |

## Behind a reverse proxy

List the proxy in `UNOMAIL_TRUSTED_PROXIES`, and have it pass on the client's address. Otherwise
the logs show the proxy, and all web users share one login limit. How depends on where TLS ends:

- **At the proxy** (HTTP routing): it sends `X-Forwarded-For`. Forward to port 80 and set
  `UNOMAIL_HTTP_REDIRECT=false`. unoMail still needs a certificate of its own for mail programs.
- **At unoMail** (TLS passthrough): the proxy cannot add headers. Let it send the PROXY protocol
  to port 443 and set `UNOMAIL_PROXY_PROTOCOL=true`. Switch both on together: HTTPS fails while
  only one side uses it.

Traefik with TLS passthrough:

```yaml
environment:
  UNOMAIL_TRUSTED_PROXIES: 172.18.0.2   # Traefik's address; give it a fixed one
  UNOMAIL_PROXY_PROTOCOL: "true"
labels:
  - "traefik.enable=true"
  # Port 80, for ACME and the redirect to HTTPS
  - "traefik.http.routers.unomail.entrypoints=web"
  - "traefik.http.routers.unomail.rule=Host(`mail.example.com`)"
  - "traefik.http.routers.unomail.service=unomail"
  - "traefik.http.services.unomail.loadbalancer.server.port=80"
  # Port 443, passed through
  - "traefik.tcp.routers.unomail.entrypoints=websecure"
  - "traefik.tcp.routers.unomail.rule=HostSNI(`mail.example.com`)"
  - "traefik.tcp.routers.unomail.service=unomail"
  - "traefik.tcp.routers.unomail.tls.passthrough=true"
  - "traefik.tcp.services.unomail.loadbalancer.server.port=443"
  - "traefik.tcp.services.unomail.loadbalancer.proxyprotocol.version=2"
```

The PROXY protocol is read on the HTTPS port only. Publish the mail ports directly.

## Upgrading

Images: `ghcr.io/rikodev/unomail` with tags `X.Y.Z`, `X.Y` and `latest`.

1. Read the [release notes](https://github.com/RikoDEV/unoMail/releases).
2. Back up: `docker compose exec -u unomail unomail unomail backup`. This needs a backup target
   (`UNOMAIL_BACKUP_DIR` or a bucket), which is not set by default. Keep copies of `secret.key`,
   `blob.key` and `vapid.key`.
3. Update: `docker compose pull && docker compose up -d`. This brings the patch releases of
   the release line in `docker-compose.yml` (`1.1`); for a new minor version, change the tag
   there first. Avoid `latest` and automatic image updaters on a mail server: a broken (or
   tampered) release should not reach it without someone reading the notes.

Migrations run at startup.

> [!WARNING]
> Migrations are forward-only. To downgrade, restore the backup taken before the upgrade.

## Troubleshooting

Check the dashboard, the domain's DNS page, and `docker compose logs unomail`. Set
`UNOMAIL_LOG=info,unomail=debug` for more detail.

| Symptom | Cause and fix |
| --- | --- |
| Outbound mail stays queued | Port 25 is blocked. Test with `nc -vz gmail-smtp-in.l.google.com 25`, then use a relay. |
| Mail lands in spam | Check SPF, DKIM, DMARC, the PTR record and blocklists. New IP addresses need time to build reputation. |
| DNSBL queries refused | The resolver is public. Add a `dns:` entry, or clear the blocklists in **Server settings**. |
| No certificate | Port 80 must be reachable and the hostname must resolve to the server. Otherwise use DNS-01. |
| Inbound mail delayed | Greylisting. Add trusted relays to `UNOMAIL_TRUSTED_NETWORKS`. |
| All clients have one private IP | Docker's userland proxy. Use host networking. |
| The logs show the reverse proxy's IP | See [behind a reverse proxy](#behind-a-reverse-proxy). |
| `451` replies | Rspamd or a milter is down. Fix it, or enable the `*_FAIL_OPEN` setting. |
