# Hardening checklist for Cacti (unpatched 4HTTP2SHELL window)

Do these in order. Each step is independently useful. Verify menu names and paths for your Cacti
version; the commands assume a Debian/Ubuntu layout with Cacti in `/var/www/html/cacti`.

## 1. Remove the precondition: guest access

- In the Cacti console, set **Guest User** under Authentication settings to *No User* and disable
  the `guest` account in User Management.
- Verify from outside: `cacti-shield audit --url https://host --untrusted-vantage`
  must not report `PROBE-GUEST-OPEN`.
- Verify in the database: `cacti-shield audit --db-url ...` must not report `DB-GUEST-ACTIVE`.

## 2. Remove network exposure

- Put Cacti behind the generated reverse proxy (`cacti-shield render-nginx ...`) or a VPN.
- Bind the backend (Apache/nginx+php-fpm) to `127.0.0.1` only.
- Firewall: allow 443 only from management networks.

## 3. Least privilege

```sql
-- read-only account for Cacti Shield
CREATE USER 'shield'@'localhost' IDENTIFIED BY '<strong password>';
GRANT SELECT ON cacti.user_auth TO 'shield'@'localhost';
GRANT SELECT ON cacti.settings TO 'shield'@'localhost';
GRANT SELECT ON cacti.settings_user TO 'shield'@'localhost';
```

- Run PHP-FPM/Apache and the poller as a dedicated non-root user. If the audit shows the service
  account is root, fix that first.
- `chmod 640 include/config.php`, owned by root, group = web user.
- Delete the `install/` directory after setup.
- Cacti's database account should not have `FILE` privilege.

## 4. Baseline and monitor

```bash
export CACTI_SHIELD_HMAC_KEY="$(openssl rand -hex 32)"   # keep a copy off the host
cacti-shield baseline create --file /root/cacti-baseline.json
# cron: every 15 minutes
*/15 * * * * root CACTI_SHIELD_DB_URL=... CACTI_SHIELD_HMAC_KEY=... \
  cacti-shield audit --url http://127.0.0.1 --baseline /root/cacti-baseline.json \
  --format json --alerts-jsonl /var/log/cacti-shield.jsonl --webhook https://hooks.example/...
```

Re-baseline after every verified upgrade or intentional settings change.

## 5. Inspect requests

- Enable `configs/modsecurity/cacti-shield.conf` in `DetectionOnly` for a week, then enforce.
- Use the `cacti_shield` nginx log format so `scan-logs` can see `has_session=`.

## 6. Contain a compromise

- `configs/systemd/php-fpm-hardening.conf`: sandbox PHP-FPM.
- `configs/nftables/cacti-egress.nft`: stop the web user making arbitrary outbound connections.
- `configs/falco` or `configs/auditd`: alert on shells spawned by PHP, and on `.php` files written to the web root.

## 7. Reduce blast radius

Cacti stores SNMP communities and device credentials. Use SNMPv3 with unique credentials per device
class, read-only where possible, so a stolen Cacti database does not give write access to your network.

## 8. Patch hygiene

- Subscribe to the Cacti GitHub security advisories and releases.
- When a fix ships: upgrade, update `data/advisories.json`, re-run the audit, re-baseline.
- Already fixed in 1.2.31: CVE-2026-39938 (unauthenticated LFI/RCE in versions up to 1.2.30).
