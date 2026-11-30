# Incident response: suspected Cacti compromise

Trigger: `LS005`, `DB-GUEST-TAINTED`, `DB-SETTINGS-META`, `BASE-TAMPERED`, a Falco shell-spawn alert,
or an unexplained `BASE-CHANGED`.

## 1. Contain (minutes)

- Remove the host from the internet and user networks (firewall or proxy `deny all`). Do not power off
  yet: memory and running processes are evidence.
- Disable guest access and stop the poller cron entry.
- Block the source IPs from the alert at the perimeter.

## 2. Preserve evidence

- Copy `/var/log/nginx/*`, `/var/log/apache2/*`, Cacti logs and `ausearch -k cacti_exec -i` output off-host.
- Dump the `settings`, `settings_user` and `user_auth` tables (read-only) for analysis.
- Take a disk or VM snapshot if you can.

## 3. Scope

- Which poller and path settings differ from the baseline? (`cacti-shield baseline check`)
- Any `.php` files newer than the last upgrade in the web root?
  `find /var/www/html/cacti -name '*.php' -newer /var/www/html/cacti/include/config.php`
- Cron entries, systemd units and SSH `authorized_keys` for the Cacti user and root.
- Outbound connections in the same window (Falco, firewall logs, flow data).

## 4. Assume credentials are exposed

Cacti stores SNMP communities and device credentials. Rotate them for every device Cacti polls,
starting with the most privileged. Rotate the Cacti database password and all Cacti user passwords.

## 5. Recover

- Rebuild from a known-good image and restore only data (RRDs, device list), not the code or settings tables.
- Re-apply hardening, create a new baseline, and put the host behind the proxy before bringing it back.
- Upgrade as soon as a fixed release exists.

## 6. Afterwards

Record what the detections saw first, how long the gap to containment was, and which control would
have stopped it earlier. Feed that into the Falco allow-list, ModSecurity rules and alert thresholds.
