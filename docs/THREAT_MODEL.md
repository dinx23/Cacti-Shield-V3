# Threat model

## Asset

The Cacti server. Compromise gives an attacker command execution on a host that sits on the
management network and stores SNMP communities and device credentials, which makes it a pivot point.

## Attack chain being defended (from public reporting)

1. The attacker reaches the Cacti web UI. Reporting says guest access must be enabled.
2. A guest-writable profile setting (graph page size) is not validated as a number, so attacker-controlled
   text is stored in the database (stored, second-order SQL injection).
3. The stored data alters poller configuration.
4. The realtime poller then runs attacker-supplied commands as the Cacti service account.
5. The attacker reads stored device credentials and moves laterally.

The whole chain is reported to take four HTTP requests, with no authentication.

## Controls per step

| Step | Prevent | Detect | Contain |
|---|---|---|---|
| 1 Reach UI | allow-list, VPN, TLS (nginx template) | `audit --untrusted-vantage` | firewall |
| 1 Guest enabled | disable guest (HARDENING 1) | `PROBE-GUEST-OPEN`, `DB-GUEST-ACTIVE` | - |
| 2 Poisoned setting | numeric validation (nginx, ModSecurity 9009001), session gate | `DB-GUEST-TAINTED`, `DB-NUMERIC-TAINTED`, LS001, LS003 | read-only DB role for tools |
| 3 Altered config | - | signed baseline (`BASE-CHANGED`), `DB-SETTINGS-META` | - |
| 4 Execution | proxy throttles realtime endpoints | LS005, Falco shell-spawn, auditd `cacti_exec` | PHP-FPM sandbox, non-root user |
| 5 Pivot | SNMPv3, unique credentials | Falco outbound rule | nftables egress control |

## Out of scope / residual risk

- A different, unknown vulnerability in Cacti or PHP.
- An attacker with valid admin credentials (a legitimate admin can configure commands by design).
- Attacks that never touch the monitored paths, or traffic that bypasses the proxy.
- Anti-forensics on an already-compromised host; keep baselines, keys and logs off-host.
- Details of the zero-day come from third-party reporting and may be incomplete or revised.

## Design principles

- Read-only by default: the tool only issues SELECTs and GETs and refuses anything else.
- No secrets stored: baselines hold hashes; the HMAC key comes from the environment.
- Untrusted input is sanitised before it reaches reports and logs (no log injection).
- No dependencies, so the tool is easy to audit and deploy on a locked-down host.
