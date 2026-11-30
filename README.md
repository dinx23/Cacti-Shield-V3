# Cacti Shield

> A defense-in-depth toolkit for detecting suspicious activity, auditing risky
> configuration, and reducing exposure around Cacti monitoring deployments.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22c55e)
![Tests](https://img.shields.io/badge/Tests-48%20passing-22c55e)
![Focus](https://img.shields.io/badge/Focus-Blue%20Team-0f172a)

Cacti Shield was created as a defensive prototype in response to public
reporting about the **4HTTP2SHELL / 4HTTP2ROOT** attack chain. It contains no
exploit code. Network probes use ordinary unauthenticated `GET` requests, and
database inspection is restricted to single read-only `SELECT` statements.

## Why it exists

Monitoring servers are valuable targets: they are trusted, long-running, and
often connected to important infrastructure. During the gap between disclosure,
triage, and patching, defenders need quick answers:

1. **Am I exposed?** Is guest access open or the UI reachable externally?
2. **Was configuration changed?** Do sensitive values differ from a known-good baseline?
3. **Is an attack in progress?** Do access logs show a correlated attack pattern?

## Architecture

```mermaid
flowchart TD
    A[Admin or network traffic] --> B[Cacti Shield]
    B --> C[Exposure audit]
    B --> D[Log correlation]
    B --> E[Integrity baseline]
    B --> F[Hardened proxy rules]
    C --> G[Risk report]
    D --> G
    E --> G
    F --> H[Cacti server]
```

## Capabilities

| Layer | Component | What it does |
|---|---|---|
| Exposure | `audit --url` | Checks reachability, guest access, version signals, advisories, and headers |
| Database | `audit --db-url` | Finds active guest access, poisoned numeric settings, and suspicious path/poller values |
| Integrity | `baseline create/check` | Creates an HMAC-signed, hash-only snapshot of sensitive settings |
| Detection | `scan-logs` | Applies six rules, including profile-write → realtime-poller correlation |
| Prevention | `render-nginx` and ModSecurity | Generates allow-listing, validation, rate-limiting, TLS, and header controls |
| Containment | systemd and nftables examples | Restricts PHP-FPM and outbound access |
| Host monitoring | Falco, auditd, and Sigma examples | Detects shell spawning, suspicious writes, and related behavior |
| Response | Incident-response runbook | Provides containment, investigation, and recovery guidance |

## Safe demo — no Cacti server required

```powershell
python -m cacti_shield scan-logs examples\sample_access.log
```

The sample log is intentionally malicious and should produce a critical
correlation finding and a low security score. It does **not** indicate that your
computer is compromised.

```text
scanned 10 log lines (0 unparseable)
Cacti Shield report - security score 32/100 (grade F)

[CRITICAL] LS005: Profile write followed by realtime-poller request
[HIGH]     LS001: Non-numeric value in numeric parameter
[MEDIUM]   LS006: Path traversal / file inclusion indicators
```

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/dinx23/Cacti-Shield-V3.git
cd Cacti-Shield-V3
python -m pip install -e .
python -m cacti_shield --help
```

MySQL/MariaDB support is optional:

```bash
python -m pip install -e ".[mysql]"
```

## Defensive workflow

### 1. Check exposure

Run only against a server you own or are authorised to assess.

```bash
python -m cacti_shield audit \
  --url https://monitor.example.com \
  --untrusted-vantage
```

### 2. Create a tamper-evident baseline

Use a SELECT-only database account and keep the HMAC key off the monitored host.

```bash
export CACTI_SHIELD_DB_URL='mysql://shield:password@127.0.0.1/cacti'
export CACTI_SHIELD_HMAC_KEY="$(openssl rand -hex 32)"
python -m cacti_shield baseline create --file cacti-baseline.json
python -m cacti_shield baseline check --file cacti-baseline.json
```

### 3. Generate a hardened reverse proxy

```bash
python -m cacti_shield render-nginx \
  --server-name monitor.example.com \
  --allow 10.0.0.0/8 \
  --out cacti.conf
```

Review the generated file, replace all example values, and validate it with
`nginx -t` before deployment.

## Testing

```bash
python -m unittest discover -s tests -t . -v
```

The suite contains **48 tests** and uses a local fake Cacti service plus
temporary SQLite databases. It requires no live Cacti server. GitHub Actions
tests supported Python versions on both Linux and Windows.

## Project structure

```text
cacti_shield/   Python CLI and detection logic
configs/        nginx, ModSecurity, Falco, auditd, Sigma, systemd, nftables
docs/           Hardening, threat model, and incident-response guidance
examples/       Safe sample logs for demonstration
tests/          Unit and integration-style tests
```

## Limitations

- Findings are defensive heuristics, not proof of compromise.
- Cacti versions and configurations differ; validate setting and endpoint names.
- Standard access logs do not expose every POST body; use WAF telemetry where appropriate.
- A compromised host may tamper with local evidence. Ship alerts and baselines off-host.
- Generated configurations are templates and require review before production use.
- Advisory data is a maintained input, not an automatic replacement for vendor guidance.

## Documentation

- [Hardening checklist](docs/HARDENING.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Incident-response runbook](docs/INCIDENT_RESPONSE.md)
- [Security policy](SECURITY.md)

## Responsible use

Use this project only on systems you own or are explicitly authorised to
assess. Cacti Shield is an independent educational and defensive project; it is
not affiliated with or endorsed by the Cacti project.

## License

Released under the [MIT License](LICENSE).

