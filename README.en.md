![banner](docs/banner.png)

## Architecture

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇪🇸 Read this in [Spanish](README.md).

# ADExposer

ADExposer is an offensive/defensive auditing tool for Active Directory accounts. It detects high-risk configurations from a lab environment: accounts with SPN (Kerberoastable), unconstrained delegation, `adminCount=1` (privileged accounts) and passwords that never expire. It produces colored terminal tables, JSON or a self-contained HTML report.

It is designed to be run against a real AD over LDAP or, without any infrastructure, against a local Flask mock server (`--mock`) that emulates a lab domain with prebuilt accounts.

## Features

- LDAP connectivity with NTLM or Simple bind via `ldap3`.
- Four independent audit modules:
  - Accounts with `servicePrincipalName` (Kerberoastable).
  - Accounts with `TRUSTED_FOR_DELEGATION` (`userAccountControl` bit `0x80000`).
  - Accounts with `adminCount=1`.
  - Accounts with `DONT_EXPIRE_PASSWORD` (`userAccountControl` bit `0x10000`).
- Configurable risk scoring based on attribute combinations.
- Output formats: `table` (Rich), `json` and `html` (Jinja2, self-contained).
- Built-in mock server so the tool runs without a real domain.

## Requirements

- Python 3.11
- Dependencies listed in `requirements.txt` (`ldap3`, `rich`, `click`, `jinja2`, `flask`, `pytest`).

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Connect to a real domain controller:

```bash
python src/main.py \
  --host dc01.lab.local \
  --port 389 \
  --user 'LAB\auditor' \
  --password "$AD_PASSWORD" \
  --base-dn 'DC=lab,DC=local' \
  --format table
```

Run against the local mock server (no AD required):

```bash
python src/main.py --mock --format table
```

Generate an HTML report:

```bash
python src/main.py --mock --format html --output report.html
```

Export findings as JSON:

```bash
python src/main.py --mock --format json --output findings.json
```

Credentials are never stored in the repository. Provide the password through the `AD_PASSWORD` environment variable or via the CLI flag.

## Risk scoring

`scorer.py` assigns a severity level to each finding based on the combination of detected attributes:

| Combination | Severity |
| --- | --- |
| SPN + `DONT_EXPIRE_PASSWORD` | CRITICAL |
| SPN + unconstrained delegation | CRITICAL |
| SPN alone | HIGH |
| Unconstrained delegation alone | HIGH |
| `adminCount=1` + `DONT_EXPIRE_PASSWORD` | HIGH |
| `adminCount=1` alone | MEDIUM |
| `DONT_EXPIRE_PASSWORD` alone | MEDIUM |
| Any other combination | LOW |

The thresholds and combinations are defined in a table inside `scorer.py` and can be adjusted without touching the queries.

## MITRE ATT&CK references

ADExposer maps its findings to relevant techniques:

- **T1558.003 — Kerberoasting**: accounts with `servicePrincipalName`.
- **T1558.004 — AS-REP Roasting**: accounts without pre-authentication (contextual, when exposed in the directory).
- **T1078 — Valid Accounts**: accounts with `adminCount=1` and never-expiring passwords.
- **T1550.002 — Pass the Hash**: relevant when combined with unconstrained delegation scenarios.

## Project structure

```
src/
  main.py            CLI entry point (Click)
  connector.py       LDAP client and mock dispatch
  queries.py         Four LDAP audit queries
  scorer.py          Risk scoring table
  reporter.py        Table, JSON and HTML rendering
  mock_server.py     Flask mock LDAP server (port 3890)
  templates/
    report.html.j2   Embedded HTML report template
tests/
  test_scorer.py
  test_queries.py
```

## Testing

```bash
pytest -q
```

The test suite covers the scoring table and the query normalization logic using the mock data.

## Legal notice

Use ADExposer only on systems you own or have explicit written authorization to audit. Running it against third-party infrastructure without permission may be illegal in your jurisdiction. The author assumes no responsibility for misuse.

## License

MIT License. See `LICENSE` for details.

Author: Javier Garrido Ortiz.
