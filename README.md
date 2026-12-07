<p align="center">
  <img src="docs/img/banner.png" width="620" alt="nxcspray: multi-protocol credential spray">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.0.0-8A151C">
  <img src="https://img.shields.io/badge/python-3.8+-8A151C">
  <img src="https://img.shields.io/badge/license-MIT-8A151C">
</p>

[Install](#installation) | [Usage](#usage) | [Protocols](#protocols) | [Output](#output) | [Safety](#safety)

---

## Overview

`netexecspray` is a multi-protocol password sprayer. It wraps [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`) for the Windows and remote protocols, adds native pure-Python sprayers for mail and database services, and paces itself to stay under account-lockout thresholds. One command sprays one credential set across many targets and protocols, and only valid credentials reach your screen.

> [!WARNING]
> Authorized security testing only. Run this against systems you own or are explicitly contracted to test.

## Installation

```bash
git clone https://github.com/zingerw1/netexecsprayer.git
cd netexecsprayer
pip install .                 # or: pip install '.[mysql]' for the native MySQL sprayer
```

Requires Python 3.8+ and `nxc` on your `PATH`. Update with `git pull && pip install .`; remove with `pip uninstall netexecspray`.

## Usage

* **Single host, single credential**

```bash
netexecspray smb 10.10.10.25 -u jsmith -p 'Autumn2026!'
```

* **Spray a subnet from user and password lists**

```bash
netexecspray smb 10.10.10.0/24 -u users.txt -p 'Autumn2026!'
```

<img src="docs/img/spray.png" width="760" alt="spraying a /24 over SMB">

*(credentials, hosts, and hashes above are fabricated for the demo.)*

* **Spray the AD bundle with an NTLM hash, lockout-safe**

```bash
netexecspray ad dc01.corp.local -u users.txt -H :31d6cfe0d16ae931b73c59d7e0c089c0 --safe
```

<img src="docs/img/bundle.png" width="760" alt="AD bundle spray with an NTLM hash, lockout-safe">

* **Pooled `user:pass` pairs, write a report**

```bash
netexecspray smb 10.10.10.0/24 -c creds.txt --out-dir loot/ --report engagement.md
```

> [!TIP]
> Nothing is written to disk unless you ask for it with `--output`, `--out-dir`, `--report`, or `--json`.

## Protocols

Run `netexecspray --list-protocols` for the full catalogue with ports.

| Bundle | Expands to |
| --- | --- |
| `ad` | smb ldap winrm wmi mssql rdp |
| `mail` | smtp smtps imap imaps pop3 pop3s |
| `db` | mssql mysql |
| `remote` | ssh rdp winrm vnc |
| `all` | every protocol below |

* **nxc-backed:** smb · ldap · winrm · ssh · ftp · mssql · rdp · wmi · vnc · nfs
* **native (pure-Python):** smtp · smtps · imap · imaps · pop3 · pop3s · mysql

## Credentials & pacing

| Flag | What it does |
| --- | --- |
| `-u` / `-p` | user and password, inline value or a file |
| `-H` | NTLM hash (`LM:NT` or `:NT`) |
| `-c` | `user:pass` pairs, one per line |
| `-S` | pooled spray file (every user tried against every secret) |
| `--safe` / `--max-attempts N` | cap attempts per account to stay under lockout |
| `--lockout-delay` / `--rate` / `--jitter` | pace and spread attempts over time |
| `--resume` | skip credentials already tried in a prior log |

## Output

Only valid credentials print as they are found:

| Marker | Meaning |
| --- | --- |
| `✦` | confirmed administrative access (`Pwn3d!`) |
| `›` | valid credentials |
| `⊘` | account skipped (locked or at threshold) |

Hits also land in `<log>.valid.txt` / `<log>.pwned.txt`, with full detail in the CSV, JSON, and Markdown report when those are requested.

## Safety

This tool is for authorized penetration testing, red-team engagements, and security research. You are responsible for having written permission to test every host you point it at. The lockout-aware pacing exists to avoid disrupting environments you are authorized to assess. It is not a licence to spray systems you do not own.

## License

MIT. See [LICENSE](LICENSE).
