<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/img/logo-light.png">
    <img src="docs/img/logo-dark.png" width="560" alt="netexecspray">
  </picture>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-2.0.0-8A151C">
  <img src="https://img.shields.io/badge/python-3.8+-8A151C">
  <img src="https://img.shields.io/badge/license-MIT-8A151C">
</p>

Multi-protocol password sprayer. Wraps [NetExec](https://github.com/Pennyw0rth/NetExec) (`nxc`) for Windows/remote protocols, adds native sprayers for mail and database services, and paces itself to stay under account-lockout thresholds. Only valid credentials print.

> [!WARNING]
> Authorized security testing only.

## Install

```bash
git clone https://github.com/zingerw1/netexecsprayer.git
cd netexecsprayer && pip install .      # '.[mysql]' for the native MySQL sprayer
```

Needs Python 3.8+ and `nxc` on `PATH`.

## Usage

```bash
netexecspray smb dc01.corp.local -u users.txt -p 'Autumn2026!' --safe
```

<img src="docs/img/spray.png" width="760" alt="spraying a domain controller over SMB, lockout-safe">

```bash
netexecspray ad dc01.corp.local -u users.txt -H f1a3c0b7d2e94586a7b1c3d4e5f60718 --safe
```

<img src="docs/img/bundle.png" width="760" alt="AD bundle spray with an NTLM hash, lockout-safe">

Bundles: `ad` `mail` `db` `remote` `all`. Credentials: `-u/-p`, `-H` hash, `-c` pairs, `-S` pool. Pacing: `--safe`, `--max-attempts`, `--lockout-delay`, `--rate`, `--jitter`, `--resume`. Output (off by default): `--output`, `--out-dir`, `--report`, `--json`. Full catalogue: `netexecspray --list-protocols`.

*(All credentials, hosts, and hashes shown are fabricated.)*

## Output

`✦` admin access (`Pwn3d!`) · `›` valid · `⊘` locked. Hits also land in `<log>.valid.txt` / `<log>.pwned.txt`, plus CSV/JSON/report when requested.

## License

MIT. For authorized penetration testing and research only; you are responsible for permission to test every host.
