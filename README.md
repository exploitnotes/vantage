# Vantage

A single-file recon tool for CTF/lab targets and authorized engagements:
threaded port scanning, subdomain enumeration with wildcard-DNS false-positive
detection, HTTP tech fingerprinting, anonymous FTP checks, nmap enrichment, and
Active Directory enumeration (SMB null/guest sessions, share permissions,
LDAP anonymous/guest binds).

## Features

- **Single-pass port scan + service detection** — one nmap `-sC -sV` run does
  discovery and version/script enrichment together (no separate lightweight
  scan followed by a second nmap pass). Falls back to a plain threaded
  connect scan only if nmap isn't installed.
- **Subdomain enumeration** — DNS-based wordlist resolution, with automatic
  wildcard-DNS detection: if 7+ (configurable) subdomains resolve to the
  exact same IP set, they're flagged `[FS]` and excluded from the real count
- **HTTP fingerprinting** — detects CMS/frameworks/servers from headers and
  response body signatures (WordPress, Laravel, Django, Next.js, etc.)
- **Anonymous FTP check**
- **Active Directory enumeration** (auto-triggers when SMB/LDAP ports are open):
  - SMB null session (`''`) and guest session checks via `smbclient`
  - Per-share read/write permission checks
  - Unusual (non-default) share flagging
  - LDAP anonymous and guest bind checks, with naming-context + user enumeration
- **`--users`** — enumerates domain usernames via `rpcclient enumdomusers`
  over a null/guest SMB session
- **`--rid-brute`** — resolves the domain SID then RID-cycles a configurable
  range via `rpcclient lookupsids` (works even when `enumdomusers` is
  restricted) — usernames from both `--users` and `--rid-brute`, plus any
  pulled from an LDAP anonymous/guest bind, are deduplicated and saved to
  `user.txt` (configurable via `--user-file`)
- **`/etc/hosts` integration** — `--add-hosts` writes discovered domain → IP
  mappings into a managed, idempotent block in `/etc/hosts`
- **Live or summarized output** — `-L`/`--live` for real-time findings, or
  a clean end-of-scan summary by default
- **JSON/CSV report output**

## Install

```bash
git clone https://github.com/<your-username>/vantage.git
cd vantage
pip install -r requirements.txt
```

`smbclient` is required for the SMB checks (`apt install smbclient` on
Debian/Kali, which also provides `rpcclient` for `--users`/`--rid-brute`).
`nmap` is required for port scanning + version/script detection (`apt install
nmap`); if it's missing, scanning falls back to a plain connect scan with a
warning, and everything else still runs.

## Usage

```bash
# Basic scan
python3 recon.py target.example.com

# Full port range + subdomain enum + live output
python3 recon.py target.example.com -p all -s -L

# AD-only port set, skip fingerprinting, add discovered hosts to /etc/hosts
sudo python3 recon.py 10.10.10.5 -p ad -s --no-fingerprint --add-hosts

# Save a JSON + CSV report
python3 recon.py target.example.com -o scan_results --format both

# Force the plain connect scanner instead of nmap, or give nmap more time
python3 recon.py target.example.com --no-nmap
python3 recon.py target.example.com --nmap-timeout 600

# Enumerate domain users, RID-brute a custom range, save to a custom file
sudo python3 recon.py 10.10.10.5 -p ad --users --rid-brute --rid-range 500-2000 --user-file users.txt
```

Run `python3 recon.py --help` for the full option list.

## Legal

Only run this against systems you own or are explicitly authorized to test
(CTF boxes, labs, engagements with signed scope). Unauthorized scanning is
illegal in most jurisdictions.

## License

MIT — see [LICENSE](LICENSE).
