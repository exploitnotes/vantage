# recon.py

A single-file recon tool for CTF/lab targets and authorized engagements:
threaded port scanning, subdomain enumeration with wildcard-DNS false-positive
detection, HTTP tech fingerprinting, anonymous FTP checks, and Active Directory
enumeration (SMB null/guest sessions, share permissions, LDAP anonymous/guest
binds).

## Features

- **Port scanning** — threaded TCP connect scan with banner grabbing, auto
  timeout/thread tuning for full 1-65535 scans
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
- **`/etc/hosts` integration** — `--add-hosts` writes discovered domain → IP
  mappings into a managed, idempotent block in `/etc/hosts`
- **Live or summarized output** — `-L`/`--live` for real-time findings, or
  a clean end-of-scan summary by default
- **JSON/CSV report output**

## Install

```bash
git clone https://github.com/<your-username>/recon-repo.git
cd recon-repo
pip install -r requirements.txt
```

`smbclient` is required for the SMB checks (`apt install smbclient` on
Debian/Kali).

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
```

Run `python3 recon.py --help` for the full option list.

## Legal

Only run this against systems you own or are explicitly authorized to test
(CTF boxes, labs, engagements with signed scope). Unauthorized scanning is
illegal in most jurisdictions.

## License

MIT — see [LICENSE](LICENSE).
