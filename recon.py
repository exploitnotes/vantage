#!/usr/bin/env python3
"""
recon.py — Full Reconnaissance Tool
Author  : you
Version : 2.0

Features:
  - Threaded TCP port scanning with banner grabbing
  - Subdomain enumeration via DNS resolution, with wildcard-DNS false-positive
    flagging ([FS] = "flagged signature": 7+ subdomains resolving to the same
    IP set almost certainly means a wildcard record, not real hosts)
  - HTTP technology fingerprinting (headers, CMS, frameworks)
  - Port wordlist support (-p ports.txt), plus an 'ad' preset for AD ports
  - Full 65535 port scan with auto thread/timeout tuning
  - Anonymous FTP check
  - AD enumeration: SMB null/guest session checks, share listing with
    read/write permission checks, unusual-share flagging, LDAP anonymous/guest
    bind checks with naming-context + user enumeration
  - nmap -sC -sV enrichment: layers real version detection + default NSE
    scripts on top of every port our own scanner found open (targeted, not
    a blind full rescan)
  - --add-hosts: writes discovered domain -> IP mappings into /etc/hosts
    under a managed, idempotent block (requires sudo)
  - --live for real-time per-finding output, or default summarized-only output
  - Output to terminal (coloured), JSON, or CSV
"""

import socket
import concurrent.futures
import argparse
import json
import csv
import sys
import re
import time
import shutil
import subprocess
import ftplib
import xml.etree.ElementTree as ET
from datetime import datetime
from collections import defaultdict

try:
    import requests
    import dns.resolver
    from colorama import Fore, Style, init
    init(autoreset=True)
except ImportError:
    print("Missing dependencies. Run: pip install requests dnspython colorama")
    sys.exit(1)

requests.packages.urllib3.disable_warnings()

# ─── Global state ──────────────────────────────────────────────────────────────

LIVE_OUTPUT = False  # set from args.live in main(); controls per-item printing

# ─── Colour helpers ────────────────────────────────────────────────────────────

def ok(msg):    print(f"{Fore.GREEN}[+]{Style.RESET_ALL} {msg}")
def info(msg):  print(f"{Fore.CYAN}[*]{Style.RESET_ALL} {msg}")
def warn(msg):  print(f"{Fore.YELLOW}[!]{Style.RESET_ALL} {msg}")
def err(msg):   print(f"{Fore.RED}[-]{Style.RESET_ALL} {msg}")
def live_ok(msg):
    """Only prints if --live was passed; used for per-item scan hits."""
    if LIVE_OUTPUT:
        ok(msg)

def banner():
    print(f"""{Fore.RED}
  ██████  ███████  ██████  ██████  ███    ██ 
  ██   ██ ██      ██      ██    ██ ████   ██ 
  ██████  █████   ██      ██    ██ ██ ██  ██ 
  ██   ██ ██      ██      ██    ██ ██  ██ ██ 
  ██   ██ ███████  ██████  ██████  ██   ████ 
{Style.RESET_ALL}  Full Recon Tool v2.0  |  Port Scan + Subdomain + Fingerprint + AD
  {"─"*55}""")

# ─── Port Scanner ──────────────────────────────────────────────────────────────

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143,
    389, 443, 445, 464, 636, 993, 995, 1723, 3268, 3269,
    3306, 3389, 5900, 5985, 8080, 8443, 8888, 9200, 9229, 27017
]

AD_PORTS = {
    88: "Kerberos", 135: "MSRPC", 139: "NetBIOS", 389: "LDAP",
    445: "SMB", 464: "Kpasswd", 636: "LDAPS", 3268: "GlobalCatalog",
    3269: "GlobalCatalog-SSL", 5985: "WinRM"
}

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
    464: "Kpasswd", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1723: "PPTP",
    3268: "GlobalCatalog", 3269: "GlobalCatalog-SSL", 3306: "MySQL",
    3389: "RDP", 5900: "VNC", 5985: "WinRM", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "HTTP-Alt", 9200: "Elasticsearch",
    9229: "Node-Inspector", 27017: "MongoDB"
}

def grab_banner(ip, port, timeout=2):
    """Attempt to grab a service banner."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            if port in (80, 8080, 8888, 8443, 443):
                s.send(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
            else:
                s.send(b"\r\n")
            ban = s.recv(1024).decode("utf-8", errors="ignore").strip()
            return ban[:200] if ban else None
    except Exception:
        return None

def scan_port(ip, port, timeout=1, grab=True):
    """Scan a single port. Returns dict or None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = SERVICE_NAMES.get(port, "unknown")
                ban = grab_banner(ip, port) if grab else None
                return {"port": port, "state": "open", "service": service, "banner": ban}
    except Exception:
        pass
    return None

def run_port_scan(target, ports, threads=100, grab=True):
    """Threaded port scan. Returns list of open port dicts."""
    timeout = 0.5 if len(ports) > 1000 else 1

    info(f"Scanning {len(ports)} ports on {target} with {threads} threads "
         f"(timeout: {timeout}s)...")
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(scan_port, target, p, timeout, grab): p for p in ports}
        for f in concurrent.futures.as_completed(futures):
            res = f.result()
            if res:
                open_ports.append(res)
                live_ok(f"Port {res['port']}/tcp  OPEN  {res['service']}" +
                        (f"  »  {res['banner'][:80]}" if res['banner'] else ""))
    open_ports.sort(key=lambda x: x["port"])
    return open_ports

# ─── Anonymous FTP Check ───────────────────────────────────────────────────────

def check_ftp_anon(ip, timeout=5):
    """Check if FTP allows anonymous login. Returns dict."""
    result = {"enabled": False, "files": []}
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, 21, timeout=timeout)
        ftp.login("anonymous", "anonymous@recon.py")
        result["enabled"] = True
        try:
            files = ftp.nlst()
            result["files"] = files[:20]
        except Exception:
            pass
        ftp.quit()
    except ftplib.error_perm:
        pass
    except Exception:
        pass
    return result

# ─── Subdomain Enumerator ──────────────────────────────────────────────────────

DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
    "webdisk", "cpanel", "whm", "autodiscover", "autoconfig", "m", "imap",
    "test", "dev", "staging", "api", "admin", "portal", "vpn", "remote",
    "blog", "shop", "store", "forum", "support", "help", "static", "cdn",
    "media", "img", "assets", "beta", "app", "dashboard", "monitor", "status",
    "git", "gitlab", "jenkins", "ci", "jira", "confluence", "wiki", "docs",
    "db", "mysql", "redis", "elastic", "kibana", "grafana", "prometheus"
]

def resolve_subdomain(subdomain, domain, timeout=2):
    """Try to resolve a subdomain. Returns dict or None."""
    fqdn = f"{subdomain}.{domain}"
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        answers = resolver.resolve(fqdn, "A")
        ips = [str(r) for r in answers]
        return {"subdomain": fqdn, "ips": ips, "fs_flag": False}
    except Exception:
        return None

def flag_wildcard_groups(found, min_group_size=7):
    """
    Group subdomain results by resolved-IP signature. If min_group_size or
    more subdomains share the exact same signature, that's almost certainly
    a wildcard DNS record catching every query -- not real distinct hosts.
    Marks r['fs_flag'] = True on every member of a flagged group and prints
    one summary warning per flagged signature (tag: [FS] = flagged signature).
    """
    groups = defaultdict(list)
    for r in found:
        sig = tuple(sorted(r["ips"]))
        groups[sig].append(r)

    flagged_sigs = {sig for sig, members in groups.items() if len(members) >= min_group_size}
    for sig in flagged_sigs:
        members = groups[sig]
        for r in members:
            r["fs_flag"] = True
        warn(f"[FS] {len(members)} subdomains all resolve to {', '.join(sig)} "
             f"— likely wildcard DNS, treating as false positives")
    return found

def run_subdomain_enum(domain, wordlist=None, threads=50, wildcard_threshold=7):
    """Threaded subdomain enumeration. Returns list of found subdomains."""
    words = wordlist or DEFAULT_WORDLIST
    info(f"Enumerating {len(words)} subdomains for {domain} with {threads} threads...")
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(resolve_subdomain, w, domain): w for w in words}
        for f in concurrent.futures.as_completed(futures):
            res = f.result()
            if res:
                found.append(res)
                live_ok(f"Found: {res['subdomain']}  →  {', '.join(res['ips'])}")
    found.sort(key=lambda x: x["subdomain"])
    found = flag_wildcard_groups(found, wildcard_threshold)

    real_count = sum(1 for r in found if not r["fs_flag"])
    flagged_count = len(found) - real_count
    if flagged_count:
        info(f"{real_count} likely-real subdomain(s), {flagged_count} flagged as wildcard false positives")
    return found

# ─── Tech Fingerprinter ────────────────────────────────────────────────────────

TECH_SIGNATURES = {
    "Next.js":        [r"x-powered-by.*next\.js", r"_next/static"],
    "React":          [r"react", r"__react"],
    "Vue.js":         [r"vue\.js", r"__vue"],
    "Angular":        [r"ng-version", r"angular"],
    "jQuery":         [r"jquery"],
    "WordPress":      [r"wp-content", r"wp-includes", r"wordpress"],
    "Drupal":         [r"drupal", r"sites/default/files"],
    "Joomla":         [r"joomla", r"/components/com_"],
    "Laravel":        [r"laravel_session", r"x-powered-by.*php"],
    "Django":         [r"csrfmiddlewaretoken", r"django"],
    "Flask":          [r"werkzeug", r"flask"],
    "Express":        [r"x-powered-by.*express"],
    "Apache":         [r"server.*apache"],
    "Nginx":          [r"server.*nginx"],
    "IIS":            [r"server.*iis", r"x-powered-by.*asp\.net"],
    "PHP":            [r"x-powered-by.*php", r"\.php"],
    "Node.js":        [r"x-powered-by.*node", r"connect\.sid"],
    "Gunicorn":       [r"server.*gunicorn"],
    "Python":         [r"server.*gunicorn", r"server.*werkzeug", r"x-powered-by.*python"],
    "Cloudflare":     [r"cf-ray", r"cloudflare"],
    "AWS":            [r"x-amz", r"amazonaws"],
}

def fingerprint_http(target, port=80, timeout=5):
    """Fingerprint HTTP service. Returns dict of findings."""
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{target}:{port}/"
    findings = {
        "url": url, "status_code": None, "server": None,
        "powered_by": None, "technologies": [], "headers": {}
    }
    try:
        r = requests.get(url, timeout=timeout, verify=False,
                         allow_redirects=True,
                         headers={"User-Agent": "Mozilla/5.0 (recon.py)"})
        findings["status_code"] = r.status_code
        findings["server"] = r.headers.get("Server", "")
        findings["powered_by"] = r.headers.get("X-Powered-By", "")
        findings["headers"] = dict(r.headers)

        haystack = (str(r.headers).lower() + r.text[:5000].lower())
        for tech, patterns in TECH_SIGNATURES.items():
            for pat in patterns:
                if re.search(pat, haystack, re.IGNORECASE):
                    if tech not in findings["technologies"]:
                        findings["technologies"].append(tech)
                    break

        live_ok(f"Fingerprint [{port}]  Status: {r.status_code}  "
                f"Server: {findings['server']}  Powered-By: {findings['powered_by']}")
        if findings["technologies"]:
            live_ok(f"Technologies detected: {', '.join(findings['technologies'])}")

    except requests.exceptions.ConnectionError:
        warn(f"Could not connect to {url}")
    except Exception as e:
        warn(f"Fingerprint error on {url}: {e}")
    return findings

def run_fingerprint(target, open_ports):
    """Run fingerprinting on all discovered web ports."""
    web_ports = [p["port"] for p in open_ports
                 if p["service"] in ("HTTP", "HTTPS", "HTTP-Alt", "HTTPS-Alt")]
    results = []
    if not web_ports:
        warn("No web ports found for fingerprinting.")
        return results
    for port in web_ports:
        info(f"Fingerprinting port {port}...")
        results.append(fingerprint_http(target, port))
    return results

# ─── nmap -sC -sV Enrichment ───────────────────────────────────────────────────
"""
Our own port scanner is fast but shallow: connect + a single banner read.
nmap's -sV (version detection) and -sC (default NSE scripts) dig much deeper
per port -- proper service/version fingerprinting, script-based checks like
ssh-hostkey, smb2-security-mode, http-title, ssl-cert, etc.

This runs nmap ONLY against the ports our own scanner already found open --
not a blind rescan -- so it stays fast even on a big port range.
"""

def _parse_nmap_xml(xml_output: str) -> dict:
    """Parse nmap's -oX output into {port: {name, product, version, extrainfo, scripts}}."""
    services = {}
    try:
        root = ET.fromstring(xml_output)
    except ET.ParseError:
        return services

    for port_el in root.iter("port"):
        try:
            portid = int(port_el.get("portid"))
        except (TypeError, ValueError):
            continue

        state_el = port_el.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue

        service_el = port_el.find("service")
        entry = {
            "name": service_el.get("name") if service_el is not None else None,
            "product": service_el.get("product") if service_el is not None else None,
            "version": service_el.get("version") if service_el is not None else None,
            "extrainfo": service_el.get("extrainfo") if service_el is not None else None,
            "scripts": {}
        }
        for script_el in port_el.findall("script"):
            script_id = script_el.get("id")
            output = (script_el.get("output") or "").strip()
            if script_id:
                entry["scripts"][script_id] = output

        services[portid] = entry
    return services

def run_nmap_enrichment(ip: str, open_ports: list, timeout: int = 300) -> dict:
    """Run nmap -sC -sV against the specific ports we already found open."""
    if not open_ports:
        return {}
    if not shutil.which("nmap"):
        warn("nmap not found on PATH — install it (`apt install nmap`) to enable -sC/-sV enrichment.")
        return {}

    port_list = ",".join(str(p["port"]) for p in open_ports)
    info(f"Running nmap -sC -sV against {len(open_ports)} open port(s) "
         f"(version detection + default scripts, this can take a bit)...")

    cmd = ["nmap", "-sC", "-sV", "-Pn", "-p", port_list, "-oX", "-", ip]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        warn(f"nmap enrichment timed out after {timeout}s — try narrowing the port list "
             f"or raising --nmap-timeout.")
        return {}
    except FileNotFoundError:
        warn("nmap not found on PATH.")
        return {}

    services = _parse_nmap_xml(proc.stdout)
    if not services:
        warn("nmap ran but returned no parseable service data (check nmap's own error output).")
        return {}

    for port in sorted(services):
        svc = services[port]
        version_str = " ".join(filter(None, [svc["product"], svc["version"], svc["extrainfo"]]))
        live_ok(f"nmap [{port}]  {svc['name'] or 'unknown'}" +
                (f"  »  {version_str}" if version_str else ""))
        for script_id, output in svc["scripts"].items():
            first_line = output.splitlines()[0] if output else ""
            live_ok(f"    |_{script_id}: {first_line[:100]}")

    ok(f"nmap enrichment complete — {len(services)} service(s) fingerprinted.")
    return services



DEFAULT_AD_SHARES = {"ADMIN$", "C$", "IPC$", "NETLOGON", "SYSVOL", "PRINT$"}

def check_smb_session(ip, username, password, timeout=8):
    """Try an SMB session with given creds via smbclient -L. Returns dict."""
    label = username if username else "(null)"
    result = {"username": label, "success": False, "shares": []}
    if not shutil.which("smbclient"):
        warn("smbclient not found on PATH — install it (`apt install smbclient`) to enable SMB checks.")
        return result

    if username:
        cmd = ["smbclient", "-L", f"//{ip}/", "-U", f"{username}%{password}"]
    else:
        cmd = ["smbclient", "-L", f"//{ip}/", "-N"]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        output = proc.stdout + proc.stderr
        if "NT_STATUS_LOGON_FAILURE" in output or "NT_STATUS_ACCESS_DENIED" in output:
            return result
        if "Sharename" in output:
            result["success"] = True
            result["shares"] = _parse_smb_share_table(output)
    except subprocess.TimeoutExpired:
        warn(f"smbclient timed out for user '{label}'")
    return result

SMB_SHARE_TYPES = {"Disk", "IPC", "Printer"}

def _parse_smb_share_table(output: str) -> list:
    """
    Parse only the actual share table out of `smbclient -L` output.

    smbclient often appends its own status/retry/error lines directly below
    the table with no blank line separating them (e.g. "Reconnecting with
    SMB1 for workgroup listing.", "do_connect: Connection to X failed
    (Error NT_STATUS_...)", "Unable to connect with SMB1 -- no workgroup
    available"). A naive "skip known header strings" filter treats those as
    share rows. Instead: once inside the table, only accept a line as a
    share if its second column is a real share Type (Disk/IPC/Printer);
    the first line that doesn't match ends the table.
    """
    shares = []
    in_table = False
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if line.startswith("Sharename"):
            in_table = True
            continue
        if not in_table:
            continue
        if not line or line.startswith("---"):
            continue
        parts = line.split(None, 2)
        if len(parts) >= 2 and parts[1] in SMB_SHARE_TYPES:
            shares.append(parts[0])
        else:
            # First non-matching line -- table's over (hit Server/Workgroup
            # section, or one of smbclient's own status/error messages).
            in_table = False
    return shares

def check_share_access(ip, share, username, password, timeout=8):
    """Check READ/WRITE access on a specific share with given creds."""
    access = {"read": False, "write": False}
    user_arg = f"{username}%{password}" if username else "%"

    try:
        proc = subprocess.run(
            ["smbclient", f"//{ip}/{share}", "-U", user_arg, "-c", "ls"],
            capture_output=True, text=True, timeout=timeout
        )
        out = proc.stdout + proc.stderr
        if "NT_STATUS_ACCESS_DENIED" not in out and proc.returncode == 0:
            access["read"] = True
    except subprocess.TimeoutExpired:
        pass

    try:
        marker = "recon_write_test.txt"
        proc = subprocess.run(
            ["smbclient", f"//{ip}/{share}", "-U", user_arg,
             "-c", f"put /etc/hostname {marker}; del {marker}"],
            capture_output=True, text=True, timeout=timeout
        )
        out = proc.stdout + proc.stderr
        if "NT_STATUS_ACCESS_DENIED" not in out and "NT_STATUS_MEDIA_WRITE_PROTECTED" not in out \
                and ("putting file" in out.lower() or proc.returncode == 0):
            access["write"] = True
    except subprocess.TimeoutExpired:
        pass

    return access

def run_smb_enum(ip):
    """Full SMB null/guest session + share enumeration + permission check."""
    info("Checking SMB null and guest sessions...")
    findings = {"null_session": {}, "guest_session": {}, "shares": {}}

    null_result = check_smb_session(ip, "", "")
    findings["null_session"] = null_result
    if null_result["success"]:
        ok(f"NULL session ALLOWED — {len(null_result['shares'])} share(s) visible")
    else:
        info("NULL session rejected.")

    guest_result = check_smb_session(ip, "guest", "")
    findings["guest_session"] = guest_result
    if guest_result["success"]:
        ok(f"GUEST session ALLOWED — {len(guest_result['shares'])} share(s) visible")
    else:
        info("GUEST session rejected.")

    shares = sorted(set(null_result["shares"]) | set(guest_result["shares"]))
    working_user = "" if null_result["success"] else ("guest" if guest_result["success"] else None)

    if shares and working_user is not None:
        info(f"Checking permissions on {len(shares)} share(s)...")
        for share in shares:
            is_unusual = share.upper() not in DEFAULT_AD_SHARES
            access = check_share_access(ip, share, working_user, "")
            findings["shares"][share] = {
                "unusual": is_unusual, "read": access["read"], "write": access["write"]
            }
            perms = []
            if access["read"]: perms.append("READ")
            if access["write"]: perms.append("WRITE")
            perm_str = "/".join(perms) if perms else "no access"
            tag = " [UNUSUAL SHARE]" if is_unusual else ""
            if is_unusual or perms:
                ok(f"  {share:<20} {perm_str}{tag}")
            else:
                info(f"  {share:<20} {perm_str}")
    elif not shares:
        info("No shares enumerable with null/guest credentials.")

    return findings

def check_ldap_bind(ip, username="", password="", timeout=6):
    """Attempt an LDAP simple bind. username='' => anonymous bind."""
    label = username if username else "(anonymous)"
    result = {"username": label, "success": False, "naming_context": None,
              "dc_hostname": None, "users": []}
    try:
        from ldap3 import Server, Connection, ALL, ANONYMOUS, SIMPLE, BASE
    except ImportError:
        warn("ldap3 not installed. Run: pip install ldap3")
        return result

    try:
        server = Server(ip, get_info=ALL, connect_timeout=timeout)
        if username == "":
            conn = Connection(server, authentication=ANONYMOUS, auto_bind=True)
        else:
            conn = Connection(server, user=username, password=password,
                               authentication=SIMPLE, auto_bind=True)
        result["success"] = True
        naming_context = server.info.naming_contexts[0] if server.info.naming_contexts else None
        result["naming_context"] = naming_context

        # rootDSE is usually readable even when the bind has no rights to
        # search the domain partition -- pulls the DC's own hostname out of
        # ldapServiceName (format: "domain.tld:hostname$@REALM").
        try:
            conn.search(search_base="", search_filter="(objectClass=*)",
                        search_scope=BASE, attributes=["ldapServiceName"])
            if conn.entries and hasattr(conn.entries[0], "ldapServiceName"):
                svc = str(conn.entries[0].ldapServiceName.value or "")
                m = re.search(r":([^$]+)\$@", svc)
                if m:
                    result["dc_hostname"] = m.group(1).lower()
        except Exception:
            pass

        if naming_context:
            conn.search(search_base=naming_context, search_filter="(objectClass=user)",
                        attributes=["sAMAccountName"], size_limit=200)
            result["users"] = [
                e.sAMAccountName.value for e in conn.entries
                if hasattr(e, "sAMAccountName") and e.sAMAccountName.value
            ]
        conn.unbind()
    except Exception:
        pass
    return result

def dn_to_domain(dn: str):
    """Convert 'DC=delegate,DC=vl' -> 'delegate.vl'."""
    if not dn:
        return None
    parts = [p.split("=", 1)[1] for p in dn.split(",") if p.strip().upper().startswith("DC=")]
    return ".".join(parts) if parts else None

def run_ldap_enum(ip):
    """Check LDAP anonymous bind and guest bind, pull naming context + users."""
    info("Checking LDAP anonymous and guest binds...")
    findings = {"anonymous": {}, "guest": {}}

    anon = check_ldap_bind(ip, "", "")
    findings["anonymous"] = anon
    if anon["success"]:
        ok(f"Anonymous LDAP bind SUCCEEDED — base DN: {anon['naming_context']}")
        if anon["dc_hostname"]:
            ok(f"DC hostname discovered: {anon['dc_hostname']}")
        if anon["users"]:
            ok(f"Enumerated {len(anon['users'])} usernames via anonymous bind")
    else:
        info("Anonymous LDAP bind rejected.")

    guest = check_ldap_bind(ip, "guest", "")
    findings["guest"] = guest
    if guest["success"]:
        ok(f"Guest LDAP bind SUCCEEDED — base DN: {guest['naming_context']}")
    else:
        info("Guest LDAP bind rejected.")

    return findings

def run_ad_enum(ip, open_ports):
    """Top-level AD enumeration -- only runs checks relevant to open ports found."""
    port_numbers = {p["port"] for p in open_ports}
    findings = {"smb": {}, "ldap": {}}

    if 445 in port_numbers or 139 in port_numbers:
        findings["smb"] = run_smb_enum(ip)
    else:
        info("Port 445/139 not open — skipping SMB checks.")

    if 389 in port_numbers or 636 in port_numbers:
        findings["ldap"] = run_ldap_enum(ip)
    else:
        info("Port 389/636 not open — skipping LDAP checks.")

    return findings

# ─── /etc/hosts integration ────────────────────────────────────────────────────

HOSTS_MARKER_START = "# --- recon.py managed entries ---"
HOSTS_MARKER_END = "# --- end recon.py managed entries ---"
HOSTS_PATH = "/etc/hosts"

def update_hosts_file(entries, hosts_path=HOSTS_PATH):
    """
    Append discovered IP -> hostname mappings into /etc/hosts under a managed,
    idempotent block. Re-running this only rebuilds that block -- everything
    else in the file is left untouched. `entries` is a list of (ip, hostname).
    Requires write access to /etc/hosts (run with sudo).
    """
    if not entries:
        return {"updated": False, "reason": "no entries to add"}

    try:
        with open(hosts_path, "r") as f:
            lines = f.readlines()
    except PermissionError:
        err(f"No read permission on {hosts_path}. Re-run with sudo to update it.")
        return {"updated": False, "reason": "permission denied"}
    except FileNotFoundError:
        lines = []

    new_lines = []
    inside_block = False
    for line in lines:
        if line.strip() == HOSTS_MARKER_START:
            inside_block = True
            continue
        if line.strip() == HOSTS_MARKER_END:
            inside_block = False
            continue
        if not inside_block:
            new_lines.append(line)

    # one IP per hostname, first-seen wins
    mapping = {}
    for ip, host in entries:
        mapping.setdefault(host, ip)

    block = [HOSTS_MARKER_START + "\n"]
    for host, ip in sorted(mapping.items()):
        block.append(f"{ip}\t{host}\n")
    block.append(HOSTS_MARKER_END + "\n")

    if new_lines and not new_lines[-1].endswith("\n"):
        new_lines[-1] += "\n"

    try:
        with open(hosts_path, "w") as f:
            f.writelines(new_lines + block)
    except PermissionError:
        err(f"No write permission on {hosts_path}. Re-run with sudo (e.g. `sudo python3 recon.py ...`) to update it.")
        return {"updated": False, "reason": "permission denied"}

    ok(f"Updated {hosts_path} with {len(mapping)} entr{'y' if len(mapping) == 1 else 'ies'}")
    for host, ip in sorted(mapping.items()):
        info(f"  {ip}  ->  {host}")
    return {"updated": True, "entries": mapping}

# ─── Output ────────────────────────────────────────────────────────────────────

def save_json(data, filename):
    with open(filename, "w") as f:
        json.dump(data, f, indent=2)
    ok(f"JSON report saved → {filename}")

def save_csv(data, filename):
    rows = []
    for p in data.get("ports", []):
        rows.append({"type": "port", "value": p["port"],
                     "detail": p["service"], "extra": p.get("banner", "")})
    for s in data.get("subdomains", []):
        rows.append({"type": "subdomain", "value": s["subdomain"],
                     "detail": ", ".join(s["ips"]),
                     "extra": "FS-flagged" if s.get("fs_flag") else ""})
    for f in data.get("fingerprints", []):
        rows.append({"type": "fingerprint", "value": f["url"],
                     "detail": str(f.get("status_code")),
                     "extra": ", ".join(f.get("technologies", []))})
    for port, svc in data.get("nmap_enrichment", {}).items():
        version_str = " ".join(filter(None, [svc.get("product"), svc.get("version"), svc.get("extrainfo")]))
        rows.append({"type": "nmap_service", "value": port,
                     "detail": f"{svc.get('name') or 'unknown'} {version_str}".strip(),
                     "extra": ", ".join(svc.get("scripts", {}).keys())})
    ad = data.get("ad", {})
    smb_shares = ad.get("smb", {}).get("shares", {})
    for share, info_d in smb_shares.items():
        perms = "/".join(p for p in ("read", "write") if info_d.get(p)) or "no access"
        rows.append({"type": "smb_share", "value": share,
                     "detail": perms, "extra": "unusual" if info_d.get("unusual") else ""})
    with open(filename, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["type", "value", "detail", "extra"])
        writer.writeheader()
        writer.writerows(rows)
    ok(f"CSV report saved → {filename}")

def print_summary(results):
    print(f"\n{Fore.CYAN}{'═'*55}")
    print(f"  SCAN SUMMARY  —  {results['target']}  |  {results['timestamp']}")
    print(f"{'═'*55}{Style.RESET_ALL}")
    print(f"  Open ports   : {len(results['ports'])}")

    subs = results.get("subdomains", [])
    real_subs = [s for s in subs if not s.get("fs_flag")]
    flagged_subs = len(subs) - len(real_subs)
    sub_line = f"  Subdomains   : {len(real_subs)}"
    if flagged_subs:
        sub_line += f"  ({flagged_subs} flagged [FS] as wildcard DNS)"
    print(sub_line)

    print(f"  Web services : {len(results['fingerprints'])}")

    nmap_services = results.get("nmap_enrichment", {})
    if nmap_services:
        script_hits = sum(len(s.get("scripts", {})) for s in nmap_services.values())
        print(f"  nmap -sC -sV : {len(nmap_services)} service(s) fingerprinted, "
              f"{script_hits} script result(s)")
        for port in sorted(nmap_services):
            svc = nmap_services[port]
            version_str = " ".join(filter(None, [svc["product"], svc["version"], svc["extrainfo"]]))
            line = f"    {port:<6} {svc['name'] or 'unknown':<10}"
            if version_str:
                line += f" {version_str}"
            print(line)

    ftp = results.get("ftp_anon", {})
    if ftp.get("enabled"):
        print(f"  {Fore.RED}FTP Anon     : ENABLED{Style.RESET_ALL}" +
              (f"  ({len(ftp['files'])} files visible)" if ftp['files'] else ""))

    ad = results.get("ad", {})
    smb = ad.get("smb", {})
    if smb:
        null_ok = smb.get("null_session", {}).get("success")
        guest_ok = smb.get("guest_session", {}).get("success")
        if null_ok or guest_ok:
            mode = "NULL" if null_ok else "GUEST"
            print(f"  {Fore.RED}SMB session  : {mode} session allowed{Style.RESET_ALL}")
            shares = smb.get("shares", {})
            unusual = [s for s, d in shares.items() if d.get("unusual")]
            writable = [s for s, d in shares.items() if d.get("write")]
            if shares:
                print(f"  SMB shares   : {len(shares)} enumerated" +
                      (f", {len(unusual)} unusual" if unusual else "") +
                      (f", {len(writable)} writable" if writable else ""))
        else:
            print(f"  SMB session  : rejected (null and guest)")

    ldap = ad.get("ldap", {})
    if ldap:
        anon_ok = ldap.get("anonymous", {}).get("success")
        guest_ok = ldap.get("guest", {}).get("success")
        if anon_ok or guest_ok:
            mode = "anonymous" if anon_ok else "guest"
            bind_result = ldap.get("anonymous" if anon_ok else "guest", {})
            users = bind_result.get("users", [])
            print(f"  {Fore.RED}LDAP bind    : {mode} bind allowed{Style.RESET_ALL}" +
                  (f" ({len(users)} users enumerated)" if users else ""))
            domain = dn_to_domain(bind_result.get("naming_context"))
            if domain:
                dc_hostname = bind_result.get("dc_hostname")
                host_part = f"  ({dc_hostname}.{domain})" if dc_hostname else ""
                print(f"  AD domain    : {domain}{host_part}")
        else:
            print(f"  LDAP bind    : rejected (anonymous and guest)")

    hosts = results.get("hosts_file", {})
    if hosts.get("updated"):
        print(f"  /etc/hosts   : {len(hosts['entries'])} entries added/refreshed")

    techs = set()
    for fp in results["fingerprints"]:
        techs.update(fp.get("technologies", []))
    for svc in nmap_services.values():
        if svc.get("product"):
            techs.add(svc["product"])
    if techs:
        print(f"  Technologies : {', '.join(sorted(techs))}")
    print(f"{Fore.CYAN}{'═'*55}{Style.RESET_ALL}\n")

# ─── Port Argument Parser ──────────────────────────────────────────────────────

def parse_ports(port_arg):
    """
    Parse port argument. Supports:
      - 'common'    → curated common + AD ports
      - 'ad'        → AD-specific ports only (Kerberos/LDAP/SMB/WinRM/GC)
      - 'all'       → 1-65535
      - '22,80,443' → specific ports
      - '1-1000'    → range
      - 'ports.txt' → file with one port per line
    """
    if port_arg == "ad":
        return sorted(AD_PORTS.keys())

    ports = set()
    if port_arg.endswith(".txt"):
        try:
            with open(port_arg) as f:
                for line in f:
                    line = line.strip()
                    if line.isdigit():
                        ports.add(int(line))
            info(f"Loaded {len(ports)} ports from {port_arg}")
            return sorted(ports)
        except FileNotFoundError:
            err(f"Port wordlist not found: {port_arg}")
            sys.exit(1)

    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)

# ─── CLI ───────────────────────────────────────────────────────────────────────

def main():
    global LIVE_OUTPUT
    banner()
    parser = argparse.ArgumentParser(
        description="recon.py — Full Recon Tool",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("target",
                        help="Target IP or domain (e.g. 10.10.10.1 or example.com)")
    parser.add_argument("-p", "--ports",
                        help="Ports to scan (default: common)\n"
                             "  common       → curated common + AD ports\n"
                             "  ad           → AD ports only\n"
                             "  all          → full 1-65535 scan\n"
                             "  1-1000       → range\n"
                             "  22,80,443    → specific ports\n"
                             "  ports.txt    → one port per line file",
                        default="common")
    parser.add_argument("-s", "--subdomains", action="store_true",
                        help="Run subdomain enumeration")
    parser.add_argument("-w", "--wordlist",
                        help="Path to custom subdomain wordlist file")
    parser.add_argument("--fs-threshold", type=int, default=7,
                        help="Subdomains sharing the same resolved IP set at or above\n"
                             "this count get flagged [FS] as wildcard DNS (default: 7)")
    parser.add_argument("--no-banner", action="store_true",
                        help="Skip banner grabbing (faster)")
    parser.add_argument("--no-fingerprint", action="store_true",
                        help="Skip HTTP fingerprinting")
    parser.add_argument("--no-ftp", action="store_true",
                        help="Skip anonymous FTP check")
    parser.add_argument("--no-ad", action="store_true",
                        help="Skip AD enumeration (SMB null/guest, LDAP anon/guest) even if AD ports are open")
    parser.add_argument("--no-nmap", action="store_true",
                        help="Skip nmap -sC -sV enrichment on discovered open ports")
    parser.add_argument("--nmap-timeout", type=int, default=300,
                        help="Timeout in seconds for the nmap -sC -sV enrichment pass (default: 300)")
    parser.add_argument("--add-hosts", action="store_true",
                        help="Append discovered domain -> IP mappings to /etc/hosts (requires sudo)")
    parser.add_argument("-L", "--live", action="store_true",
                        help="Print each finding live as it's discovered (default: summarized output only)")
    parser.add_argument("-t", "--threads", type=int, default=0,
                        help="Number of threads (default: 100, auto 500 for full scan)")
    parser.add_argument("-o", "--output",
                        help="Output file prefix (e.g. -o scan_results)")
    parser.add_argument("--format", choices=["json", "csv", "both"],
                        default="json", help="Output format (default: json)")
    args = parser.parse_args()

    LIVE_OUTPUT = args.live

    target = args.target
    try:
        ip = socket.gethostbyname(target)
        if ip != target:
            info(f"Resolved {target} → {ip}")
    except socket.gaierror:
        err(f"Could not resolve {target}")
        sys.exit(1)

    if args.ports == "common":
        ports = COMMON_PORTS
        threads = args.threads or 100
    elif args.ports == "all":
        ports = list(range(1, 65536))
        threads = args.threads or 500
        info(f"Full scan mode — boosting threads to {threads}")
    else:
        ports = parse_ports(args.ports)
        threads = args.threads or 100

    results = {
        "target": target, "ip": ip,
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "ports": [], "ftp_anon": {}, "subdomains": [],
        "fingerprints": [], "ad": {}, "hosts_file": {}, "nmap_enrichment": {}
    }

    start = time.time()

    print(f"\n{Fore.CYAN}[ PORT SCAN ]{Style.RESET_ALL}")
    results["ports"] = run_port_scan(ip, ports, threads, not args.no_banner)
    if not results["ports"]:
        warn("No open ports found.")

    ftp_open = any(p["port"] == 21 for p in results["ports"])
    if ftp_open and not args.no_ftp:
        print(f"\n{Fore.CYAN}[ FTP ANONYMOUS CHECK ]{Style.RESET_ALL}")
        info("FTP port open — checking anonymous login...")
        ftp_result = check_ftp_anon(ip)
        results["ftp_anon"] = ftp_result
        if ftp_result["enabled"]:
            ok("Anonymous FTP login SUCCESSFUL!")
            if ftp_result["files"]:
                ok(f"Files visible: {', '.join(ftp_result['files'])}")
            else:
                warn("No files listed in root directory.")
        else:
            info("Anonymous FTP login denied.")

    ad_ports_open = any(p["port"] in AD_PORTS for p in results["ports"])
    if not args.no_nmap and results["ports"]:
        print(f"\n{Fore.CYAN}[ NMAP -sC -sV ENRICHMENT ]{Style.RESET_ALL}")
        results["nmap_enrichment"] = run_nmap_enrichment(ip, results["ports"], args.nmap_timeout)

    if ad_ports_open and not args.no_ad:
        print(f"\n{Fore.CYAN}[ ACTIVE DIRECTORY ENUMERATION ]{Style.RESET_ALL}")
        results["ad"] = run_ad_enum(ip, results["ports"])

    if args.subdomains:
        print(f"\n{Fore.CYAN}[ SUBDOMAIN ENUMERATION ]{Style.RESET_ALL}")
        domain = target
        wordlist = None
        if args.wordlist:
            try:
                with open(args.wordlist) as f:
                    wordlist = [l.strip() for l in f if l.strip()]
                info(f"Loaded {len(wordlist)} words from {args.wordlist}")
            except FileNotFoundError:
                warn(f"Wordlist not found: {args.wordlist}, using default.")
        results["subdomains"] = run_subdomain_enum(domain, wordlist, threads, args.fs_threshold)
        if not results["subdomains"]:
            warn("No subdomains found.")

    if not args.no_fingerprint and results["ports"]:
        print(f"\n{Fore.CYAN}[ HTTP FINGERPRINT ]{Style.RESET_ALL}")
        results["fingerprints"] = run_fingerprint(ip, results["ports"])

    if args.add_hosts:
        print(f"\n{Fore.CYAN}[ /ETC/HOSTS UPDATE ]{Style.RESET_ALL}")
        entries = []
        if target != ip:  # target was a domain, not a bare IP
            entries.append((ip, target))
        for s in results["subdomains"]:
            if not s.get("fs_flag") and s["ips"]:
                entries.append((s["ips"][0], s["subdomain"]))

        # Pull domain (and DC hostname, if discovered) from LDAP anon/guest
        # bind results -- this is what makes --add-hosts useful on a bare-IP
        # AD scan where no subdomain enum ran at all.
        ldap = results.get("ad", {}).get("ldap", {})
        for bind_type in ("anonymous", "guest"):
            bind_result = ldap.get(bind_type, {})
            if bind_result.get("success") and bind_result.get("naming_context"):
                domain = dn_to_domain(bind_result["naming_context"])
                if domain:
                    entries.append((ip, domain))
                    dc_hostname = bind_result.get("dc_hostname")
                    if dc_hostname:
                        entries.append((ip, f"{dc_hostname}.{domain}"))
                break  # first successful bind wins

        results["hosts_file"] = update_hosts_file(entries)

    elapsed = round(time.time() - start, 2)
    info(f"Scan completed in {elapsed}s")

    print_summary(results)

    if args.output:
        prefix = args.output
        if args.format in ("json", "both"):
            save_json(results, f"{prefix}.json")
        if args.format in ("csv", "both"):
            save_csv(results, f"{prefix}.csv")

if __name__ == "__main__":
    main()
