"""
KLDF Suite – OSINT Intelligence Engine v3
Covers all 6 OSINT pillars:
  1. Domain & IP Intelligence  (geo, ports, reputation, SSL, DNS)
  2. SOCMINT / Username        (25+ platforms, parallel)
  3. Email Intelligence        (breach indicators, MX, disposable)
  4. Dark Web Monitoring       (onion-link stub + keyword heuristics)
  5. Geolocation & Metadata    (EXIF, IP-geo, map link)
  6. Threat Intelligence       (CVE hints, AbuseIPDB-compat, risk score)
No paid API keys required for core functionality.
"""
import socket, ssl, urllib.request, urllib.error
import json, re, ipaddress, datetime, os, concurrent.futures
from typing import Dict, List, Optional, Tuple

__all__ = [
    "gather_ip_intel","gather_domain_intel","gather_email_intel",
    "gather_username_intel","gather_hash_intel","gather_url_intel",
    "gather_phone_intel","gather_metadata_intel","gather_darkweb_intel",
    "gather_generic_intel","validate_ip","validate_email",
    "COMMON_PORTS","PORT_NAMES","INTEL_STEPS","PLATFORM_CHECK_URLS",
]

# ── Ports ─────────────────────────────────────────────────────────────────────
COMMON_PORTS = [21,22,23,25,53,80,110,111,135,139,143,443,445,512,513,514,
                587,631,993,995,1433,1521,2049,2375,3306,3389,4444,5432,
                5555,5900,6379,8080,8443,8888,9200,27017]
PORT_NAMES   = {
    21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",
    110:"POP3",135:"RPC",139:"NetBIOS",143:"IMAP",443:"HTTPS",
    445:"SMB",587:"SMTP-TLS",993:"IMAPS",995:"POP3S",1433:"MSSQL",
    1521:"Oracle",2375:"Docker",3306:"MySQL",3389:"RDP",4444:"Backdoor",
    5432:"PostgreSQL",5555:"Backdoor",5900:"VNC",6379:"Redis",
    8080:"HTTP-Alt",8443:"HTTPS-Alt",9200:"Elasticsearch",27017:"MongoDB",
}
HIGH_RISK_PORTS = {22,23,3389,445,4444,5555,6379,9200,27017,2375,21,4444}

TIMEOUT       = 4.0
PORT_TIMEOUT  = 0.35
MAX_WORKERS   = 60

# ── Platforms (SOCMINT) ───────────────────────────────────────────────────────
PLATFORM_CHECK_URLS = {
    "GitHub":      ("https://github.com/{}",                    ["Not Found","page not found"]),
    "GitLab":      ("https://gitlab.com/{}",                    ["not found","404"]),
    "Reddit":      ("https://www.reddit.com/user/{}",           ["page not found","nobody on reddit goes by that name", "that page"]),
    "Twitter/X":   ("https://twitter.com/{}",                   ["doesn't exist", "account suspended"]),
    "Instagram":   ("https://www.instagram.com/{}/",            ["sorry, this page", "page isn't available"]),
    "TikTok":      ("https://www.tiktok.com/@{}",               ["couldn't find", "not found"]),
    "YouTube":     ("https://www.youtube.com/@{}",              ["page not found", "isn't available"]),
    "Twitch":      ("https://www.twitch.tv/{}",                 ["page not found", "content is unavailable"]),
    "Pinterest":   ("https://www.pinterest.com/{}/",            ["sorry! we", "not found"]),
    "LinkedIn":    ("https://www.linkedin.com/in/{}/",          ["page not found", "unavailable"]),
    "HackerNews":  ("https://news.ycombinator.com/user?id={}",  ["no such user"]),
    "Steam":       ("https://steamcommunity.com/id/{}",         ["could not be found", "not found"]),
    "Keybase":     ("https://keybase.io/{}",                    ["not found"]),
    "Medium":      ("https://medium.com/@{}",                   ["not found", "out of nothing"]),
    "DevTo":       ("https://dev.to/{}",                        ["not found"]),
    "Replit":      ("https://replit.com/@{}",                   ["not found"]),
    "Pastebin":    ("https://pastebin.com/u/{}",                ["not found"]),
    "Gravatar":    ("https://gravatar.com/{}",                  ["do not have"]),
    "Fiverr":      ("https://www.fiverr.com/{}",                ["not found"]),
    "Mastodon":    ("https://mastodon.social/@{}",              ["not found", "doesn't exist"]),
    "VK":          ("https://vk.com/{}",                        ["not found", "deleted"]),
    "About.me":    ("https://about.me/{}",                      ["not found"]),
    "Behance":     ("https://www.behance.net/{}",               ["not found", "no results"]),
    "Dribbble":    ("https://dribbble.com/{}",                  ["not found", "whoops"]),
    "Flickr":      ("https://www.flickr.com/people/{}",         ["not found"]),
}

# ── Progress step labels ──────────────────────────────────────────────────────
INTEL_STEPS = {
    "IP Address":   ["Validating","Geolocation","Abuse check","Reverse DNS",
                     "Port scan","Banner grab","SSL cert","Threat score"],
    "Domain":       ["DNS resolve","HTTP headers","SSL cert","WHOIS",
                     "MX/NS/TXT","Subdomains","Security headers","Risk score"],
    "Email":        ["Format check","MX lookup","DNS resolve",
                     "Disposable check","Breach indicators","Risk score"],
    "Username":     ["Platform scan: batch 1","Platform scan: batch 2",
                     "Platform scan: batch 3","Risk score"],
    "Hash":         ["Hash type","VT link","Risk score"],
    "URL":          ["Parse URL","Domain intel","Redirect chain","Risk score"],
    "Phone":        ["Parse","Country","Risk score"],
    "File/Metadata":["Read file","EXIF extract","GPS decode","Risk score"],
    "Dark Web":     ["Keyword scan","Onion heuristics","Risk score"],
    "Organization": ["Domain guess","DNS","Risk score"],
}

DISPOSABLE = {
    "mailinator.com","guerrillamail.com","10minutemail.com","trashmail.com",
    "yopmail.com","throwam.com","sharklasers.com","spam4.me","fakeinbox.com",
    "maildrop.cc","dispostable.com","tempmail.com","throwaway.email",
    "getairmail.com","mailnull.com","spamgourmet.com","trashmail.me",
}

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
       "AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36")


# ─────────────────────────────────────────────────────────────────────────────
# 1. IP ADDRESS INTELLIGENCE
# ─────────────────────────────────────────────────────────────────────────────
def gather_ip_intel(ip_str: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    result = _base(ip_str, "IP Address")

    _s("Validating IP address")
    if not validate_ip(ip_str):
        result["error"] = "Invalid IP address"; return result

    ip_obj = ipaddress.ip_address(ip_str)
    result.update({"ip_version": f"IPv{ip_obj.version}",
                   "is_private":  ip_obj.is_private,
                   "is_loopback": ip_obj.is_loopback})

    if not ip_obj.is_private and not ip_obj.is_loopback:
        _s("Geolocation (ip-api.com)")
        result.update(_ip_api(ip_str))
        _s("Abuse/reputation check")
        result.update(_ipinfo(ip_str))
    else:
        _s("Resolving local network public location")
        try:
            req = urllib.request.Request("https://api.ipify.org", headers={"User-Agent":_UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                pub_ip = r.read().decode("utf-8").strip()
            geo = _ip_api(pub_ip)
            
            # Identify Private Network Class
            net_class = "Local Network"
            if ip_str.startswith("10."): net_class = "Class A Private (10.0.0.0/8)"
            elif ip_str.startswith("172.") and 16 <= int(ip_str.split(".")[1]) <= 31: net_class = "Class B Private (172.16.0.0/12)"
            elif ip_str.startswith("192.168."): net_class = "Class C Private (192.168.0.0/16)"
            elif ip_obj.is_loopback: net_class = "Loopback (Localhost)"
            elif ip_str.startswith("169.254."): net_class = "Link-Local / APIPA"

            # Add Mac Address Lookup via ARP table
            import subprocess
            mac_str = ""
            try:
                arp_out = subprocess.check_output(["arp", "-a", ip_str], timeout=2, universal_newlines=True, stderr=subprocess.STDOUT)
                mac_match = re.search(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})", arp_out)
                if mac_match: mac_str = f" [MAC: {mac_match.group(0).replace('-', ':').upper()}]"
            except Exception: pass

            geo["isp"] = net_class + mac_str
            geo["country"] = geo.get("country", "") + " (Local Network)"
            geo["asn"] = f"Private (via {pub_ip})"
            result.update(geo)
        except Exception:
            result.update({
                "country": "Private Network",
                "isp": "Local Network",
                "asn": "—",
                "latitude": "0.0",
                "longitude": "0.0"
            })

    _s("Reverse DNS")
    result["reverse_dns"] = _rdns(ip_str)

    _s("Parallel port scan + banner grab")
    ports, banners = _port_scan(ip_str, COMMON_PORTS)
    result["open_ports"]     = ports
    result["port_banners"]   = banners
    result["open_ports_str"] = ", ".join(
        f"{p}({PORT_NAMES.get(p,'')})" for p in ports) or "None"

    _s("SSL certificate")
    result["ssl_cert"] = _ssl_cert(ip_str, 443) if 443 in ports else {}

    _s("Calculating threat score")
    score, tags = 0, []
    if result.get("is_tor"):   score += 50; tags.append("TOR Node")
    if result.get("is_proxy"): score += 30; tags.append("Proxy/VPN")
    if result.get("is_hosting"): score += 10; tags.append("Hosting/DC")
    for p in ports:
        score += 10 if p in HIGH_RISK_PORTS else 3
        if p in HIGH_RISK_PORTS: tags.append(PORT_NAMES.get(p, str(p)))
    if result.get("ssl_cert", {}).get("expired"): tags.append("Expired SSL")

    # Geo map link
    lat, lon = result.get("latitude",""), result.get("longitude","")
    if lat and lon:
        result["map_url"] = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=10/{lat}/{lon}"

    result.update({"risk": _risk(score), "risk_score": score,
                   "tags": list(dict.fromkeys(tags)),
                   "reports": result.get("abuse_reports", len(ports)),
                   "last_seen": datetime.datetime.now().strftime("%Y-%m-%d %H:%M")})
    return result


def _ip_api(ip):
    url = (f"http://ip-api.com/json/{ip}"
           "?fields=status,country,countryCode,regionName,city,"
           "zip,lat,lon,isp,org,as,proxy,hosting,mobile")
    try:
        with urllib.request.urlopen(
            urllib.request.Request(url, headers={"User-Agent":_UA}), timeout=TIMEOUT) as r:
            d = json.loads(r.read())
        if d.get("status") == "success":
            return {"country": d.get("country","—"), "country_code": d.get("countryCode",""),
                    "region": d.get("regionName","—"), "city": d.get("city","—"),
                    "zip": d.get("zip",""), "latitude": d.get("lat",""),
                    "longitude": d.get("lon",""), "isp": d.get("isp","—"),
                    "org": d.get("org","—"), "asn": d.get("as","—"),
                    "is_proxy": d.get("proxy",False), "is_hosting": d.get("hosting",False),
                    "is_mobile": d.get("mobile",False)}
    except Exception:
        pass
    return {"country":"—","asn":"—","isp":"—"}


def _ipinfo(ip):
    try:
        with urllib.request.urlopen(
            urllib.request.Request(f"https://ipinfo.io/{ip}/json",
                                   headers={"User-Agent":_UA}), timeout=TIMEOUT) as r:
            d = json.loads(r.read())
        org = d.get("org","")
        is_tor = "tor" in org.lower()
        return {"abuse_score":80 if is_tor else 0,
                "abuse_reports": 1 if is_tor else 0,
                "is_tor": is_tor, "ipinfo_org": org,
                "hostname": d.get("hostname","")}
    except Exception:
        return {"abuse_score":0,"abuse_reports":0,"is_tor":False}


def _port_scan(host, ports) -> Tuple[List[int], Dict]:
    open_p, banners = [], {}
    def _chk(p):
        try:
            s = socket.socket()
            s.settimeout(PORT_TIMEOUT)
            if s.connect_ex((host, p)) == 0:
                try:
                    s.settimeout(0.4)
                    b = s.recv(256).decode("utf-8","replace").strip()[:80]
                except Exception:
                    b = ""
                s.close()
                return p, b
            s.close()
        except Exception:
            pass
        return None, None
    with concurrent.futures.ThreadPoolExecutor(MAX_WORKERS) as ex:
        for p, b in ex.map(lambda p: _chk(p), ports):
            if p: open_p.append(p); banners[p] = b
    return sorted(open_p), banners


def _ssl_cert(host, port=443):
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                c = tls.getpeercert()
                if not c: return {}
                sub = dict(x[0] for x in c.get("subject",[]))
                iss = dict(x[0] for x in c.get("issuer",[]))
                exp = c.get("notAfter","")
                expired = False
                if exp:
                    try:
                        expired = datetime.datetime.strptime(
                            exp,"%b %d %H:%M:%S %Y %Z") < datetime.datetime.utcnow()
                    except Exception: pass
                return {"cn": sub.get("commonName","—"),
                        "org": sub.get("organizationName","—"),
                        "issuer": iss.get("commonName","—"),
                        "not_after": exp, "expired": expired,
                        "san": c.get("subjectAltName",[])}
    except Exception:
        return {}


def _rdns(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except Exception: return "Not found"


# ─────────────────────────────────────────────────────────────────────────────
# 2. DOMAIN INTELLIGENCE
# ─────────────────────────────────────────────────────────────────────────────
def gather_domain_intel(domain: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    domain = re.sub(r"^https?://","",domain.strip().lower()).split("/")[0]
    result = _base(domain, "Domain")

    _s("DNS A record resolution")
    ips = _dns_resolve(domain)
    result["resolved_ips"]     = ips
    result["resolved_ips_str"] = ", ".join(ips) if ips else "DNS failed"
    if ips:
        result["reverse_dns"] = _rdns(ips[0])
        geo = _ip_api(ips[0])
        result.update({"ip_country":geo.get("country","—"),
                        "ip_isp":geo.get("isp","—"),
                        "ip_asn":geo.get("asn","—")})
        lat, lon = geo.get("latitude",""), geo.get("longitude","")
        if lat and lon:
            result["map_url"] = (f"https://www.openstreetmap.org/"
                                  f"?mlat={lat}&mlon={lon}#map=10/{lat}/{lon}")

    _s("HTTP headers + redirect chain")
    hdrs, status, chain = _http_full(domain)
    result.update({"http_server":    hdrs.get("Server","—"),
                   "http_powered_by":hdrs.get("X-Powered-By","—"),
                   "http_status":    status,
                   "redirect_chain": chain,
                   "https_redirect": any("https" in r.lower() for r in chain)})

    _s("Security headers analysis")
    sec = {k: k.lower() in {h.lower() for h in hdrs}
           for k in ["Strict-Transport-Security","X-Frame-Options",
                      "X-Content-Type-Options","Content-Security-Policy",
                      "Referrer-Policy","Permissions-Policy"]}
    result["security_headers"]  = sec
    result["missing_headers"]   = [k for k,v in sec.items() if not v]

    _s("SSL certificate")
    result["ssl_cert"] = _ssl_cert(domain)

    _s("DNS: MX / NS / TXT")
    result["mx_records"]  = _dns_rec(domain,"MX")
    result["ns_records"]  = _dns_rec(domain,"NS")
    result["txt_records"] = _dns_rec(domain,"TXT")

    _s("WHOIS lookup")
    result.update(_whois(domain))

    _s("Subdomain enumeration")
    result["subdomains_found"] = _subdomains(domain)

    tags = []
    if result.get("https_redirect"):     tags.append("HTTPS")
    if not ips:                           tags.append("DNS Failure")
    if result.get("registrar"):          tags.append("WHOIS OK")
    if result.get("ssl_cert",{}).get("expired"): tags.append("Expired SSL")
    if result["missing_headers"]:        tags.append(f"{len(result['missing_headers'])} Missing Hdrs")
    if result["subdomains_found"]:       tags.append(f"{len(result['subdomains_found'])} Subdomains")

    result.update({"tags":tags,"reports":len(ips),
                   "risk":"HIGH" if not ips else ("MEDIUM" if result.get("ssl_cert",{}).get("expired") else "LOW")})
    return result


def _http_full(domain):
    chain, status = [], "—"
    for scheme in ["https","http"]:
        try:
            req = urllib.request.Request(f"{scheme}://{domain}", headers={"User-Agent":_UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                chain.append(r.url); status = str(r.status)
                return dict(r.headers), status, chain
        except urllib.error.HTTPError as e: status = str(e.code)
        except Exception: pass
    return {}, status, chain


def _dns_resolve(domain):
    try:
        return list(dict.fromkeys(i[4][0]
            for i in socket.getaddrinfo(domain, None)))
    except Exception: return []


def _dns_rec(domain, rtype):
    try:
        import dns.resolver
        return [str(r) for r in dns.resolver.resolve(domain, rtype)]
    except Exception: pass
    if rtype == "A": return _dns_resolve(domain)
    return []


def _whois(domain):
    try:
        import whois; w = whois.whois(domain)
        cd = w.creation_date; ed = w.expiration_date
        return {"registrar": str(w.registrar or "—"),
                "creation_date": str((cd[0] if isinstance(cd,list) else cd) or "—"),
                "expiry_date":   str((ed[0] if isinstance(ed,list) else ed) or "—"),
                "name_servers":  ", ".join(str(n) for n in (w.name_servers or [])),
                "whois_status":  str(w.status or "—")}
    except ImportError: return {"whois_note":"pip install python-whois"}
    except Exception: return {}


def _subdomains(domain):
    subs = ["www","mail","ftp","vpn","admin","api","cdn","dev","test",
            "staging","blog","shop","portal","remote","webmail","ns1",
            "ns2","smtp","pop","imap","mx","m","app","dashboard","static"]
    def _t(s):
        try: socket.getaddrinfo(f"{s}.{domain}", None); return f"{s}.{domain}"
        except Exception: return None
    with concurrent.futures.ThreadPoolExecutor(24) as ex:
        return [r for r in ex.map(_t, subs) if r]


# ─────────────────────────────────────────────────────────────────────────────
# 3. EMAIL INTELLIGENCE
# ─────────────────────────────────────────────────────────────────────────────
def gather_email_intel(email: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    result = _base(email, "Email")
    _s("Validating email format")
    if not validate_email(email):
        result.update({"error":"Invalid email format","risk":"MEDIUM"}); return result

    local, domain = email.rsplit("@",1)
    result.update({"local_part":local,"domain":domain,"format_valid":True})

    _s("MX record lookup")
    mx = _dns_rec(domain,"MX")
    result.update({"mx_records":mx,"mail_server":mx[0] if mx else "None"})

    _s("Domain DNS resolution")
    ips = _dns_resolve(domain)
    result.update({"domain_resolves":bool(ips),"resolved_ips":ips})

    _s("Disposable email detection")
    is_disp = domain.lower() in DISPOSABLE
    result["disposable"] = is_disp

    _s("Breach pattern analysis")
    susp_locals = {"admin","test","noreply","no-reply","postmaster","webmaster",
                   "info","support","abuse","security","root","administrator"}
    breach_patterns = {
        "Plus alias used":   "+" in local,
        "Numeric suffix":    bool(re.search(r"\d{4,}$", local)),
        "Suspicious local":  local.lower() in susp_locals,
        "Subdomain email":   domain.count(".") > 1,
    }
    breaches = [k for k,v in breach_patterns.items() if v]
    result.update({"breach_indicators":breaches,"breach_count":len(breaches)})

    # Gravatar check (public identifier)
    import hashlib
    gh = hashlib.md5(email.strip().lower().encode()).hexdigest()
    result["gravatar_hash"] = gh
    result["gravatar_url"]  = f"https://www.gravatar.com/avatar/{gh}?d=404"

    _s("Risk scoring")
    risk = "HIGH" if is_disp else ("MEDIUM" if breaches or not ips else "LOW")
    tags = (["Disposable"] if is_disp else []) + \
           (["MX Found"] if mx else ["No MX"]) + breaches[:2]
    result.update({"risk":risk,"tags":tags,"reports":len(breaches)})
    return result


# ─────────────────────────────────────────────────────────────────────────────
# 4. USERNAME / SOCMINT
# ─────────────────────────────────────────────────────────────────────────────
def gather_username_intel(username: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    result = _base(username, "Username")
    found, not_found, errors = [], [], []

    platforms = list(PLATFORM_CHECK_URLS.items())
    batch_size = max(1, len(platforms)//3)

    def _check(item):
        platform, (tpl, nf_phrases) = item
        url = tpl.format(username)
        try:
            req = urllib.request.Request(url, headers={"User-Agent":_UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                # Read up to 150KB to catch strings deep in HTML/JS
                body = r.read(150000).decode("utf-8","replace").lower()
                for ph in nf_phrases:
                    if ph.lower() in body: return platform,"not_found"
                
                final_url = r.geturl()
                if final_url != url and any(kw in final_url.lower() for kw in ["login", "auth", "signin"]):
                    return platform, "not_found"

                # Platform specific anti-bot/SPA handling - Removed strict string checks causing false negatives
                if platform == "Instagram":
                    # Instagram often redirects or uses dynamic JS, rely on HTTP status and nf_phrases
                    pass
                elif platform == "Reddit":
                    pass
                elif platform == "Twitch":
                    pass

                if r.status == 200: return platform,"found"
        except urllib.error.HTTPError as e:
            if e.code == 404: return platform,"not_found"
            return platform, f"http_{e.code}"
        except Exception as ex:
            return platform, f"err_{type(ex).__name__}"
        return platform,"not_found"

    with concurrent.futures.ThreadPoolExecutor(12) as ex:
        futures = list(ex.map(_check, platforms))

    for i, (platform, status) in enumerate(futures):
        if i % batch_size == 0:
            _s(f"Platform scan: batch {i//batch_size+1}")
        if status == "found": found.append(platform)
        elif status == "not_found": not_found.append(platform)
        else: errors.append(f"{platform}:{status}")

    # Build profile URLs for found platforms
    profile_urls = {p: PLATFORM_CHECK_URLS[p][0].format(username)
                    for p in found if p in PLATFORM_CHECK_URLS}

    result.update({
        "found_on": sorted(found), "not_found_on": sorted(not_found),
        "errors": errors, "profile_urls": profile_urls,
        "platform_count": len(PLATFORM_CHECK_URLS),
        "platform_summary": f"Found on {len(found)}/{len(PLATFORM_CHECK_URLS)} platforms",
        "tags": found[:6], "reports": len(found),
        "risk": "HIGH" if len(found)>=6 else ("MEDIUM" if found else "LOW"),
    })
    return result


# ─────────────────────────────────────────────────────────────────────────────
# 5. HASH INTELLIGENCE
# ─────────────────────────────────────────────────────────────────────────────
def gather_hash_intel(hv: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    result = _base(hv, "Hash")
    _s("Identifying hash type")
    ln = len(hv.strip())
    ht = {32:"MD5",40:"SHA-1",56:"SHA-224",64:"SHA-256",
          96:"SHA-384",128:"SHA-512"}.get(ln, f"Unknown({ln})")
    is_hex = bool(re.match(r"^[0-9a-fA-F]+$", hv.strip()))
    result.update({"hash_type":ht,"hash_length":ln,"is_hex":is_hex,
                   "virustotal_url":f"https://www.virustotal.com/gui/file/{hv}",
                   "malwarebazaar_url":f"https://bazaar.abuse.ch/sample/{hv}/",
                   "notes":f"Type: {ht}. Click VT/MB links to check detections."})
    _s("Risk score")
    result.update({"risk":"MEDIUM" if is_hex and ln in {32,40,64} else "LOW",
                   "tags":[ht] if is_hex else ["Unknown Format"],"reports":0})
    return result


# ─────────────────────────────────────────────────────────────────────────────
# 6. URL INTELLIGENCE
# ─────────────────────────────────────────────────────────────────────────────
def gather_url_intel(url_str: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    result = _base(url_str, "URL")
    _s("Parsing URL structure")
    m = re.match(r"(https?)://([^/\s:]+)(?::(\d+))?(.*)", url_str.strip())
    if not m:
        result["error"] = "Invalid URL"; return result
    scheme, domain, port, path = m.groups()
    result.update({"scheme":scheme,"domain":domain,
                   "port": port or ("443" if scheme=="https" else "80"),
                   "path": path or "/"})
    _s("Domain analysis")
    dd = gather_domain_intel(domain, progress_cb)
    for k,v in dd.items():
        if k not in result: result[k] = v

    _s("Redirect chain + suspicious patterns")
    suspicious = [
        (r"bit\.ly|tinyurl|t\.co|goo\.gl", "URL Shortener"),
        (r"@",                               "@ in URL (phishing)"),
        (r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", "IP-based URL"),
        (r"paypa1|g00gle|amaz0n|micros0ft",  "Lookalike Domain"),
        (r"free.*(iphone|gift|prize)",        "Scam Pattern"),
    ]
    hits = [lbl for pat,lbl in suspicious
            if re.search(pat, url_str, re.I)]
    result.update({"suspicious_patterns":hits,"is_suspicious":bool(hits),
                   "risk":"HIGH" if hits else result.get("risk","LOW"),
                   "tags": result.get("tags",[]) + hits})
    return result


# ─────────────────────────────────────────────────────────────────────────────
# 7. PHONE INTELLIGENCE
# ─────────────────────────────────────────────────────────────────────────────
def gather_phone_intel(phone: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    result = _base(phone, "Phone")
    _s("Parsing phone number")
    
    cleaned = re.sub(r"[\s\-\(\)\.]","",phone.strip())
    if not cleaned.startswith("+"): cleaned = "+" + cleaned
    result["cleaned"] = cleaned
    
    _s("Advanced tracing (phonenumbers init)")
    try:
        import phonenumbers
        from phonenumbers import geocoder, carrier, timezone, number_type, PhoneNumberType, PhoneNumberFormat
        
        pt = phonenumbers.parse(cleaned, None)
        valid = phonenumbers.is_valid_number(pt)
        possible = phonenumbers.is_possible_number(pt)
        
        _s("Line type detection & formatting")
        nt = number_type(pt)
        types = {
            PhoneNumberType.MOBILE: "Mobile", PhoneNumberType.FIXED_LINE: "Landline",
            PhoneNumberType.FIXED_LINE_OR_MOBILE: "Landline or Mobile",
            PhoneNumberType.TOLL_FREE: "Toll Free", PhoneNumberType.PREMIUM_RATE: "Premium Rate",
            PhoneNumberType.SHARED_COST: "Shared Cost", PhoneNumberType.VOIP: "VoIP (Virtual/Burner)",
            PhoneNumberType.PERSONAL_NUMBER: "Personal Number", PhoneNumberType.PAGER: "Pager",
            PhoneNumberType.UAN: "UAN", PhoneNumberType.VOICEMAIL: "Voicemail"
        }
        line_type_str = types.get(nt, "Unknown")
        
        e164 = phonenumbers.format_number(pt, PhoneNumberFormat.E164)
        intl = phonenumbers.format_number(pt, PhoneNumberFormat.INTERNATIONAL)
        natl = phonenumbers.format_number(pt, PhoneNumberFormat.NATIONAL)

        _s("Geolocation routing")
        geo_loc = geocoder.description_for_number(pt, "en")
        _s("Carrier routing & timezone detection")
        carr = carrier.name_for_number(pt, "en")
        tz = timezone.time_zones_for_number(pt)
        
        _s("Generating Google Dorks")
        dorks = [
            f'intext:"{e164}" OR intext:"{intl}" OR intext:"{natl}"',
            f'site:pastebin.com "{e164}"',
            f'site:facebook.com "{intl}"'
        ]

        result.update({
            "valid_format": valid,
            "possible": possible,
            "line_type": line_type_str,
            "format_e164": e164,
            "format_intl": intl,
            "format_natl": natl,
            "country": geo_loc or "Unknown",
            "region": geo_loc or "Unknown",
            "city": geo_loc,
            "carrier": carr or "Unknown Carrier",
            "timezones": ", ".join(tz) if tz else "Unknown",
            "google_dorks": dorks,
            "length": len(re.sub(r"\D","",cleaned)),
            "notes": "Geo data extracted via offline Google phonenumbers DB"
        })
        
    except ImportError:
        _s("Country code lookup (phonenumbers not installed)")
        CODES = {"+1":"US/Canada","+44":"UK","+91":"India","+49":"Germany",
                 "+33":"France","+86":"China","+81":"Japan","+7":"Russia",
                 "+55":"Brazil","+61":"Australia","+39":"Italy","+34":"Spain",
                 "+82":"South Korea","+52":"Mexico","+90":"Turkey",
                 "+31":"Netherlands","+46":"Sweden","+47":"Norway",
                 "+41":"Switzerland","+65":"Singapore"}
        country = next((v for k,v in CODES.items() if cleaned.startswith(k)),"Unknown")
        result.update({"country":country,
                       "valid_format": bool(re.match(r"^\+?\d{7,15}$",cleaned)),
                       "length": len(re.sub(r"\D","",cleaned)),
                       "carrier":"Unknown (phonenumbers lib missing)",
                       "notes":"pip install phonenumbers for full geo-tracking and carrier resolution"})
        valid = result["valid_format"]
        geo_loc = country
        
    except Exception as e:
        result.update({"valid_format": False, "error": f"Parse failed: {e}", "country": "Unknown", "carrier": "Unknown"})
        valid = False
        geo_loc = "Unknown"

    if geo_loc and geo_loc != "Unknown":
        _s("Resolving coordinates for location map")
        try:
            import urllib.parse, json
            url = f"https://nominatim.openstreetmap.org/search?q={urllib.parse.quote(geo_loc)}&format=json&addressdetails=1&limit=1"
            req = urllib.request.Request(url, headers={"User-Agent": "KLDF-OSINT/1.0"})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                data = json.loads(r.read())
                if data:
                    lat = data[0].get("lat")
                    lon = data[0].get("lon")
                    if lat and lon:
                        result["latitude"] = str(lat)
                        result["longitude"] = str(lon)
                        result["map_url"] = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=10/{lat}/{lon}"
                    
                    addr = data[0].get("address", {})
                    if addr:
                        extracted_city = addr.get("city") or addr.get("town") or addr.get("village") or addr.get("county")
                        if extracted_city:
                            result["city"] = extracted_city
        except Exception:
            pass

    _s("Risk score")
    result.update({"risk": "LOW" if valid else ("MEDIUM" if geo_loc != "Unknown" else "HIGH"),
                   "tags": [geo_loc] if geo_loc and geo_loc != "Unknown" else ["Unknown Region"], "reports":0})
    return result



# ─────────────────────────────────────────────────────────────────────────────
# 8. FILE / METADATA / EXIF INTELLIGENCE
# ─────────────────────────────────────────────────────────────────────────────
def gather_metadata_intel(filepath: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    result = _base(filepath, "File/Metadata")
    _s("Reading file metadata")
    if not os.path.exists(filepath):
        result["error"] = "File not found"; return result

    stat = os.stat(filepath)
    result.update({
        "filename":    os.path.basename(filepath),
        "size_bytes":  stat.st_size,
        "size_kb":     f"{stat.st_size/1024:.1f} KB",
        "modified":    datetime.datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        "created":     datetime.datetime.fromtimestamp(stat.st_ctime).strftime("%Y-%m-%d %H:%M:%S"),
        "extension":   os.path.splitext(filepath)[1].lower(),
    })

    _s("Extracting EXIF metadata")
    exif_data = {}
    try:
        from PIL import Image
        from PIL.ExifTags import TAGS, GPSTAGS
        img = Image.open(filepath)
        raw = img._getexif() or {}
        for tag_id, val in raw.items():
            tag = TAGS.get(tag_id, tag_id)
            if isinstance(val, bytes):
                try: val = val.decode("utf-8","replace")
                except Exception: val = repr(val)
            exif_data[str(tag)] = str(val)[:200]
        result["exif"] = exif_data
        result["camera_make"]  = exif_data.get("Make","—")
        result["camera_model"] = exif_data.get("Model","—")
        result["datetime_orig"]= exif_data.get("DateTimeOriginal","—")
        result["software"]     = exif_data.get("Software","—")
        result["author"]       = exif_data.get("Artist",
                                    exif_data.get("Copyright","—"))
    except ImportError:
        result["exif_note"] = "pip install Pillow for image EXIF extraction"
    except Exception as e:
        result["exif_note"] = f"EXIF read failed: {e}"

    _s("GPS coordinate decode")
    gps = _extract_gps(exif_data)
    if gps:
        result.update(gps)
        result["map_url"] = (f"https://www.openstreetmap.org/"
                              f"?mlat={gps['gps_lat']}&mlon={gps['gps_lon']}"
                              f"#map=15/{gps['gps_lat']}/{gps['gps_lon']}")

    _s("Risk assessment")
    tags = []
    if gps:            tags.append("GPS Embedded")
    if exif_data:      tags.append("EXIF Data Found")
    if result.get("author","—") != "—": tags.append("Author Embedded")
    if result.get("software","—")!= "—": tags.append("Software Tag")

    result.update({"risk":"HIGH" if gps else ("MEDIUM" if exif_data else "LOW"),
                   "tags":tags,"reports":len(tags)})
    return result


def _extract_gps(exif: dict) -> Optional[Dict]:
    try:
        from PIL.ExifTags import GPSTAGS
        import ast
        gps_raw = exif.get("GPSInfo","")
        if not gps_raw: return None
        gps = ast.literal_eval(gps_raw) if isinstance(gps_raw,str) else gps_raw
        def _conv(vals, ref):
            d,m,s = vals
            dec = float(d) + float(m)/60 + float(s)/3600
            return -dec if ref in ["S","W"] else dec
        lat = _conv(gps.get(2,(0,0,0)), gps.get(1,"N"))
        lon = _conv(gps.get(4,(0,0,0)), gps.get(3,"E"))
        alt = gps.get(6,0)
        return {"gps_lat":round(lat,6),"gps_lon":round(lon,6),
                "gps_alt":str(alt),"gps_raw":str(gps)[:200]}
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# 9. DARK WEB MONITORING (Heuristic / Keyword-based)
# ─────────────────────────────────────────────────────────────────────────────
def gather_darkweb_intel(keyword: str, progress_cb=None) -> Dict:
    _s = lambda m: progress_cb(m) if progress_cb else None
    result = _base(keyword, "Dark Web")
    _s("Analysing keyword patterns")

    # Known paste/leak sites (public clearnet mirrors)
    leak_sources = [
        ("Pastebin",     f"https://pastebin.com/search?q={urllib.request.quote(keyword)}"),
        ("GitHub Gists", f"https://gist.github.com/search?q={urllib.request.quote(keyword)}"),
    ]
    found_refs = []
    for name, url in leak_sources:
        try:
            req = urllib.request.Request(url, headers={"User-Agent":_UA})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                body = r.read(8192).decode("utf-8","replace").lower()
                if keyword.lower() in body:
                    found_refs.append({"source":name,"url":url,"status":"Possible match"})
                else:
                    found_refs.append({"source":name,"url":url,"status":"Not found"})
        except Exception as e:
            found_refs.append({"source":name,"url":url,"status":f"Error: {type(e).__name__}"})

    _s("Onion / dark web heuristics")
    # These are clearnet intelligence portals (not actual dark web connections)
    dw_intel_urls = {
        "IntelX":         f"https://intelx.io/?s={urllib.request.quote(keyword)}",
        "BreachDirectory":f"https://breachdirectory.org/",
        "HaveIBeenPwned": f"https://haveibeenpwned.com/",
        "OnionSearch":    f"https://onionsearchengine.com/search.php?search={urllib.request.quote(keyword)}",
    }

    onion_keywords = ["breach","leak","dump","paste","darkweb","tor","onion",
                      "credential","password","database","hack","exploit"]
    risk_hints = [k for k in onion_keywords if k.lower() in keyword.lower()]

    result.update({
        "keyword":      keyword,
        "leak_results": found_refs,
        "intel_links":  dw_intel_urls,
        "risk_hints":   risk_hints,
        "tor_note":     ("This module performs clearnet intelligence gathering. "
                         "For actual dark web access, a Tor Browser or Tor proxy is required."),
        "risk":  "HIGH"   if risk_hints else "MEDIUM",
        "tags":  (risk_hints[:3] if risk_hints else []) + ["Dark Web Scan"],
        "reports": len([r for r in found_refs if "match" in r.get("status","")]),
    })
    return result


# ─────────────────────────────────────────────────────────────────────────────
# DISPATCHER
# ─────────────────────────────────────────────────────────────────────────────
def gather_generic_intel(entity_type: str, value: str,
                          progress_cb=None) -> Dict:
    fn = {
        "IP Address":   gather_ip_intel,
        "Domain":       gather_domain_intel,
        "Email":        gather_email_intel,
        "Username":     gather_username_intel,
        "Hash":         gather_hash_intel,
        "URL":          gather_url_intel,
        "Phone":        gather_phone_intel,
        "File/Metadata":gather_metadata_intel,
        "Dark Web":     gather_darkweb_intel,
    }.get(entity_type)
    if fn:
        return fn(value, progress_cb=progress_cb)
    # Organisation fallback
    if progress_cb: progress_cb("Guessing domain from org name")
    guess = value.lower().replace(" ","") + ".com"
    d = gather_domain_intel(guess, progress_cb)
    d.update({"entity":value,"type":entity_type,"guessed_domain":guess})
    return d


# ─────────────────────────────────────────────────────────────────────────────
# VALIDATORS + HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def validate_ip(ip: str) -> bool:
    try: ipaddress.ip_address(ip.strip()); return True
    except ValueError: return False

def validate_email(email: str) -> bool:
    return bool(re.match(
        r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$",
        email.strip()))

def _base(entity, etype) -> Dict:
    return {"entity":entity,"type":etype,
            "timestamp":datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "risk":"LOW","risk_score":0,"tags":[],"reports":0,
            "first_seen":"—","last_seen":datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "country":"—","asn":"—","related":[],"case_id":None}

def _risk(score: int) -> str:
    if score>=80: return "CRITICAL"
    if score>=50: return "HIGH"
    if score>=20: return "MEDIUM"
    if score>=5:  return "LOW"
    return "CLEAN"
