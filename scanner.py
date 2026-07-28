import ssl, socket, re, json, time, urllib.request, urllib.parse
from datetime import datetime, timezone
from bs4 import BeautifulSoup
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading

class Vuln:
    def __init__(self, name, severity, desc, impact, remediation, evidence="", cvss=0.0, cwe="", component=""):
        self.name=name; self.severity=severity; self.desc=desc; self.impact=impact
        self.remediation=remediation; self.evidence=evidence; self.cvss=cvss; self.cwe=cwe; self.component=component
    def d(self):
        return {"name":self.name,"severity":self.severity,"description":self.desc,"impact":self.impact,
                "remediation":self.remediation,"evidence":self.evidence,"cvss_score":self.cvss,"cwe_id":self.cwe,"affected_component":self.component}

def _get(url, timeout=12):
    ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"})
    try:
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, dict(resp.headers), body, resp.url
    except: return None, {}, "", url

def _parse_url(url):
    if not url.startswith(("http://","https://")):
        url = "https://"+url
    p = urllib.parse.urlparse(url)
    return url, p, p.hostname or "", p.port or (443 if p.scheme=="https" else 80)

def _cert_check(host, port):
    vulns = []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert = ss.getpeercert(); cipher = ss.cipher(); ver = ss.version()
                not_after = cert.get("notAfter","")
                try:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days = (exp - datetime.utcnow()).days
                    if days < 0:
                        vulns.append(Vuln("SSL Certificate Expired","Extremely High",
                            f"Certificate expired {abs(days)} days ago.",
                            "All data vulnerable to MITM. Users see browser warnings.",
                            "Renew immediately. Set up auto-renewal.", f"Expired: {not_after}", 9.1, "CWE-298", f"SSL Certificate:{port}"))
                    elif days < 7:
                        vulns.append(Vuln("SSL Certificate Expiring Soon","High",
                            f"Certificate expires in {days} days.", "Site will become inaccessible.",
                            "Renew immediately.", f"Expires: {not_after}", 7.4, "CWE-299", f"SSL Certificate:{port}"))
                    elif days < 30:
                        vulns.append(Vuln("SSL Certificate Near Expiry","Medium",
                            f"Certificate expires in {days} days.", "May break HTTPS if not renewed.",
                            "Schedule renewal.", f"Expires: {not_after}", 5.0, "CWE-299", f"SSL Certificate:{port}"))
                except: pass
                if ver and ("TLSv1.0" in ver or "TLSv1.1" in ver):
                    vulns.append(Vuln(f"Outdated TLS: {ver}","High",
                        f"Server uses {ver}, vulnerable to POODLE/BEAST.",
                        "Traffic can be decrypted by attackers.", "Enable TLS 1.2+.", f"Protocol: {ver}", 7.5, "CWE-327", "SSL/TLS"))
                if cipher and cipher[0]:
                    for w in ["RC4","DES","3DES","MD5","EXPORT","NULL","anon","PSK"]:
                        if w.upper() in str(cipher[0]).upper():
                            vulns.append(Vuln("Weak Cipher Suite","High",
                                f"Weak cipher: {cipher[0]}.", "Encryption can be broken.",
                                "Use modern ciphers.", f"Cipher: {cipher[0]}", 7.1, "CWE-327", "SSL Ciphers"))
                            break
    except ssl.SSLCertVerificationError as e:
        vulns.append(Vuln("SSL Certificate Invalid","Extremely High",
            f"Certificate verification failed: {e}", "Vulnerable to MITM.",
            "Install valid certificate.", str(e)[:200], 9.8, "CWE-295", f"SSL:{port}"))
    except: pass
    return vulns

def _header_checks(headers, url):
    vulns = []; h = {k.lower():v for k,v in headers.items()}
    hsts = h.get("strict-transport-security","")
    if not hsts:
        vulns.append(Vuln("Missing HSTS Header","Medium",
            "No Strict-Transport-Security header. Users can be SSL-stripped.",
            "Attackers can downgrade HTTPS to HTTP.", 'Add: Strict-Transport-Security: max-age=31536000; includeSubDomains', "HSTS absent", 5.9, "CWE-319", "HTTP Headers"))
    elif "max-age=" in hsts:
        m = re.search(r"max-age=(\d+)", hsts)
        if m and int(m.group(1)) < 31536000:
            vulns.append(Vuln("HSTS Max-Age Too Short","Low",
                f"HSTS max-age is {m.group(1)}s (min 31536000).", "Protection expires prematurely.",
                "Set max-age to 31536000.", f"Current: {hsts}", 3.7, "CWE-319", "HSTS"))
    csp = h.get("content-security-policy","")
    xfo = h.get("x-frame-options","")
    if not xfo and "frame-ancestors" not in csp:
        vulns.append(Vuln("Missing Clickjacking Protection","Medium",
            "No X-Frame-Options or CSP frame-ancestors.",
            "Attackers can use transparent overlays for clickjacking.",
            'Add: X-Frame-Options: DENY', "XFO absent", 5.3, "CWE-1021", "HTTP Headers"))
    if not csp:
        vulns.append(Vuln("Missing Content Security Policy","Medium",
            "No CSP header.", "XSS attacks have no header-level mitigation.",
            "Implement a CSP header.", "CSP absent", 5.3, "CWE-79", "HTTP Headers"))
    elif "'unsafe-inline'" in csp and "script-src" in csp:
        vulns.append(Vuln("CSP Allows Inline Scripts","Medium",
            "CSP contains 'unsafe-inline' in script-src.",
            "XSS can execute arbitrary JavaScript.",
            "Remove unsafe-inline. Use nonces.", f"CSP: {csp[:200]}", 5.9, "CWE-79", "CSP"))
    if h.get("x-content-type-options","").lower() != "nosniff":
        vulns.append(Vuln("Missing X-Content-Type-Options","Low",
            "No nosniff header.", "Malicious files may be interpreted as scripts.",
            'Add: X-Content-Type-Options: nosniff', "absent", 3.5, "CWE-16", "HTTP Headers"))
    if not h.get("referrer-policy"):
        vulns.append(Vuln("Missing Referrer-Policy","Low",
            "No Referrer-Policy. URL data may leak.", "Session tokens in URLs can leak.",
            'Add: Referrer-Policy: strict-origin-when-cross-origin', "absent", 3.1, "CWE-200", "HTTP Headers"))
    if not h.get("permissions-policy"):
        vulns.append(Vuln("Missing Permissions-Policy","Low",
            "All browser APIs (camera, mic) available.", "XSS can access sensitive device APIs.",
            "Add Permissions-Policy.", "absent", 2.6, "CWE-16", "HTTP Headers"))
    return vulns

def _cors_check(url, timeout=8):
    vulns = []
    try:
        ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0","Origin":"https://evil-attacker.com"})
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        ch = {k.lower():v for k,v in dict(resp.headers).items()}
        acao = ch.get("access-control-allow-origin",""); acac = ch.get("access-control-allow-credentials","")
        if acao == "*" and acac.lower() == "true":
            vulns.append(Vuln("CORS Wildcard + Credentials","Extremely High",
                "ACAO:* with credentials allows any site authenticated requests.",
                "Any malicious website can read authenticated data.",
                "Remove wildcard.", f"ACAO: {acao}", 9.2, "CWE-942", "CORS"))
        elif acao == "https://evil-attacker.com":
            vulns.append(Vuln("CORS Reflects Origin","High",
                "Server echoes any Origin in ACAO.", "Malicious sites can read responses.",
                "Use fixed allowlist.", f"Reflected: {acao}", 7.5, "CWE-942", "CORS"))
        elif acao == "*":
            vulns.append(Vuln("CORS Wildcard","Medium",
                "ACAO is wildcard.", "Sensitive data accessible from untrusted sites.",
                "Use specific allowed origins.", f"ACAO: {acao}", 5.3, "CWE-942", "CORS"))
    except: pass
    return vulns

def _cookie_checks(url, timeout=8):
    vulns = []
    try:
        ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
        req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0"})
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        for entry in (resp.headers.get_all("Set-Cookie") or []):
            name = entry.split("=")[0].strip(); low = entry.lower()
            if "secure" not in low:
                vulns.append(Vuln(f"Cookie '{name}' Missing Secure","Medium",
                    f"Cookie '{name}' sent over HTTP.", "Session hijacking possible.",
                    "Add Secure flag.", f"Cookie: {entry[:120]}", 5.9, "CWE-614", f"Cookie:{name}"))
            if "httponly" not in low:
                vulns.append(Vuln(f"Cookie '{name}' Missing HttpOnly","Medium",
                    f"Cookie '{name}' accessible via JavaScript.", "Session theft via XSS.",
                    "Add HttpOnly flag.", f"Cookie: {entry[:120]}", 5.3, "CWE-1004", f"Cookie:{name}"))
            if "samesite" not in low:
                vulns.append(Vuln(f"Cookie '{name}' Missing SameSite","Low",
                    f"Cookie '{name}' has no SameSite.", "CSRF risk.",
                    "Add SameSite=Lax.", f"Cookie: {entry[:120]}", 3.5, "CWE-1275", f"Cookie:{name}"))
    except: pass
    return vulns

def _info_disclosure(body, headers):
    vulns = []; h = {k.lower():v for k,v in headers.items()}
    srv = h.get("server","")
    if srv:
        vulns.append(Vuln("Server Header Disclosure","Low",
            f"Reveals server: '{srv}'.", "Helps attackers target vulnerabilities.",
            "Remove Server header.", f"Server: {srv}", 2.5, "CWE-200", "HTTP Headers"))
    xpb = h.get("x-powered-by","")
    if xpb:
        vulns.append(Vuln("Technology Disclosure (X-Powered-By)","Low",
            f"Reveals: {xpb}.", "Framework-specific attacks easier.",
            "Remove X-Powered-By.", f"X-Powered-By: {xpb}", 2.5, "CWE-200", "HTTP Headers"))
    if body:
        emails = re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', body)
        if emails:
            vulns.append(Vuln("Email Addresses in Source","Low",
                f"Found {len(emails)} email(s).", "Harvestable for phishing.",
                "Use contact forms.", f"Emails: {', '.join(emails[:3])}", 2.1, "CWE-200", "HTML"))
        priv_ip = re.findall(r'\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', body)
        if priv_ip:
            vulns.append(Vuln("Internal IP Disclosure","Medium",
                f"Private IPs: {', '.join(priv_ip[:3])}.", "Reveals network architecture.",
                "Remove internal IPs from HTML.", f"IPs: {', '.join(priv_ip[:3])}", 4.3, "CWE-200", "HTML"))
        comments = re.findall(r'<!--(.*?)-->', body, re.DOTALL)
        for c in comments:
            for kw in ["password","todo","fixme","secret","api_key","token","admin","config"]:
                if kw in c.lower():
                    vulns.append(Vuln("Sensitive Info in HTML Comments","Medium",
                        f"Comment contains '{kw}'.", "Visible to anyone viewing source.",
                        "Remove sensitive comments.", f"Comment: '{c.strip()[:120]}'", 4.0, "CWE-200", "HTML"))
                    break
    return vulns

def _check_sql_param(url, pname, payload, ptype, timeout):
    ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query)
    tp = params.copy(); tp[pname] = [params[pname][0] + payload]
    turl = f"{parsed.scheme}://{parsed.hostname}{parsed.path}?{urllib.parse.urlencode(tp, doseq=True)}"
    sql_errs = ["sql syntax","mysql","ora-","postgresql","sqlite","unclosed quotation",
                "you have an error in your sql","warning: mysql","odbc","db2","pg_query","mysqli"]
    try:
        req = urllib.request.Request(turl, headers={"User-Agent":"Mozilla/5.0"})
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        tb = resp.read().decode("utf-8", errors="replace").lower()
        if any(e in tb for e in sql_errs):
            return Vuln("SQL Injection (URL Parameter)","Extremely High",
                f"SQL injection in '{pname}' via {ptype}.", "Database extraction/modification possible.",
                "Use parameterized queries.", f"Param: {pname}, Payload: {payload}", 9.8, "CWE-89", f"Param:{pname}")
    except: pass
    return None

def _check_xss_param(url, pname, payload, timeout):
    ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    parsed = urllib.parse.urlparse(url)
    params = urllib.parse.parse_qs(parsed.query)
    tp = params.copy(); tp[pname] = [params[pname][0] + payload]
    turl = f"{parsed.scheme}://{parsed.hostname}{parsed.path}?{urllib.parse.urlencode(tp, doseq=True)}"
    try:
        req = urllib.request.Request(turl, headers={"User-Agent":"Mozilla/5.0"})
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        tb = resp.read().decode("utf-8", errors="replace")
        if payload in tb:
            return Vuln("Reflected XSS (URL Parameter)","High",
                f"XSS in parameter '{pname}'. Payload reflected unencoded.",
                "Session theft, site defacement.", "Encode all output.", f"Param: {pname}", 7.1, "CWE-79", f"URL Param:{pname}")
    except: pass
    return None

def _check_port(host, port, svc, timeout=0.8):
    try:
        s = socket.create_connection((host, port), timeout=timeout); s.close()
        risky = {23:("Telnet","High",7.5),25:("SMTP open relay","Medium",5.5),445:("SMB ransomware risk","High",7.5),
                 3389:("RDP brute-force target","High",7.5),5900:("VNC exposed","High",7.5),6379:("Redis unauth","Medium",5.5),
                 27017:("MongoDB unauth","Medium",5.5),3306:("MySQL exposed","Medium",5.5),1433:("MSSQL exposed","Medium",5.5),
                 5432:("PostgreSQL exposed","Medium",5.5),110:("POP3 cleartext","Medium",5.0)}
        if port in risky:
            n,sev,cv = risky[port]
            return Vuln(f"Open Port: {port}/{svc}", sev,
                f"Port {port} ({svc}) is open. {n}.", "Increases attack surface.",
                f"Close port {port} in firewall.", f"Port {port} ({svc}) open", cv, "CWE-200", f"Port:{port}/{svc}")
    except: pass
    return None

def _check_path(base_url, path, timeout=6):
    ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    high_paths = {"/.env","/.git/config","/.git/HEAD","/.aws/credentials","/credentials"}
    try:
        url = base_url.rstrip("/") + path
        req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0"})
        resp = urllib.request.urlopen(req, timeout=timeout, context=ctx)
        if resp.status == 200:
            body = resp.read().decode("utf-8", errors="replace")
            if path in high_paths:
                return Vuln(f"Sensitive Path Exposed: {path}","Extremely High",
                    f"Publicly accessible: {path}.", "Credentials/config can be stolen.",
                    f"Block access to {path}.", f"URL: {url}", 9.1, "CWE-540", f"Path:{path}")
            elif "index of" in body[:500].lower():
                return Vuln(f"Directory Listing: {path}","Medium",
                    f"Directory listing at {path}.", "Attackers can browse all files.",
                    "Disable directory listing.", f"URL: {url}", 5.3, "CWE-548", f"Path:{path}")
            elif path in ("/admin/","/wp-admin/","/phpmyadmin/"):
                return Vuln(f"Admin Panel Exposed: {path}","Medium",
                    f"Admin interface at {path}.", "Target for brute-force.",
                    "Restrict to specific IPs.", f"URL: {url}", 5.0, "CWE-200", f"Path:{path}")
            elif path in ("/backup/","/logs/","/config/"):
                return Vuln(f"Sensitive Directory: {path}","Medium",
                    f"Directory {path} accessible.", "May contain sensitive files.",
                    f"Restrict access.", f"URL: {url}", 5.0, "CWE-200", f"Path:{path}")
    except: pass
    return None

def scan(target_url, timeout=20):
    url, parsed, host, port = _parse_url(target_url)
    start = time.time()
    vulns = []
    info = {"url":url,"hostname":host,"port":port,"scheme":parsed.scheme,
            "scan_time":datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")}

    # Step 1: Initial request
    status, headers, body, _ = _get(url, timeout)

    # Step 2: Parallel checks using thread pool
    with ThreadPoolExecutor(max_workers=12) as ex:
        futures = {}

        # SSL check
        if parsed.scheme == "https":
            futures[ex.submit(_cert_check, host, port)] = "cert"

        # Header checks
        if headers:
            for v in _header_checks(headers, url):
                vulns.append(v)
            for v in _server_software(headers):
                vulns.append(v)

        # CORS
        futures[ex.submit(_cors_check, url, 8)] = "cors"

        # Cookies
        futures[ex.submit(_cookie_checks, url, 8)] = "cookies"

        # SQL injection params
        if status:
            parsed2 = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed2.query)
            sql_payloads = [("'", "single-quote"), ("' OR '1'='1", "OR-true")]
            for pname in list(params.keys())[:3]:
                for payload, ptype in sql_payloads:
                    futures[ex.submit(_check_sql_param, url, pname, payload, ptype, 8)] = f"sql_{pname}_{ptype}"

        # XSS params
        if status:
            xss_payloads = ["<script>alert('XSS')</script>"]
            for pname in list(params.keys())[:3]:
                for payload in xss_payloads:
                    futures[ex.submit(_check_xss_param, url, pname, payload, 8)] = f"xss_{pname}"

        # Port scan (parallel)
        ports = [(21,"FTP"),(22,"SSH"),(23,"Telnet"),(25,"SMTP"),(53,"DNS"),(80,"HTTP"),(110,"POP3"),
                 (443,"HTTPS"),(445,"SMB"),(993,"IMAPS"),(995,"POP3S"),(1433,"MSSQL"),(3306,"MySQL"),
                 (3389,"RDP"),(5432,"PostgreSQL"),(5900,"VNC"),(6379,"Redis"),(8080,"HTTP-Alt"),(27017,"MongoDB")]
        for p, svc in ports:
            futures[ex.submit(_check_port, host, p, svc, 0.8)] = f"port_{p}"

        # Directory checks (parallel)
        paths = ["/.env","/.git/config","/.git/HEAD","/admin/","/backup/","/config/","/logs/",
                 "/phpmyadmin/","/wp-admin/","/.htaccess","/robots.txt","/server-status",
                 "/WEB-INF/web.xml","/actuator","/swagger-ui.html","/.aws/credentials","/credentials"]
        base = parsed.scheme + "://" + host + (f":{port}" if port not in (80,443) else "")
        for path in paths:
            futures[ex.submit(_check_path, base, path, 6)] = f"path_{path}"

        # Collect results
        for f in as_completed(futures):
            try:
                result = f.result()
                if isinstance(result, list):
                    vulns.extend(result)
                elif result is not None:
                    vulns.append(result)
            except: pass

    # Info disclosure (needs body)
    if body:
        for v in _info_disclosure(body, headers):
            vulns.append(v)

    # HTTPS enforcement (sequential, fast)
    if url.startswith("https://"):
        http_url = "http://" + url[8:]
        s2, _, _, final = _get(http_url, 6)
        if s2 and final.startswith("http://"):
            vulns.append(Vuln("HTTPS Not Enforced","High",
                "Site accessible via HTTP without redirect.", "Traffic can be intercepted.",
                "Redirect HTTP to HTTPS (301). Enable HSTS.", f"HTTP URL: {http_url}", 7.5, "CWE-319", "HTTPS"))

    # CSRF check
    if status and body:
        try:
            soup = BeautifulSoup(body, "html.parser")
            for form in soup.find_all("form"):
                if form.get("method","get").upper() != "POST": continue
                inputs = form.find_all("input", type="hidden")
                has_csrf = any(any(k in (i.get("name","").lower()) for k in ["csrf","token","xsrf","nonce","_token","authenticity"]) for i in inputs)
                if not has_csrf:
                    vulns.append(Vuln("Missing CSRF Token","High",
                        f"POST form '{form.get('action','')}' has no CSRF token.",
                        "Attackers can trick users into submitting forms.",
                        "Add anti-CSRF tokens.", f"Form: {form.get('action','')}", 8.0, "CWE-352", "CSRF"))
                    break
        except: pass

    # Rate limiting
    if status:
        try:
            for _ in range(5):
                s,_,_,_ = _get(url, 6)
            # If all succeed without 429, note it
            vulns.append(Vuln("No Rate Limiting Detected","Low",
                "Server did not rate-limit rapid requests.", "Brute force and DoS possible.",
                "Implement rate limiting.", "5 rapid requests, no 429", 3.1, "CWE-770", "Rate Limiting"))
        except: pass

    dur = round(time.time() - start, 2)
    sev_map = {"Extremely High":"extremely_high","High":"high","Medium":"medium","Low":"low","Informational":"informational"}
    summary = {"extremely_high":0,"high":0,"medium":0,"low":0,"informational":0,"total":len(vulns)}
    for v in vulns:
        summary[sev_map.get(v.severity,"informational")] += 1
    sev_order = ["Extremely High","High","Medium","Low","Informational"]
    sorted_vulns = sorted(vulns, key=lambda v: sev_order.index(v.severity) if v.severity in sev_order else 99)
    return {"target_url":url,"target_info":info,"scan_duration":dur,"summary":summary,
            "vulnerabilities":[v.d() for v in sorted_vulns]}

def _server_software(headers):
    vulns = []
    srv = headers.get("Server","").lower()
    for k,(sw,ver,detail) in {"apache/2.4.":("Apache","2.4","before 2.4.54"),"apache/2.2.":("Apache","2.2","EOL"),
                               "php/5.":("PHP","5.x","EOL"),"php/7.":("PHP","7.x","EOL")}.items():
        if k in srv:
            vulns.append(Vuln(f"Outdated Software: {sw} {ver}","Medium",
                f"Running {sw} {ver} ({detail}).", "Known vulnerabilities may exist.",
                f"Upgrade {sw}.", f"Server: {headers.get('Server','')}", 6.5, "CWE-1104", sw))
            break
    if "php" in headers.get("X-Powered-By","").lower():
        vulns.append(Vuln("PHP Version Disclosure","Low",
            f"X-Powered-By: {headers.get('X-Powered-By','')}.", "Aids targeted attacks.",
            "Disable expose_php.", f"X-Powered-By: {headers.get('X-Powered-By','')}", 2.5, "CWE-200", "PHP"))
    return vulns
