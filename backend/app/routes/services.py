"""
Industry-grade security utilities — all free, no API keys required.

1. SSL/TLS Certificate Analysis  — OpenSSL live probe + security headers
2. Email Security Audit          — SPF / DKIM / DMARC via Google DoH (free)
3. DNS Intelligence              — Full DNS record inspection via Google DoH
4. Password Breach               — HaveIBeenPwned k-anonymity (HIBP primary, XposedOrNot fallback)
5. Network Port Exposure         — Local raw socket scan
"""
import asyncio, gzip, hashlib, json, math, socket, ssl
from datetime import datetime, timezone
import httpx
from fastapi import APIRouter, Depends, HTTPException
from app.core.auth import require_page_access
from app.models.schemas import UserAccount

router = APIRouter(prefix="/api/services", tags=["services"])
DOH = "https://dns.google/resolve"  # Google DNS-over-HTTPS, free, no auth


# ─── Helpers ──────────────────────────────────────────────────────────────────
def _parse_name(tuples):
    m = {"commonName":"CN","organizationName":"O","countryName":"C","organizationalUnitName":"OU"}
    r = {}
    for rdn in tuples:
        for k, v in rdn:
            r[k] = v
            if k in m: r[m[k]] = v
    return r

def _issuer(d): return d.get("organizationName") or d.get("O") or d.get("commonName") or d.get("CN") or "Unknown"

async def _doh(client: httpx.AsyncClient, name: str, rtype: str) -> list[str]:
    """Query Google DNS-over-HTTPS and return answer data strings."""
    try:
        r = await client.get(DOH, params={"name": name, "type": rtype}, timeout=5.0)
        if r.status_code == 200:
            data = r.json()
            return [a.get("data","") for a in data.get("Answer",[]) if a.get("data")]
    except Exception:
        pass
    return []


# ── 1. SSL / TLS ──────────────────────────────────────────────────────────────
@router.get("/ssl-check")
async def ssl_check(hostname: str, port: int = 443, _: UserAccount = Depends(require_page_access("services"))):
    def _tls():
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=6) as raw:
            with ctx.wrap_socket(raw, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                c, _, bits = tls.cipher()
                return cert, c, bits, tls.version()

    try:
        cert, cipher, bits, ver = await asyncio.to_thread(_tls)
    except ssl.SSLCertVerificationError as e:
        return {"hostname": hostname, "valid": False, "error": str(e)}
    except Exception as e:
        raise HTTPException(422, f"Cannot connect to {hostname}:{port} — {e}")

    not_after  = datetime.strptime(cert["notAfter"],  "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    days  = (not_after - datetime.now(timezone.utc)).days
    issue = _parse_name(cert.get("issuer",[]))
    subj  = _parse_name(cert.get("subject",[]))
    sans  = [v for k,v in cert.get("subjectAltName",[]) if k=="DNS"]

    warnings = []
    if days < 0: warnings.append("🚨 Certificate EXPIRED")
    elif days < 30: warnings.append(f"⚠ Expires in {days} days")
    if ver in ("TLSv1","TLSv1.1","SSLv3"): warnings.append(f"⚠ {ver} is deprecated")
    if bits and bits < 128: warnings.append(f"⚠ Weak cipher ({bits}-bit)")

    # Security headers
    sec_headers, missing_headers = {}, []
    try:
        async with httpx.AsyncClient(timeout=5, verify=False, follow_redirects=True) as c:
            resp = await c.get(f"https://{hostname}/", headers={"User-Agent":"WillSentinel/1.0"})
            h = {k.lower():v for k,v in resp.headers.items()}
            for hdr, label in [
                ("strict-transport-security","HSTS"),("content-security-policy","CSP"),
                ("x-frame-options","X-Frame-Options"),("x-content-type-options","X-Content-Type-Options"),
                ("referrer-policy","Referrer-Policy"),("permissions-policy","Permissions-Policy"),
            ]:
                if hdr in h: sec_headers[label] = h[hdr][:80]
                else: missing_headers.append(label)
    except Exception: missing_headers.append("(could not fetch headers)")

    return {
        "hostname":hostname,"valid":True,
        "subject":subj.get("commonName",hostname),"issuer":_issuer(issue),
        "valid_from":not_before.isoformat(),"expires":not_after.isoformat(),
        "days_until_expiry":days,"subject_alt_names":sans,
        "tls_version":ver,"cipher_suite":cipher,"cipher_bits":bits,
        "cert_warnings":warnings,
        "security_headers":sec_headers,"headers_missing":missing_headers,
    }


# ── 2. Email Security Audit (SPF / DKIM / DMARC) ─────────────────────────────
@router.get("/email-security-audit")
async def email_security_audit(domain: str, _: UserAccount = Depends(require_page_access("services"))):
    """
    Checks the three pillars of email authentication:
    SPF  — Sender Policy Framework  (prevents spoofing)
    DKIM — DomainKeys Identified Mail (cryptographic signing)
    DMARC— Domain-based Message Auth (policy enforcement)
    All queries via Google DNS-over-HTTPS. No API key required.
    """
    async with httpx.AsyncClient(timeout=6, headers={"Accept":"application/json"}) as c:
        # SPF — look for v=spf1 in domain TXT records
        txt_records    = await _doh(c, domain, "TXT")
        spf_records    = [r for r in txt_records if "v=spf1" in r.lower()]
        # DMARC
        dmarc_records  = await _doh(c, f"_dmarc.{domain}", "TXT")
        dmarc          = [r for r in dmarc_records if "v=dmarc1" in r.lower()]
        # DKIM — probe common selectors
        dkim_found = {}
        for sel in ["default","google","mail","smtp","k1","s1","s2","selector1","selector2","dkim"]:
            hits = await _doh(c, f"{sel}._domainkey.{domain}", "TXT")
            if hits and any("v=dkim1" in h.lower() or "p=" in h for h in hits):
                dkim_found[sel] = hits[0][:120]
        # MX — who handles email
        mx_records = await _doh(c, domain, "MX")

    def parse_spf(record):
        parts = record.split()
        mechanisms = [p for p in parts if p not in ("v=spf1",)]
        policy = next((p for p in parts if p.startswith("~all") or p.startswith("-all") or p.startswith("?all") or p.startswith("+all")), None)
        return {"record": record, "mechanisms": mechanisms, "policy": policy,
                "strict": policy in ("-all",), "soft_fail": policy == "~all"}

    def parse_dmarc(record):
        pairs = {k.strip():v.strip() for k,_,v in (p.partition("=") for p in record.split(";") if "=" in p)}
        return {"record": record, "policy": pairs.get("p","none"), "pct": pairs.get("pct","100"),
                "rua": pairs.get("rua",""), "ruf": pairs.get("ruf",""),
                "strict": pairs.get("p") in ("reject","quarantine")}

    findings, score = [], 0
    spf_parsed  = [parse_spf(r)  for r in spf_records]
    dmarc_parsed= [parse_dmarc(r) for r in dmarc]

    if not spf_records:
        findings.append({"type":"error","label":"SPF","msg":"No SPF record found — domain can be spoofed in emails."})
    elif not any(p["strict"] for p in spf_parsed):
        findings.append({"type":"warn","label":"SPF","msg":"SPF is set to soft-fail (~all) not hard-fail (-all)."})
        score += 1
    else: score += 2

    if not dkim_found:
        findings.append({"type":"error","label":"DKIM","msg":"No DKIM selectors found for common selector names."})
    else: score += 2

    if not dmarc:
        findings.append({"type":"error","label":"DMARC","msg":"No DMARC policy — spoofed emails will not be rejected."})
    elif not any(p["strict"] for p in dmarc_parsed):
        findings.append({"type":"warn","label":"DMARC","msg":f"DMARC policy is '{dmarc_parsed[0]['policy']}' not reject/quarantine."})
        score += 1
    else: score += 2

    grade = "A" if score >= 5 else "B" if score >= 3 else "C" if score >= 1 else "F"

    return {
        "domain":domain,"grade":grade,"score":f"{score}/6",
        "spf":{"found":bool(spf_records),"records":spf_parsed},
        "dkim":{"found":bool(dkim_found),"selectors":dkim_found},
        "dmarc":{"found":bool(dmarc),"records":dmarc_parsed},
        "mx_records":mx_records,
        "findings":findings,
        "summary": f"Grade {grade}: " + (
            "Excellent email security posture." if grade=="A" else
            "Good — minor improvements possible." if grade=="B" else
            "Partial protection — gaps exist." if grade=="C" else
            "Critical gaps — domain is spoofable."),
    }


# ── 3. DNS Intelligence ───────────────────────────────────────────────────────
@router.get("/dns-intelligence")
async def dns_intelligence(domain: str, _: UserAccount = Depends(require_page_access("services"))):
    """
    Full DNS record inspection — A, AAAA, MX, NS, TXT, CAA, CNAME records.
    Flags misconfigurations: missing CAA, wildcard records, dangling CNAMEs.
    Uses Google DNS-over-HTTPS (free, no auth).
    """
    async with httpx.AsyncClient(timeout=8, headers={"Accept":"application/json"}) as c:
        a, aaaa, mx, ns, txt, caa, cname = await asyncio.gather(
            _doh(c,domain,"A"), _doh(c,domain,"AAAA"), _doh(c,domain,"MX"),
            _doh(c,domain,"NS"), _doh(c,domain,"TXT"), _doh(c,domain,"CAA"),
            _doh(c,domain,"CNAME"),
        )

    spf   = [r for r in txt if "v=spf1" in r.lower()]
    dmarc_txt = []
    try:
        async with httpx.AsyncClient(timeout=4) as c:
            dmarc_txt = await _doh(c, f"_dmarc.{domain}", "TXT")
    except Exception: pass

    flags = []
    if not caa:    flags.append({"sev":"warn","msg":"No CAA record — any CA can issue certs for this domain."})
    if not spf:    flags.append({"sev":"warn","msg":"No SPF record found."})
    if not dmarc_txt: flags.append({"sev":"warn","msg":"No DMARC policy found."})
    if any("*" in r for r in a+aaaa): flags.append({"sev":"info","msg":"Wildcard DNS record detected."})
    if cname and not a: flags.append({"sev":"info","msg":"Domain resolves via CNAME — check for dangling record."})

    return {
        "domain":domain,
        "records":{
            "A":a,"AAAA":aaaa,"MX":mx,"NS":ns,
            "TXT":[r[:120] for r in txt],"CAA":caa,"CNAME":cname,
        },
        "email_security":{"SPF":spf,"DMARC":dmarc_txt},
        "flags":flags,
        "summary":f"{sum(len(v) for v in [a,aaaa,mx,ns,txt,caa,cname])} DNS records found. {len(flags)} flag(s).",
    }


# ── 4. Password Breach ────────────────────────────────────────────────────────
@router.get("/password-exposure-check")
async def password_exposure_check(password: str, _: UserAccount = Depends(require_page_access("services"))):
    sha1 = hashlib.sha1(password.encode()).hexdigest().upper()
    prefix5, suffix = sha1[:5], sha1[5:]
    count, source = 0, "HaveIBeenPwned"
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.get(f"https://api.pwnedpasswords.com/range/{prefix5}",
                            headers={"Add-Padding":"true","User-Agent":"WillSentinel/1.0"})
            r.raise_for_status()
            for line in r.text.splitlines():
                parts = line.strip().split(":")
                if len(parts)>=2 and parts[0].upper()==suffix:
                    count = int(parts[1].strip()); break
    except httpx.HTTPError:
        source = "XposedOrNot (HIBP unavailable)"
        try:
            async with httpx.AsyncClient(timeout=5) as c:
                xr = await c.get(f"https://api.xposedornot.com/v1/pass-anon/{sha1[:10]}")
                if xr.status_code==200:
                    xd = xr.json()
                    ms = xd.get("SearchPassAnon",{}).get("anon",[]) if isinstance(xd.get("SearchPassAnon"),dict) else xd.get("SearchPassAnon",[])
                    for e in ms:
                        es,_,cs = str(e).upper().partition(":")
                        if es==sha1[10:]: count=int(cs) if cs.isdigit() else 1; break
        except Exception as xe:
            raise HTTPException(502, f"Both HIBP and XposedOrNot unreachable: {xe}")

    return {
        "exposed":count>0, "times_seen":count, "source":source,
        "verdict": (f"🚨 Compromised — seen {count:,}× in breach databases. Stop using immediately." if count>0
                    else "✅ Not found in known breach databases."),
        "strength": _strength(password),
    }


# ── 5. Port Exposure Scan ─────────────────────────────────────────────────────
@router.get("/local-port-scan")
async def local_port_scan(_: UserAccount = Depends(require_page_access("services"))):
    PORTS = {21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",443:"HTTPS",
             445:"SMB",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",5900:"VNC",
             6379:"Redis",8080:"HTTP-alt",27017:"MongoDB"}
    RISKY = {23,445,3389,5900,6379}
    def _scan():
        res=[]
        for port,svc in PORTS.items():
            s=socket.socket(); s.settimeout(0.3)
            try:
                if s.connect_ex(("127.0.0.1",port))==0:
                    res.append({"port":port,"service":svc,"risky":port in RISKY})
            finally: s.close()
        return res
    open_ports = await asyncio.to_thread(_scan)
    risky=[p for p in open_ports if p["risky"]]
    return {"scanned_at":datetime.now(timezone.utc).isoformat(),
            "open_ports":open_ports,"risky_ports_open":risky,
            "summary":f"{len(open_ports)} open · {len(risky)} high-risk." if open_ports else "No risky ports open."}


# ── Password strength ─────────────────────────────────────────────────────────
def _strength(pw):
    l,lo,up,di,sy=len(pw),any(c.islower() for c in pw),any(c.isupper() for c in pw),any(c.isdigit() for c in pw),any(not c.isalnum() for c in pw)
    cs=(26 if lo else 0)+(26 if up else 0)+(10 if di else 0)+(32 if sy else 0)
    en=l*math.log2(cs) if cs else 0
    issues=[]
    if l<8: issues.append("Too short")
    if not(lo and up): issues.append("No mixed case")
    if not di: issues.append("No digits")
    if not sy: issues.append("No symbols")
    for seq in("123","abc","qwerty","password","admin"):
        if seq in pw.lower(): issues.append(f"Weak pattern: '{seq}'")
    crack=(2**en)/10_000_000_000 if en else 0
    rating="very strong" if en>=80 else "strong" if en>=60 else "moderate" if en>=40 else "weak" if en>=25 else "very weak"
    def fmt(s):
        if s<1: return "instantly"
        for n,u in [("century",60*60*24*365*100),("year",60*60*24*365),("day",86400),("hour",3600),("minute",60),("second",1)]:
            if s>=u: v=s/u; return f"~{v:,.0f} {'centuries' if n=='century' else n+'s' if v!=1 else n}"
        return "instantly"
    return {"rating":rating,"entropy_bits":round(en,1),"length":l,
            "has_upper":up,"has_lower":lo,"has_digits":di,"has_symbols":sy,
            "crack_time":fmt(crack),"issues":issues}


# ── 6. WHOIS / IP Intelligence ────────────────────────────────────────────────
@router.get("/whois")
async def whois_lookup(query: str, _: UserAccount = Depends(require_page_access("services"))):
    """
    Dual-mode WHOIS intelligence:
    - IP address → ASN, org, country, abuse contact via ip-api.com (free)
    - Domain     → registrar, creation/expiry, nameservers via RDAP (free, IANA)
    Useful for threat investigation: who owns a suspicious IP or domain?
    """
    import re
    is_ip = bool(re.match(r'^\d{1,3}(\.\d{1,3}){3}$', query.strip()))

    if is_ip:
        try:
            async with httpx.AsyncClient(timeout=6) as c:
                r = await c.get(
                    f"http://ip-api.com/json/{query}",
                    params={"fields": "status,message,country,countryCode,region,regionName,city,isp,org,as,asname,reverse,mobile,proxy,hosting,query"}
                )
                data = r.json()
                if data.get("status") == "success":
                    return {
                        "type": "ip", "query": query,
                        "country": data.get("country"), "country_code": data.get("countryCode"),
                        "city": f"{data.get('city', '')}, {data.get('regionName', '')}".strip(", "),
                        "isp": data.get("isp"), "organisation": data.get("org"),
                        "asn": data.get("as"), "asn_name": data.get("asname"),
                        "reverse_dns": data.get("reverse"),
                        "is_proxy": data.get("proxy", False),
                        "is_hosting": data.get("hosting", False),
                        "is_mobile": data.get("mobile", False),
                        "flags": [
                            f for f in [
                                "⚠ Proxy/VPN/Tor detected" if data.get("proxy") else None,
                                "⚠ Hosting/datacenter IP — unusual for user device" if data.get("hosting") else None,
                            ] if f
                        ],
                        "source": "ip-api.com (free)"
                    }
        except Exception as e:
            raise HTTPException(502, f"IP lookup failed: {e}")
    else:
        # Domain WHOIS via RDAP (free, IANA-operated, no API key)
        domain = query.strip().lower().lstrip("www.")
        tld = domain.split(".")[-1]
        rdap_urls = [
            f"https://rdap.verisign.com/com/v1/domain/{domain}",
            f"https://rdap.nominet.uk/uk/domain/{domain}",
            f"https://rdap.arin.net/registry/domain/{domain}",
        ]
        for rdap_url in rdap_urls:
            try:
                async with httpx.AsyncClient(timeout=6) as c:
                    r = await c.get(rdap_url, headers={"Accept": "application/rdap+json"})
                    if r.status_code == 200:
                        data = r.json()
                        events = {e["eventAction"]: e["eventDate"] for e in data.get("events", [])}
                        nss = [ns.get("ldhName", "") for ns in data.get("nameservers", [])]
                        entities = data.get("entities", [])
                        registrar = next((e.get("vcardArray", [[]])[1] for e in entities
                                         if "registrar" in e.get("roles", [])), [])
                        registrar_name = next((v[3] for v in registrar if isinstance(v, list) and v[0] == "fn"), "Unknown")
                        status = data.get("status", [])
                        return {
                            "type": "domain", "query": domain,
                            "registrar": registrar_name,
                            "created": events.get("registration", "Unknown")[:10],
                            "expires": events.get("expiration", "Unknown")[:10],
                            "last_changed": events.get("last changed", "Unknown")[:10],
                            "nameservers": nss[:6],
                            "status": status,
                            "flags": [
                                "⚠ Domain locked — transfer protection active" if "client transfer prohibited" in " ".join(status).lower() else None,
                                "⚠ Domain expires soon — check renewal" if events.get("expiration","")[:4] <= "2026" else None,
                            ],
                            "source": "RDAP (IANA, free)"
                        }
            except Exception:
                continue
        raise HTTPException(502, f"WHOIS data not found for '{query}'. Try a .com or .uk domain, or an IP address.")
