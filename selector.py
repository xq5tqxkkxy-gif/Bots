#!/usr/bin/env python3
"""
Vladimir VPN selector.
Downloads public Xray/V2Ray subscription lists, tests every server through a real
xray-core SOCKS proxy (HTTP GET https://www.gstatic.com/generate_204), and writes
a Happ subscription with the 10 fastest Wi-Fi servers and the 10 best whitelist servers.

Protocols tested for real: vless, vmess, trojan, shadowsocks (via xray-core).
hysteria2/tuic/others are UDP/QUIC and are skipped (not testable with this method).
Tests run from wherever this script runs (outside Russia on GitHub Actions / the box),
so whitelist effectiveness inside Russian mobile networks is NOT verified.
"""
import argparse, base64, collections, concurrent.futures as cf, datetime, json, os, re
import shutil, socket, subprocess, sys, tempfile, time, urllib.parse, urllib.request, zipfile, statistics

HERE = os.path.dirname(os.path.abspath(__file__))
UA = {"User-Agent": "Mozilla/5.0 (selector)"}

IG = "igareck/vpn-configs-for-russia"
SPL = "splatedk-web/vless-splate-configs-country"
KIZ = "Maskkost93/kizyak-vpn-4.0"

def mirrors(repo, path, gitlab=False):
    u = [f"https://raw.githubusercontent.com/{repo}/main/{path}",
         f"https://cdn.jsdelivr.net/gh/{repo}@main/{path}"]
    if gitlab:
        u.append(f"https://gitlab.com/{repo}/-/raw/main/{path}")
    return u

SOURCES = {
    "wifi": {
        "igareck-mobile": mirrors(IG, "BLACK_VLESS_RUS_mobile.txt", True),
        "igareck-full":   mirrors(IG, "BLACK_VLESS_RUS.txt", True),
        "splate-vless":   mirrors(SPL, "subscriptions/vless.txt"),
    },
    "white": {
        "splate-white":   mirrors(SPL, "subscriptions/whitelist.txt"),
        "kizyak-v8":      mirrors(KIZ, "kizyakbeta8.txt"),
        "igareck-cidr":   mirrors(IG, "WHITE-CIDR-RU-all.txt", True),
    },
}

XRAY_VERSION_URL = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"
GEO_COUNTRY = "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb"
GEO_ASN = "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb"

# ---------------------------------------------------------------- download
def fetch(urls, timeout=25):
    last = None
    for u in urls:
        try:
            req = urllib.request.Request(u, headers=UA)
            data = urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "replace")
            if "://" in data or len(data) > 50:
                return data, u
        except Exception as e:
            last = e
    raise RuntimeError(f"all mirrors failed: {last}")

def decode_sub(text):
    t = text.strip()
    protos = ("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "hy2://", "tuic://")
    if not any(p in t for p in protos):
        try:
            d = base64.b64decode(t + "=" * (-len(t) % 4)).decode("utf-8", "replace")
            if any(p in d for p in protos):
                t = d
        except Exception:
            pass
    return [l.strip() for l in t.splitlines() if "://" in l and not l.strip().startswith("#")]

def b64d(s):
    s = s.replace("-", "+").replace("_", "/")
    return base64.b64decode(s + "=" * (-len(s) % 4))

# ---------------------------------------------------------------- parsing
class Cfg:
    def __init__(self, uri):
        self.uri = uri
        self.proto = uri.split("://")[0].lower()
        self.host = self.port = None
        self.remark = ""
        self.q = {}
        self.vm = None
        self.user = None
        self.ok = False
        self.err = ""
        self.parse()

    def parse(self):
        try:
            if self.proto == "vmess":
                body = self.uri[8:]
                body, _, frag = body.partition("#")
                j = json.loads(b64d(body))
                self.vm = j
                self.host, self.port = j.get("add"), int(j.get("port"))
                self.remark = j.get("ps", "")
                self.ok = bool(self.host and self.port)
            elif self.proto in ("vless", "trojan"):
                u = urllib.parse.urlsplit(self.uri)
                self.host, self.port = u.hostname, u.port or 443
                self.user = urllib.parse.unquote(u.username or "")
                self.q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}
                self.remark = urllib.parse.unquote(u.fragment)
                self.ok = bool(self.host and self.user)
            elif self.proto == "ss":
                rest, _, frag = self.uri[5:].partition("#")
                self.remark = urllib.parse.unquote(frag)
                rest, _, qs = rest.partition("?")
                if "plugin" in qs:
                    self.err = "ss plugin"; return
                if "@" in rest:
                    ui, hp = rest.rsplit("@", 1)
                    if ":" not in ui:
                        ui = b64d(urllib.parse.unquote(ui)).decode()
                    else:
                        ui = urllib.parse.unquote(ui)
                else:
                    dec = b64d(urllib.parse.unquote(rest)).decode()
                    ui, hp = dec.rsplit("@", 1)
                method, _, pw = ui.partition(":")
                h, _, p = hp.rpartition(":")
                self.host, self.port = h.strip("[]"), int(p)
                self.user = (method, pw)
                self.ok = True
            else:
                self.err = f"unsupported protocol {self.proto}"
        except Exception as e:
            self.err = f"parse: {e}"
            self.ok = False

    @property
    def key(self):
        return f"{self.host}:{self.port}"

    def is_placeholder(self):
        return (not self.ok) or self.host in ("127.0.0.1", "0.0.0.0", "localhost") or \
               (self.host or "").startswith("198.18.")

    # ---------------- xray outbound
    def outbound(self, tag):
        q = self.q
        if self.proto == "vmess":
            j = self.vm
            net = j.get("net", "tcp"); sec = "tls" if j.get("tls") in ("tls", True) else "none"
            ob = {"tag": tag, "protocol": "vmess", "settings": {"vnext": [{"address": self.host, "port": self.port,
                  "users": [{"id": j.get("id"), "alterId": int(j.get("aid", 0) or 0), "security": j.get("scy", "auto") or "auto"}]}]}}
            ob["streamSettings"] = self.stream(net, sec, {"sni": j.get("sni") or j.get("host") or "", "fp": j.get("fp", ""),
                                  "alpn": j.get("alpn", ""), "path": j.get("path", ""), "host": j.get("host", ""),
                                  "serviceName": j.get("path", ""), "mode": "", "extra": ""})
            return ob
        if self.proto == "vless":
            net = q.get("type", "tcp"); sec = q.get("security", "none")
            ob = {"tag": tag, "protocol": "vless", "settings": {"vnext": [{"address": self.host, "port": self.port,
                  "users": [{"id": self.user, "encryption": q.get("encryption", "none") or "none",
                             **({"flow": q["flow"]} if q.get("flow") else {})}]}]}}
            ob["streamSettings"] = self.stream(net, sec, q)
            return ob
        if self.proto == "trojan":
            net = q.get("type", "tcp"); sec = q.get("security", "tls")
            ob = {"tag": tag, "protocol": "trojan", "settings": {"servers": [{"address": self.host, "port": self.port, "password": self.user}]}}
            ob["streamSettings"] = self.stream(net, sec, q)
            return ob
        if self.proto == "ss":
            m, pw = self.user
            return {"tag": tag, "protocol": "shadowsocks", "settings": {"servers": [{"address": self.host, "port": self.port, "method": m, "password": pw}]}}
        raise ValueError("unsupported")

    def stream(self, net, sec, q):
        netmap = {"tcp": "tcp", "raw": "tcp", "ws": "ws", "grpc": "grpc", "xhttp": "xhttp", "splithttp": "xhttp",
                  "httpupgrade": "httpupgrade", "kcp": "kcp", "h2": "xhttp", "http": "xhttp"}
        if net not in netmap:
            raise ValueError(f"network {net}")
        n = netmap[net]
        s = {"network": n}
        if sec == "tls":
            t = {"serverName": q.get("sni") or q.get("host") or self.host, "allowInsecure": q.get("allowInsecure") in ("1", "true") or q.get("insecure") in ("1", "true")}
            if q.get("fp"): t["fingerprint"] = q["fp"] if q["fp"] not in ("ios", "android") else "chrome"
            if q.get("alpn"): t["alpn"] = [a for a in urllib.parse.unquote(q["alpn"]).split(",") if a]
            s["security"] = "tls"; s["tlsSettings"] = t
        elif sec == "reality":
            s["security"] = "reality"
            s["realitySettings"] = {"serverName": q.get("sni", ""), "fingerprint": (q.get("fp") if q.get("fp") not in (None, "", "ios", "android") else "chrome"),
                                    "publicKey": q.get("pbk", ""), "shortId": q.get("sid", ""), "spiderX": q.get("spx", "")}
        if n == "ws":
            ws = {"path": q.get("path", "/") or "/"}
            if q.get("host"): ws["headers"] = {"Host": q["host"]}
            s["wsSettings"] = ws
        elif n == "grpc":
            s["grpcSettings"] = {"serviceName": q.get("serviceName", ""), "multiMode": q.get("mode") == "multi"}
        elif n == "xhttp":
            x = {"path": q.get("path", "/") or "/"}
            if q.get("host"): x["host"] = q["host"]
            if q.get("mode"): x["mode"] = q["mode"]
            if q.get("extra"):
                try: x["extra"] = json.loads(urllib.parse.unquote(q["extra"]))
                except Exception: pass
            s["xhttpSettings"] = x
        elif n == "httpupgrade":
            h = {"path": q.get("path", "/") or "/"}
            if q.get("host"): h["host"] = q["host"]
            s["httpupgradeSettings"] = h
        elif n == "kcp":
            s["kcpSettings"] = {"seed": q.get("seed", "")}
        return s

    def renamed(self, label):
        if self.proto == "vmess":
            j = dict(self.vm); j["ps"] = label
            return "vmess://" + base64.b64encode(json.dumps(j, ensure_ascii=False, separators=(",", ":")).encode()).decode()
        base = self.uri.split("#", 1)[0]
        return base + "#" + urllib.parse.quote(label, safe="")

# ---------------------------------------------------------------- xray handling
def ensure_xray(bindir):
    bindir = os.path.abspath(bindir); os.makedirs(bindir, exist_ok=True)
    x = os.path.join(bindir, "xray")
    if not os.path.exists(x):
        which = shutil.which("xray")
        if which:
            return which
        zp = os.path.join(bindir, "xray.zip")
        urllib.request.urlretrieve(XRAY_VERSION_URL, zp)
        zipfile.ZipFile(zp).extractall(bindir)
        os.chmod(x, 0o755)
    return x

def free_port_block(n):
    base = 21000 + (os.getpid() % 200) * 100
    return base

def run_batch(xray, items, per_try_timeout, tries, conc):
    """items: list of Cfg. Returns {idx: (ok_count, median_latency_ms)}"""
    base = 21000 + (os.getpid() % 150) * 100
    inbounds, outbounds, rules = [], [], []
    for i, c in enumerate(items):
        inbounds.append({"tag": f"in{i}", "listen": "127.0.0.1", "port": base + i, "protocol": "socks", "settings": {"udp": False, "auth": "noauth"}})
        outbounds.append(c.outbound(f"out{i}"))
        rules.append({"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"})
    conf = {"log": {"loglevel": "none"}, "inbounds": inbounds, "outbounds": outbounds,
            "routing": {"domainStrategy": "AsIs", "rules": rules}}
    d = tempfile.mkdtemp()
    cp = os.path.join(d, "c.json"); json.dump(conf, open(cp, "w"))
    p = subprocess.Popen([xray, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=os.path.dirname(xray))
    res = {}
    try:
        for _ in range(50):
            time.sleep(0.2)
            if p.poll() is not None:
                raise RuntimeError("xray exited: " + p.stderr.read().decode()[:300])
            try:
                socket.create_connection(("127.0.0.1", base + len(items) - 1), timeout=0.3).close(); break
            except Exception:
                pass
        def test(i):
            lat = []
            for _ in range(tries):
                try:
                    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "--socks5-hostname",
                                        f"127.0.0.1:{base + i}", "--max-time", str(per_try_timeout), "--connect-timeout", str(per_try_timeout),
                                        "https://www.gstatic.com/generate_204"], capture_output=True, text=True, timeout=per_try_timeout + 3)
                    code, t = r.stdout.split()
                    if code == "204": lat.append(float(t) * 1000)
                except Exception:
                    pass
            loc = None
            if len(lat) >= 2:
                try:
                    r = subprocess.run(["curl", "-s", "--socks5-hostname", f"127.0.0.1:{base + i}", "--max-time", str(per_try_timeout + 4),
                                        "https://www.cloudflare.com/cdn-cgi/trace"], capture_output=True, text=True, timeout=per_try_timeout + 8)
                    m = re.search(r"^loc=([A-Z]{2})", r.stdout, re.M)
                    loc = m.group(1) if m else None
                except Exception:
                    pass
            return i, len(lat), (statistics.median(lat) if lat else None), loc
        with cf.ThreadPoolExecutor(conc) as ex:
            for i, ok, med, loc in ex.map(test, range(len(items))):
                res[i] = (ok, med, loc)
    finally:
        p.terminate()
        try: p.wait(5)
        except Exception: p.kill()
        shutil.rmtree(d, ignore_errors=True)
    return res

def validate(xray, c):
    """quick syntax validation of one outbound via xray -test"""
    try:
        conf = {"log": {"loglevel": "none"}, "inbounds": [{"tag": "i", "listen": "127.0.0.1", "port": 1, "protocol": "socks"}],
                "outbounds": [c.outbound("o")]}
    except Exception as e:
        return False, str(e)
    d = tempfile.mkdtemp(); cp = os.path.join(d, "c.json"); json.dump(conf, open(cp, "w"))
    try:
        r = subprocess.run([xray, "run", "-test", "-c", cp], capture_output=True, text=True, timeout=20, cwd=os.path.dirname(xray))
        return r.returncode == 0, (r.stdout + r.stderr)[-200:]
    finally:
        shutil.rmtree(d, ignore_errors=True)

# ---------------------------------------------------------------- geo
class Geo:
    def __init__(self, dirpath):
        self.c = self.a = None
        try:
            import maxminddb
            for name, url in (("country", GEO_COUNTRY), ("asn", GEO_ASN)):
                p = os.path.join(dirpath, f"GeoLite2-{name}.mmdb")
                if not os.path.exists(p) or time.time() - os.path.getmtime(p) > 7 * 86400:
                    urllib.request.urlretrieve(url, p)
                setattr(self, name[0], maxminddb.open_database(p))
        except Exception as e:
            print("  geo disabled:", e, file=sys.stderr)

    def lookup(self, host):
        ip = resolve(host)
        if not ip:
            return None, "", None
        iso = name = org = asn = None
        if self.c:
            r = self.c.get(ip) or {}
            iso = (r.get("country") or {}).get("iso_code")
            name = ((r.get("country") or {}).get("names") or {}).get("en")
        if self.a:
            r = self.a.get(ip) or {}
            org = r.get("autonomous_system_organization"); asn = r.get("autonomous_system_number")
        return iso, name, (asn, org, ip)

def resolve(host):
    try:
        socket.inet_aton(host); return host
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(host)
        if not ip.startswith("198.18."):
            return ip
    except Exception:
        pass
    for url in (f"https://dns.google/resolve?name={host}&type=A", f"https://cloudflare-dns.com/dns-query?name={host}&type=A"):
        try:
            req = urllib.request.Request(url, headers={"accept": "application/dns-json", **UA})
            for a in json.load(urllib.request.urlopen(req, timeout=8)).get("Answer", []):
                if a.get("type") == 1: return a["data"]
        except Exception:
            pass
    return None

COUNTRIES = {"US":"United States","CA":"Canada","DE":"Germany","NL":"Netherlands","SE":"Sweden","SG":"Singapore","LT":"Lithuania","LV":"Latvia","EE":"Estonia","FI":"Finland","FR":"France","GB":"United Kingdom","PL":"Poland","IL":"Israel","TR":"Turkey","JP":"Japan","HK":"Hong Kong","CZ":"Czechia","AT":"Austria","IT":"Italy","ES":"Spain","CH":"Switzerland","HU":"Hungary","RO":"Romania","BG":"Bulgaria","KZ":"Kazakhstan","AE":"UAE","IN":"India","BR":"Brazil","AU":"Australia","NO":"Norway","DK":"Denmark","BE":"Belgium","IE":"Ireland","UA":"Ukraine","AM":"Armenia","GE":"Georgia","RS":"Serbia","MD":"Moldova","KR":"South Korea","TW":"Taiwan","HN":"Honduras","LU":"Luxembourg","PT":"Portugal","GR":"Greece","CY":"Cyprus","VN":"Vietnam","RU":"Russia"}

def flag(iso):
    return "".join(chr(0x1F1E6 + ord(ch) - 65) for ch in iso.upper()) if iso and len(iso) == 2 else "🌐"

FLAG_RE = re.compile(r"[\U0001F1E6-\U0001F1FF]{2}")
def flag_to_iso(fl):
    return "".join(chr(ord(ch) - 0x1F1E6 + 65) for ch in fl)

# ---------------------------------------------------------------- main
def collect(pool, log):
    seen, out, stats = {}, [], {}
    for name, urls in SOURCES[pool].items():
        try:
            text, used = fetch(urls)
        except Exception as e:
            log(f"  [{pool}] {name}: FAILED {e}"); stats[name] = 0; continue
        lines = decode_sub(text)
        n = 0
        for l in lines:
            c = Cfg(l)
            if c.is_placeholder() or c.proto in ("hysteria2", "hy2", "tuic"):
                continue
            if c.key in seen:
                continue
            c.source = name
            seen[c.key] = c; out.append(c); n += 1
        stats[name] = n
        log(f"  [{pool}] {name}: {len(lines)} lines -> {n} new unique ({used.split('/')[2]})")
    return out

def test_all(xray, cands, args, log):
    valid = []
    with cf.ThreadPoolExecutor(8) as ex:
        for c, (ok, msg) in zip(cands, ex.map(lambda c: validate(xray, c), cands)):
            if ok: valid.append(c)
            else: log(f"    skip invalid {c.key}: {msg.strip()[:80]}")
    log(f"  valid outbound configs: {len(valid)}/{len(cands)}")
    for s in range(0, len(valid), args.batch):
        chunk = valid[s:s + args.batch]
        try:
            res = run_batch(xray, chunk, args.timeout, args.tries, args.conc)
        except Exception as e:
            log(f"    batch failed: {e}"); continue
        for i, c in enumerate(chunk):
            ok, med, loc = res[i]
            c.okc, c.lat, c.exit = ok, med, loc
    good = [c for c in valid if getattr(c, "okc", 0) >= args.min_ok]
    log(f"  working (>= {args.min_ok}/{args.tries} requests OK): {len(good)}")
    return good

def prep(good, geo):
    for c in good:
        iso, name, info = geo.lookup(c.host)
        c.entry_iso = iso
        c.info = info
        c.cdn = bool(info and info[0] in (13335, 209242, 54113, 20940))
        ex = getattr(c, "exit", None)
        if not ex:
            m = FLAG_RE.search(c.remark)
            ex = flag_to_iso(m.group(0)) if m else (iso if not c.cdn else None)
        c.iso = ex
        c.cname = COUNTRIES.get(ex) or ex or "Unknown"

def pick_wifi(good, geo, n, fast_ms=2500):
    prep(good, geo)
    good = [c for c in good if c.iso != "RU"]          # Wi-Fi pool: foreign exits only
    good.sort(key=lambda c: c.lat)
    chosen, used = [], collections.Counter()
    for tier in ([c for c in good if c.lat <= fast_ms], good):      # fast servers first
        for cap in (1, 2, 3, 99):                                   # prefer different countries
            for c in tier:
                if len(chosen) >= n: break
                grp = c.iso or "?"
                if c in chosen or used[grp] >= cap: continue
                chosen.append(c); used[grp] += 1
    chosen.sort(key=lambda c: c.lat)
    return chosen

def pick_white(good, geo, n):
    prep(good, geo)
    good.sort(key=lambda c: c.lat)
    chosen, hosts = [], collections.Counter()
    for cap in (1, 2, 3, 99):                             # prefer different hosts
        for c in good:
            if len(chosen) >= n: break
            ip = c.info[2] if c.info else c.host
            if c in chosen or hosts[ip] >= cap: continue
            chosen.append(c); hosts[ip] += 1
    chosen.sort(key=lambda c: c.lat)
    return chosen

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="vladimir-vpn.txt")
    ap.add_argument("--report", default="selection-report.json")
    ap.add_argument("--n", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--tries", type=int, default=3)
    ap.add_argument("--min-ok", type=int, default=2)
    ap.add_argument("--batch", type=int, default=60)
    ap.add_argument("--conc", type=int, default=30)
    ap.add_argument("--min-total", type=int, default=8, help="do not overwrite the output if fewer servers pass")
    ap.add_argument("--title", default="Vladimir VPN")
    ap.add_argument("--max-candidates", type=int, default=0, help="debug: limit per pool")
    args = ap.parse_args()
    log = lambda s: print(s, flush=True)
    xray = ensure_xray(os.path.join(HERE, "bin"))
    log("xray: " + subprocess.run([xray, "version"], capture_output=True, text=True).stdout.splitlines()[0])
    geo = Geo(os.path.join(HERE, "bin"))
    result = {}
    white_keys = set()
    for pool in ("white", "wifi"):                         # whitelist first: its servers are not reused for Wi-Fi
        log(f"== pool {pool}")
        cands = collect(pool, log)
        if pool == "wifi":
            cands = [c for c in cands if c.key not in white_keys]
        if args.max_candidates: cands = cands[:args.max_candidates]
        good = test_all(xray, cands, args, log)
        chosen = (pick_wifi if pool == "wifi" else pick_white)(good, geo, args.n)
        if pool == "white":
            white_keys = {c.key for c in cands}
            unverified = [c for c in cands if c not in chosen]
            for c in unverified:
                c.okc = getattr(c, "okc", 0); c.lat = getattr(c, "lat", None)
            result["_unverified"] = unverified
        result[pool] = (chosen, len(cands), len(good))
    now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=3)))
    lines, report = [], []
    w_ch, w_nc, w_ng = result["wifi"]; b_ch, b_nc, b_ng = result["white"]
    for k, c in enumerate(w_ch, 1):
        lab = f"🌐 WiFi {k:02d} {flag(c.iso)} {c.cname}" + (" (CDN)" if c.cdn else "")
        lines.append(c.renamed(lab)); report.append((lab, c, "wifi"))
    for k, c in enumerate(b_ch, 1):
        org = (c.info[1] or "") if c.info else ""
        org = re.sub(r"(?i)\b(llc|jsc|ltd|ooo|ao|inc|oao)\b\.?", "", org).strip(" ,.-")[:18]
        lab = f"📱 Белые списки {k:02d} {org} → {flag(c.iso)}".strip() if c.iso else f"📱 Белые списки {k:02d} {org}".strip()
        lines.append(c.renamed(lab)); report.append((lab, c, "white"))
    ann = (f"Обновлено {now:%d.%m.%Y %H:%M} МСК · WiFi {len(w_ch)}/{args.n} · Белые списки {len(b_ch)}/{args.n}. "
           f"Проверено из-за пределов РФ.")
    header = [f"#profile-title: {args.title}", "#profile-update-interval: 1",
              "#announce: base64:" + base64.b64encode(ann.encode()).decode(),
              f"# Updated: {now:%Y-%m-%d %H:%M} MSK | wifi {len(w_ch)} of {w_nc} tested ({w_ng} working) | white {len(b_ch)} of {b_nc} tested ({b_ng} working)"]
    if len(w_ch) + len(b_ch) < args.min_total:
        log(f"ABORT: only {len(w_ch)+len(b_ch)} servers passed (< {args.min_total}); keeping the previous file untouched")
        sys.exit(1)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(header + lines) + "\n")
    # optional extended file: pads the whitelist part with candidates that FAILED/were not verified from here
    if len(b_ch) < args.n:
        extra = []
        for c in result["_unverified"]:
            if c.proto in ("hysteria2", "hy2"): continue
            geo_i = geo.lookup(c.host)[2]
            c.info = geo_i
            if geo_i and geo_i[0] and (geo_i[0] in (13335,)): continue
            extra.append(c)
        extra.sort(key=lambda c: (-getattr(c, "okc", 0), 0 if c.source == "splate-white" else 1))
        ext_lines = []
        for c in extra[: args.n - len(b_ch)]:
            org = (c.info[1] or "") if c.info else ""
            org = re.sub(r"(?i)\b(llc|jsc|ltd|ooo|ao|inc|oao)\b\.?", "", org).strip(" ,.-")[:18]
            k = len(b_ch) + len(ext_lines) + 1
            ext_lines.append(c.renamed(f"📱 Белые списки {k:02d} ⚠️ не проверен {org}".strip()))
        ext = args.out.rsplit(".", 1)[0] + "-extended.txt"
        with open(ext, "w", encoding="utf-8") as f:
            f.write("\n".join(header + lines + ext_lines) + "\n")
        log(f"extended file with {len(ext_lines)} unverified whitelist extras: {ext}")
    rep = {"updated_msk": f"{now:%Y-%m-%d %H:%M}", "wifi_candidates": w_nc, "wifi_working": w_ng, "white_candidates": b_nc, "white_working": b_ng,
           "servers": [{"label": lab, "pool": pool, "proto": c.proto, "host": c.host, "port": c.port, "exit_country": c.iso, "entry_country": c.entry_iso, "latency_ms": round(c.lat),
                        "ok": f"{c.okc}", "source": c.source, "asn": (c.info[1] if c.info else None), "ip": (c.info[2] if c.info else None)} for lab, c, pool in report]}
    json.dump(rep, open(args.report, "w"), ensure_ascii=False, indent=1)
    log(f"\nWROTE {args.out}: wifi {len(w_ch)}, white {len(b_ch)}")
    for r in rep["servers"]:
        log(f"  {r['label']:<42} {r['proto']:<7} {r['host']}:{r['port']}  {r['latency_ms']} ms  [{r['source']}]")

if __name__ == "__main__":
    main()
