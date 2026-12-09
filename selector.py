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
import argparse, copy, base64, collections, concurrent.futures as cf, datetime, json, os, re
import bisect, ipaddress, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.parse, urllib.request, zipfile, statistics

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

ZIENG = "zieng2/wl"
APEX = "Diversan313/apex-parser"
AVIA = "aviamastersgh/vpn-free-russia"

SOURCES = {
    "wifi": {
        "igareck-mobile": mirrors(IG, "BLACK_VLESS_RUS_mobile.txt", True),
        "igareck-full":   mirrors(IG, "BLACK_VLESS_RUS.txt", True),
        "splate-vless":   mirrors(SPL, "subscriptions/vless.txt"),
        "wifi-pool":      ["file:wifi-pool.txt"],      # curated list kept in the repo (re-tested every run)
    },
    "white": {
        "splate-white":   mirrors(SPL, "subscriptions/whitelist.txt"),
        "kizyak-v8":      mirrors(KIZ, "kizyakbeta8.txt"),
        "igareck-cidr":   mirrors(IG, "WHITE-CIDR-RU-all.txt", True),
        "igareck-mobile-wl": mirrors(IG, "Vless-Reality-White-Lists-Rus-Mobile.txt", True),
        "zieng-wl":       ["https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
                           "https://gitlab.com/zieng2/wl/raw/main/vless_universal.txt",
                           "https://codeberg.org/zieng2/wl/raw/branch/main/vless_universal.txt"],
        "apex-bs":        mirrors(APEX, "subs/main/alive_bs.txt"),
        "avia-ru-cidr":   mirrors(AVIA, "ru_configs.txt"),
        "pinned":         ["file:pinned-relays.txt"],     # VK relays confirmed on Tele2 (185.86.147.x): always in the pool
        "igareck-cidr-checked": mirrors(IG, "WHITE-CIDR-RU-checked.txt", True),
        "zieng-lite":     ["https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt"],
        "kort-rusni-local": ["https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/data/githubmirror/ru-sni-local/vless.txt"],
        "apex-plain-bs":  mirrors(APEX, "subs/main/alive_plain_bs.txt"),
        "subzio-wl":      ["https://raw.githubusercontent.com/Subzio/subzio/main/WHITE_LIST_PROXY_COLLECTION.txt"],
        # big general lists: scanned only for servers in whitelisted hosters (VK/Yandex/Selectel/Cloud.ru/CDNvideo)
        "pulse-3":        ["https://raw.githubusercontent.com/pie-with-jam/PulseProxy/main/githubmirror/3.txt"],
        "nikita-3":       ["https://raw.githubusercontent.com/nikita29a/FreeProxyList/main/mirror/3.txt"],
        "kort-vless":     ["https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/output/vless.txt"],
        "kort-rusni":     ["https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/data/githubmirror/ru-sni/vless.txt"],
        "avia-all":       ["https://raw.githubusercontent.com/aviamastersgh/vpn-free-russia/main/all_configs.txt"],
    },
}

# Sources whose authors state that servers are checked from inside Russia (not necessarily on mobile / Tele2):
#   igareck: "tests on a server in Russia every 2-4 h";  splate: "servers are checked from Siberia, RF";
#   kizyak: "tested for bypassing white lists on the territory of RF".
# NO public source found so far explicitly marks configs as Tele2 (T2); if one ever does (remark contains T2/Tele2),
# the label gets "(T2)" and the config is ranked first.
RU_CHECKED = {"pinned", "splate-white", "kizyak-v8", "igareck-cidr", "igareck-mobile-wl", "igareck-cidr-checked"}
T2_RE = re.compile(r"(?i)tele2|теле2|(?<![A-Za-zА-Яа-я0-9])[tт]2(?![A-Za-zА-Яа-я0-9])")
# union of operator white-list CIDRs (hxehex/russia-mobile-internet-whitelist, mirrored by kort0881/russia-whitelist)
CIDR_URLS = ["https://raw.githubusercontent.com/kort0881/russia-whitelist/main/data/upstream/cidrwhitelist.txt",
             "https://cdn.jsdelivr.net/gh/kort0881/russia-whitelist@main/data/upstream/cidrwhitelist.txt"]

XRAY_VERSION_URL = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"
GEO_COUNTRY = "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-Country.mmdb"
GEO_ASN = "https://github.com/P3TERX/GeoLite.mmdb/raw/download/GeoLite2-ASN.mmdb"

# ---------------------------------------------------------------- download
def fetch(urls, timeout=25):
    last = None
    for u in urls:
        try:
            if u.startswith("file:"):
                data = open(os.path.join(HERE, u[5:]), encoding="utf-8", errors="replace").read()
                if "://" in data: return data, "local/" + u[5:]
                continue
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
    def outbound(self, tag, pin_ip=None):
        ob = self._outbound(tag)
        if pin_ip and pin_ip != self.host:
            st = ob.get("streamSettings") or {}
            for key in ("vnext", "servers"):
                for v in ob["settings"].get(key, []) or []:
                    v["address"] = pin_ip
            rs = st.get("realitySettings")
            if rs is not None and not rs.get("serverName"): rs["serverName"] = self.host
            for k in ("wsSettings", "httpupgradeSettings", "xhttpSettings"):
                if k in st:
                    if k == "wsSettings":
                        st[k].setdefault("headers", {}).setdefault("Host", self.q.get("host") or self.q.get("sni") or (self.vm or {}).get("host") or self.host)
                    else:
                        st[k].setdefault("host", self.q.get("host") or self.q.get("sni") or self.host)
        return ob

    def _outbound(self, tag):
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
# ---------------------------------------------------------------- public Telegram channels (web preview https://t.me/s/<channel>, no login)
TG_CHANNELS = ["vlesstrojan", "SOSkeyNET", "proxy_mtm", "v2ray_collector", "slivpodpisokvpnv2", "VlessConfig", "PrivateVPNs"]
TG_PAGES = 2
TG_SUB_MAX = 8                 # followed subscription URLs per channel
TG_SUB_BYTES = 3_000_000
TG_FRESH_H = 24
TG_CFG_RE = re.compile(r"(?:vless|vmess|trojan|(?<![A-Za-z0-9])ss)://[^\s<>\"']+?(?=(?:vless|vmess|trojan|(?<![A-Za-z0-9])ss)://|[\s<>\"']|$)")
TG_SUB_RE = re.compile(r"https://(?:raw\.githubusercontent\.com/|gist\.githubusercontent\.com/|gist\.github\.com/[^\s\"<>]+/raw|pastebin\.com/raw/|github\.com/[^/\s\"<>]+/[^/\s\"<>]+/raw/)[^\s\"<>']+")

def _tg_get(url, limit=None, timeout=12):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit).decode("utf-8", "ignore") if limit else r.read().decode("utf-8", "ignore")

def fetch_tg(channel, log):
    """Returns (config links, fresh links set). Public web preview only; any error -> what we have so far."""
    import html as _html
    links, fresh, subs = [], set(), []
    now = datetime.datetime.now(datetime.timezone.utc)
    url = f"https://t.me/s/{channel}"
    try:
        for _ in range(TG_PAGES):
            page = _tg_get(url)
            ids = [int(x) for x in re.findall(r'data-post="' + re.escape(channel) + r'/(\d+)"', page, re.I)]
            for block in re.split(r'(?=<div class="tgme_widget_message_wrap)', page)[1:]:
                tm = re.search(r'<time datetime="([^"]+)"', block)
                is_fresh = False
                if tm:
                    try:
                        dt = datetime.datetime.fromisoformat(tm.group(1).replace("Z", "+00:00"))
                        is_fresh = (now - dt).total_seconds() < TG_FRESH_H * 3600
                    except Exception:
                        pass
                txt = _html.unescape(re.sub(r"<br\s*/?>", "\n", block))
                for u in TG_CFG_RE.findall(re.sub(r"<[^>]+>", " ", txt)):
                    u = u.strip().rstrip(".,;)")
                    links.append(u)
                    if is_fresh: fresh.add(u)
                for u in TG_SUB_RE.findall(txt):
                    u = u.rstrip(".,;)").replace("&amp;", "&")
                    if u not in subs: subs.append((u, is_fresh))
            if not ids: break
            url = f"https://t.me/s/{channel}?before={min(ids)}"
    except Exception as e:
        log(f"    tg {channel}: {str(e)[:80]} (skipped quietly)")
    nsub = 0
    for u, is_fresh in subs[:TG_SUB_MAX]:
        try:
            body = _tg_get(u, TG_SUB_BYTES, timeout=15)
            got = decode_sub(body)
            links += got; nsub += 1
            if is_fresh: fresh.update(got)
        except Exception:
            continue
    log(f"    tg {channel}: {len(links)} links ({len(fresh)} fresh <{TG_FRESH_H}h), {nsub}/{len(subs)} subscription URLs followed")
    return links, fresh

def collect(pool, log):
    seen, out, stats = {}, [], {}
    sources = list(SOURCES[pool].items())
    if pool == "white":
        sources += [(f"tg-{ch}", [f"tg:{ch}"]) for ch in TG_CHANNELS]
    fresh_links = set()
    for name, urls in sources:
        try:
            if urls[0].startswith("tg:"):
                lines, fr = fetch_tg(urls[0][3:], log)
                fresh_links |= fr; used = "t.me/s"
                text = ""
            else:
                text, used = fetch(urls)
        except Exception as e:
            log(f"  [{pool}] {name}: FAILED {e}"); stats[name] = 0; continue
        if not urls[0].startswith("tg:"): lines = decode_sub(text)
        if (name in SCAN_ONLY or name.startswith("tg-")) and HOSTERS and HOSTERS.nets:
            cs = [Cfg(l) for l in lines]
            cs = [c for c in cs if not c.is_placeholder() and c.proto not in ("hysteria2", "hy2", "tuic")]
            with cf.ThreadPoolExecutor(120) as ex:
                ips = list(ex.map(lambda c: resolve(c.host), cs))
            lines = [c.uri for c, ip in zip(cs, ips) if HOSTERS.cls(ip) or (name.startswith("tg-") and TG_CIDR and ip and TG_CIDR.contains(ip))]
            if name.startswith("tg-"): lines = lines[:150]
        n = 0
        for l in lines:
            c = Cfg(l)
            if c.is_placeholder() or c.proto in ("hysteria2", "hy2", "tuic"):
                continue
            c.fresh = c.uri in fresh_links
            if c.key in seen:
                if c.uri in fresh_links: seen[c.key].fresh = True
                seen[c.key].sources.add(name)
                if T2_RE.search(c.remark): seen[c.key].t2 = True
                continue
            c.source = name; c.sources = {name}; c.t2 = bool(T2_RE.search(c.remark))
            seen[c.key] = c; out.append(c); n += 1
        stats[name] = n
        log(f"  [{pool}] {name}: {len(lines)} lines -> {n} new unique ({used.split('/')[2] if used.count('/') >= 2 else used}){' [RU-checked source]' if name in RU_CHECKED else ''}")
    return out

HOSTER_ASNS = {"VK": [47764, 47541, 28709, 57973, 62033], "YANDEX": [13238, 200350, 208722, 44534], "CDNVIDEO": [57363],
               "SELECTEL": [49505, 50340], "CLOUDRU": [208677]}   # Selectel / Cloud.ru: same type as nodes in the LTE groups that work on Tele2
SCAN_ONLY = {"subzio-wl", "pulse-3", "nikita-3", "kort-vless", "kort-rusni", "avia-all"}      # huge foreign-heavy lists: keep only entries hosted in VK / Yandex / CDNvideo ranges
HOSTERS = None
TG_CIDR = None          # set in main(): Telegram-sourced servers are pre-filtered by white-list CIDR / RU hoster
# entry IPs confirmed working by the user on Tele2 whitelist LTE (Aksay, 2026-12-09): best first
CONFIRMED = ["185.86.147.158", "185.86.147.204"]

# Entry IPs of the nodes inside the AUTO LTE groups that Vladimir confirmed working on Tele2 (2026-12-09)
PROVEN_A = ["185.103.164.69","185.177.229.95","185.178.208.140","185.215.132.18","185.215.132.9","185.31.40.28","185.86.147.158","185.86.147.204",
            "185.95.231.156","37.143.15.213","37.143.15.49","38.99.82.34","46.149.68.20","46.254.19.121","82.202.180.133","88.216.130.35",
            "88.216.130.52","91.238.123.35","92.223.84.254","92.223.84.84","95.129.236.28","95.163.232.177"]
PROVEN_B = ["129.101.99.45","136.148.83.70","136.148.83.71","160.5.217.252","160.5.219.150","168.113.142.147","186.246.10.174","188.225.27.143",
            "188.225.37.151","194.55.239.73","213.183.57.159","31.56.204.36","37.139.42.179","46.243.205.219","5.23.53.44","78.159.245.208",
            "84.32.108.52","84.38.177.178","84.38.177.187","85.198.99.24","87.228.33.86","95.181.224.208"]
# current AUTO-2 LTE nodes (the group also works on Tele2, tested 2026-12-09 02:30 MSK)
PROVEN_C = ["136.234.9.9","45.133.149.214","95.174.92.199","82.202.138.92","84.23.55.108","185.242.107.155","82.24.142.5","217.77.8.203","95.129.236.149","185.222.43.175","95.129.232.245","95.129.236.171"]
PROVEN_HOSTERS = {"VK", "SELECTEL", "CLOUDRU", "YANDEX", "CDNVIDEO"}
# ASNs seen in the working groups (Selectel, VK, Cloud.ru, EuroByte, Delta, EDIS, Cherry, Global Cloud, New Hosting, G-Core, Xeon, Timeweb-RU ws/tls)
PROVEN_ASNS = {49505, 47764, 208677, 210079, 213220, 57169, 59642, 204720, 216334, 199524, 56864}

class Hosters:
    """Prefixes of the hosters that are whitelisted by mobile operators (from RIPEstat). Empty if unavailable."""
    def __init__(self):
        self.nets = []
        for k, asns in HOSTER_ASNS.items():
            for a in asns:
                try:
                    d = json.load(urllib.request.urlopen(urllib.request.Request(
                        f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{a}", headers=UA), timeout=25))["data"]["prefixes"]
                    for p in d:
                        if ":" not in p["prefix"]: self.nets.append((k, ipaddress.ip_network(p["prefix"])))
                except Exception as e:
                    print(f"  hoster prefixes AS{a} unavailable: {e}", file=sys.stderr)
    def cls(self, ip):
        if not ip or not self.nets: return None
        try: a = ipaddress.ip_address(ip)
        except ValueError: return None
        for k, n in self.nets:
            if a.version == 4 and a in n: return k
        return None

class Cidr:
    def __init__(self):
        self.starts, self.nets = [], []
        try:
            text, _ = fetch(CIDR_URLS, 40)
            nets = []
            for l in text.splitlines():
                l = l.split("#")[0].strip()
                if l:
                    try:
                        n = ipaddress.ip_network(l, strict=False)
                        if n.version == 4: nets.append(n)
                    except ValueError:
                        pass
            nets.sort(key=lambda n: int(n.network_address))
            self.nets = nets; self.starts = [int(n.network_address) for n in nets]
        except Exception as e:
            print("  CIDR whitelist unavailable:", e, file=sys.stderr)

    def __bool__(self):
        return bool(self.nets)

    def contains(self, ip):
        if not ip or not self.nets: return False
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        if a.version != 4: return False
        i = bisect.bisect_right(self.starts, int(a)) - 1
        for j in range(max(0, i - 40), i + 1):
            if self.nets[j].network_address <= a <= self.nets[j].broadcast_address:
                return True
        return False

def tcp_tls_probe(c, timeout=6):
    """TCP connect to the (DoH-resolved) entry IP; if the config uses TLS/Reality also try a TLS handshake with its SNI.
    Returns (tcp_ok, tls_ok_or_None)."""
    ip = resolve(c.host)
    if not ip: return False, None
    try:
        sock = socket.create_connection((ip, c.port), timeout=timeout)
    except Exception:
        return False, None
    sec = (c.q.get("security") if c.proto in ("vless", "trojan") else ("tls" if c.vm and c.vm.get("tls") in ("tls", True) else "none")) or ("tls" if c.proto == "trojan" else "none")
    if sec not in ("tls", "reality"):
        sock.close(); return True, None
    sni = c.q.get("sni") or c.q.get("host") or (c.vm or {}).get("sni") or c.host
    try:
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(sock, server_hostname=sni) as t:
            t.settimeout(timeout); return True, True
    except Exception:
        try: sock.close()
        except Exception: pass
        return True, False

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
    return good, valid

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
    return chosen, good

# ---------------------------------------------------------------- Russian-vantage pre-check (check-host.net)
RU_NODES = ["ru1.node.check-host.net", "ru2.node.check-host.net", "ru3.node.check-host.net", "ru4.node.check-host.net", "ru5.node.check-host.net"]
RU_CACHE_TTL = 6 * 3600
RU_MAX_CHECKS = 240
RU_BUDGET_S = 420            # total time budget for the pre-check
RU_HEADERS = {"Accept": "application/json", "User-Agent": "Mozilla/5.0 (selector)"}

def _ch_get(url, timeout=20):
    return json.load(urllib.request.urlopen(urllib.request.Request(url, headers=RU_HEADERS), timeout=timeout))

# Globalping (api.globalping.io, free, no key; 250 probe-tests/hour per IP): TCP ping from Russian mobile/eyeball probes.
# Probes that exist (2026-12): MTS AS8359 (Novosibirsk, Rostov-on-Don), Vimpelcom/Beeline AS3216 (Volgograd) / AS8402 (Kaliningrad).
# NOTE: magic "Tele2" matches Tele2 Estonia/Sweden (AS1257) -- never use it; there are no Tele2-RU / Megafon probes.
GP_URL = "https://api.globalping.io/v1/measurements"
GP_LOCATIONS = [{"country": "RU", "asn": 8359, "limit": 1}, {"country": "RU", "asn": 3216, "limit": 1}]
GP_MAX_TARGETS = 140
GP_BUDGET_S = 260

def _gp_post(target, port):
    body = {"type": "ping", "target": target, "locations": GP_LOCATIONS,
            "measurementOptions": {"protocol": "TCP", "port": int(port), "packets": 2}}
    req = urllib.request.Request(GP_URL, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0 (selector)"})
    resp = urllib.request.urlopen(req, timeout=20)
    rem = resp.headers.get("X-RateLimit-Remaining")
    return json.load(resp)["id"], (int(rem) if rem and rem.isdigit() else None)

def ru_check_globalping(todo, res, cache, log):
    """TCP-ping each 'ip:port' from RU mobile/eyeball probes. A target passes if any probe receives replies;
       fails if all probes finished with 100% loss. Mutates res/cache. Fail open: returns quietly on any API trouble."""
    t0, started, errors = time.time(), {}, 0
    for t in todo[:GP_MAX_TARGETS]:
        if time.time() - t0 > GP_BUDGET_S * 0.4: break
        ip, _, port = t.rpartition(":")
        try:
            mid, rem = _gp_post(ip, port); started[t] = mid; errors = 0
            if rem is not None and rem < 4: log("    globalping: rate limit nearly exhausted, stopping"); break
        except urllib.error.HTTPError as e:
            errors += 1
            if e.code in (429, 401, 403) or e.code >= 500: log(f"    globalping HTTP {e.code}: stop (fail open)"); break
            if e.code == 422 and not started and errors >= 2: log("    globalping: no matching RU probes"); break
        except Exception as e:
            errors += 1; log(f"    globalping error: {str(e)[:80]}")
        if errors >= 3: break
        time.sleep(0.35)
    pend, n_ok, n_fail = dict(started), 0, 0
    while pend and time.time() - t0 < GP_BUDGET_S:
        time.sleep(3)
        for t, mid in list(pend.items()):
            try:
                r = _ch_get(f"{GP_URL}/{mid}")
            except Exception:
                continue
            if r.get("status") == "in-progress": continue
            got = [x.get("result", {}) for x in r.get("results", [])]
            ok = any((g.get("stats") or {}).get("rcv", 0) > 0 for g in got)
            allfail = bool(got) and all(g.get("status") == "finished" and (g.get("stats") or {}).get("rcv", 1) == 0 for g in got)
            if ok or allfail:
                res[t] = ok; cache[t] = {"ok": ok, "ts": time.time(), "via": "globalping"}
                n_ok += ok; n_fail += (not ok)
            pend.pop(t, None)
    log(f"  RU pre-check [globalping MTS/Beeline probes]: started {len(started)}, pass {n_ok}, fail {n_fail}, unresolved {len(pend)}")

def ru_precheck(targets, cache_path, log):
    """targets: ordered list of 'ip:port'. Returns {target: True/False} for checked ones (True = at least one RU node connected).
       Cached 6 h in ru-check.json. Fails open: any API trouble -> returns what is known, never raises."""
    cache = {}
    try:
        cache = json.load(open(cache_path, encoding="utf-8"))
    except Exception:
        cache = {}
    now_ts = time.time()
    res = {t: bool(v["ok"]) for t, v in cache.items() if now_ts - v.get("ts", 0) < RU_CACHE_TTL}
    todo = [t for t in dict.fromkeys(targets) if t not in res][:RU_MAX_CHECKS]
    log(f"  RU pre-check: {len(res)} cached, {len(todo)} to check (Globalping RU mobile probes first, then check-host.net)")
    try:
        ru_check_globalping(todo, res, cache, log)
    except Exception as e:
        log(f"    globalping aborted: {e}")
    todo_all = todo
    todo = [t for t in todo if t not in res]
    t0, started, errors = time.time(), {}, 0
    try:
        qs = "&".join("node=" + n for n in RU_NODES)
        for t in todo:
            if time.time() - t0 > RU_BUDGET_S * 0.45: break
            try:
                r = _ch_get(f"https://check-host.net/check-tcp?host={t}&{qs}")
                if r.get("ok") and r.get("request_id"): started[t] = r["request_id"]; errors = 0
                else: errors += 1
            except Exception as e:
                errors += 1; log(f"    check-host start error for {t}: {str(e)[:80]}")
            if errors >= 3:
                log("    check-host.net errors/rate-limit: pre-check skipped (fail open)"); break
            time.sleep(0.8)
        pend = dict(started)
        done_ts = time.time()
        while pend and time.time() - t0 < RU_BUDGET_S:
            time.sleep(4)
            for t, rid in list(pend.items()):
                try:
                    r = _ch_get(f"https://check-host.net/check-result/{rid}")
                except Exception:
                    continue
                if not r or (any(v is None for v in r.values()) and time.time() - done_ts < 25):
                    continue
                ok = any(isinstance(v, list) and v and isinstance(v[0], dict) and "time" in v[0] for v in r.values())
                allfail = all(isinstance(v, list) and v and isinstance(v[0], dict) and "error" in v[0] for v in r.values() if v is not None) \
                          and any(v is not None for v in r.values())
                if ok or allfail:
                    res[t] = ok; cache[t] = {"ok": ok, "ts": time.time()}
                pend.pop(t, None)
                time.sleep(0.2)
    except Exception as e:
        log(f"    RU pre-check aborted: {e}")
    try:
        json.dump({k: v for k, v in cache.items() if now_ts - v.get("ts", 0) < 7 * 86400}, open(cache_path, "w", encoding="utf-8"), indent=0)
    except Exception:
        pass
    fresh = [t for t in todo_all if t in res]
    todo = todo_all
    log(f"  RU pre-check: {len(fresh)}/{len(todo)} newly checked, pass {sum(1 for t in fresh if res[t])}, fail {sum(1 for t in fresh if not res[t])}")
    return res

def pick_white(cands, good, geo, cidr, n, log):
    """Whitelist pool. Accept a server if
         (A) it passes the real xray test from here AND its entry IP is plausible for a white list
             (entry IP inside the operators' white-list CIDRs, or Russian by GeoIP, or the source is RU-checked), or
         (B) it comes from a source that claims RU-side checking AND answers TCP (+TLS handshake when possible).
       Ranking: (T2-labelled) > real-test pass (A) > RU-source+TCP (B) > entry IP inside white-list CIDRs
                > number of independent sources > (TLS ok) > latency; at most 1 server per entry IP first, then 2, 3..."""
    prep(cands, geo)
    good_set = {id(c) for c in good}
    acc = []
    for c in cands:
        ip = c.info[2] if c.info else resolve(c.host)
        c.entry_ip = ip
        c.in_cidr = cidr.contains(ip)
        c.ru_entry = (c.entry_iso == "RU") or c.in_cidr
        c.ru_src = bool(c.sources & RU_CHECKED)
        c.real = id(c) in good_set
        c.how = None
        c.hoster = HOSTERS.cls(ip) if HOSTERS else None
        sec = (c.q.get("security") if c.proto in ("vless", "trojan") else ("tls" if c.vm and c.vm.get("tls") in ("tls", True) else "none")) or ("tls" if c.proto == "trojan" else "none")
        # tier 0 = whitelisted hoster + inside white-list CIDRs + genuine TLS (the type confirmed on Tele2: VK Cloud 185.86.147.x ws+tls)
        c.tier = (0 if (c.hoster and c.in_cidr and sec == "tls") else 1 if (c.hoster and c.in_cidr) else
                  2 if c.hoster else 3 if c.in_cidr else 4)
        if c.real and (c.ru_entry or c.ru_src or c.hoster):
            c.how = "real"
        elif c.hoster and c.in_cidr:
            tcp, tls = tcp_tls_probe(c)
            c.tls_ok = tls
            if tcp:
                c.how = "hoster+tcp" + ("+tls" if tls else "")
        elif c.ru_src:
            tcp, tls = tcp_tls_probe(c)
            c.tls_ok = tls
            if tcp:
                c.how = "ru-src+tcp" + ("+tls" if tls else "")
        if c.how:
            acc.append(c)
    log(f"  whitelist acceptance: real-test {sum(1 for c in acc if c.how=='real')}, "
        f"RU-source+TCP {sum(1 for c in acc if c.how!='real')} of {len(cands)} candidates")
    def key(c):
        return (0 if c.t2 else 1, CONFIRMED.index(c.entry_ip) if c.entry_ip in CONFIRMED else 99, c.tier, 0 if c.how == "real" else 1, 0 if getattr(c, "fresh", False) else 1, -len(c.sources),
                0 if getattr(c, "tls_ok", None) else 1, c.lat if getattr(c, "lat", None) else 99999)
    acc.sort(key=key)
    chosen, hosts = [], collections.Counter()
    for cap in (1, 2, 3, 99):
        for c in acc:
            if len(chosen) >= n: break
            if c in chosen or hosts[c.entry_ip or c.host] >= cap: continue
            chosen.append(c); hosts[c.entry_ip or c.host] += 1
    return chosen, acc


# Wrapper (dns / inbounds / routing rules) copied from igareck/vpn-configs-for-russia Export/Happ/RU_DIRECT/*_Happ_rudirect.json,
# a JSON structure that is known to work in Happ. Nodes, observatory and balancer are replaced by ours.
HAPP_TEMPLATE = json.loads(r'''{"log":{"loglevel":"warning"},"dns":{"hosts":{"localhost":"127.0.0.1","dns.google":["8.8.8.8","8.8.4.4"],"dns.quad9.net":["9.9.9.9","149.112.112.112"],"dns.adguard-dns.com":["94.140.14.14","94.140.15.15"],"freedns.controld.com":["76.76.2.0","76.76.10.0"],"dns.mullvad.net":["194.242.2.2"],"cloudflare-dns.com":["1.1.1.1","1.0.0.1"],"doh.opendns.com":["208.67.222.222","208.67.220.220"],"doh.libredns.gr":["116.202.176.26"],"doh.dns4all.eu":["194.0.5.3"],"wikimedia-dns.org":["185.71.138.138"],"dns.hostux.net":["46.226.108.173","46.226.109.82"],"blank.dnsforge.de":["138.199.149.249","78.47.71.194"]},"servers":[{"address":"tcp+local://8.8.8.8:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://8.8.4.4:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://9.9.9.9:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://94.140.14.14:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://76.76.2.0:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://76.76.10.0:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://1.0.0.1:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://1.1.1.1:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://208.67.220.220:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},{"address":"tcp+local://208.67.222.222:53","domains":["full:dns.google","full:dns.quad9.net","full:dns.adguard-dns.com","full:freedns.controld.com","full:dns.mullvad.net","full:cloudflare-dns.com","full:doh.opendns.com","full:doh.libredns.gr","full:doh.dns4all.eu","full:wikimedia-dns.org","full:dns.hostux.net","full:blank.dnsforge.de"],"skipFallback":true,"queryStrategy":"UseIPv4","timeoutMs":4000},"https://dns.google/dns-query","https://dns.quad9.net/dns-query","https://dns.adguard-dns.com/dns-query","https://freedns.controld.com/p0","https://dns.mullvad.net/dns-query","https://cloudflare-dns.com/dns-query","https://doh.opendns.com/dns-query","https://doh.libredns.gr/dns-query","https://doh.dns4all.eu/dns-query","https://wikimedia-dns.org/dns-query","https://dns.hostux.net/dns-query","https://blank.dnsforge.de/dns-query"],"queryStrategy":"UseIPv4","disableCache":false,"serveStale":true,"useSystemHosts":true,"enableParallelQuery":true,"tag":"dns-remote","disableFallbackIfMatch":true},"inbounds":[{"tag":"socks-in","listen":"127.0.0.1","port":10808,"protocol":"socks","settings":{"auth":"noauth","udp":true},"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"metadataOnly":false}},{"tag":"http-in","listen":"127.0.0.1","port":10809,"protocol":"http","settings":{},"sniffing":{"enabled":true,"destOverride":["http","tls","quic"],"metadataOnly":false}},{"tag":"dns-in","listen":"127.0.0.1","port":10853,"protocol":"dokodemo-door","settings":{"address":"1.1.1.1","port":53,"network":"tcp,udp"}}],"routing":{"domainStrategy":"IPIfNonMatch","domainMatcher":"hybrid","rules":[{"type":"field","inboundTag":["dns-remote"],"balancerTag":"igareck-auto"},{"type":"field","inboundTag":["dns-in"],"outboundTag":"dns-out"},{"type":"field","domain":["full:localhost","domain:local","domain:lan","regexp:^[^.]+$"],"outboundTag":"direct"},{"type":"field","ip":["127.0.0.0/8","10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","169.254.0.0/16","100.64.0.0/10","::1/128","fc00::/7","fe80::/10"],"outboundTag":"direct"},{"type":"field","domain":["domain:ru","domain:xn--p1ai","geosite:category-ru"],"outboundTag":"direct"},{"type":"field","ip":["geoip:ru"],"outboundTag":"direct"},{"type":"field","network":"tcp,udp","balancerTag":"igareck-auto"}]},"extra_outbounds":[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}},{"tag":"block","protocol":"blackhole","settings":{"response":{"type":"http"}}},{"tag":"dns-out","protocol":"dns","settings":{"network":"tcp,udp"}}]}''')

RU_DIRECT_DOMAINS = ["geosite:category-ru", "domain:ru", "domain:su", "domain:xn--p1ai"]

def _base_config(remarks, outbounds, routing_final, desc=None, observatory=None, balancers=None, lte=False):
    """Happ JSON config = igareck's Happ wrapper (HAPP_TEMPLATE) + our outbounds/balancer/observatory."""
    t = copy.deepcopy(HAPP_TEMPLATE)
    cfg = {"remarks": remarks}
    if desc: cfg["meta"] = {"serverDescription": desc}
    cfg["log"], cfg["dns"], cfg["inbounds"] = t["log"], t["dns"], t["inbounds"]
    cfg["outbounds"] = outbounds + t["extra_outbounds"]
    if observatory: cfg["observatory"] = observatory
    routing = t["routing"]
    if balancers: routing = dict(routing, balancers=balancers)
    for rule in routing["rules"]:
        if rule.get("balancerTag") == "igareck-auto":        # the template's "send through the proxy" rules
            rule.pop("balancerTag")
            rule.update(routing_final)
    if lte:
        # Whitelist mode: nothing may depend on foreign IPs outside the proxy. No geoip lookups, no local DNS resolution of
        # foreign names, Xray's own DNS = Yandex 77.88.8.8 (whitelisted); all other names are resolved by the proxy node.
        cfg["dns"] = {"queryStrategy": "UseIPv4", "servers": ["77.88.8.8"]}
        routing = {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
            {"type": "field", "domain": RU_DIRECT_DOMAINS, "outboundTag": "direct"},
            dict({"type": "field", "network": "tcp,udp"}, **routing_final)]}
        if balancers: routing["balancers"] = balancers
    cfg["routing"] = routing
    return cfg

def auto_profile(remarks, cfgs, desc, pin=False, probe_interval="3m", lte=False):
    """One Happ/Xray JSON config with many outbounds + leastPing balancer driven by the observatory."""
    obs, tags = [], []
    for i, c in enumerate(cfgs, 1):
        tag = f"srv-{i:03d}"
        obs.append(c.outbound(tag, pin_ip=(getattr(c, "entry_ip", None) if pin else None))); tags.append(tag)
    return _base_config(remarks, obs, {"balancerTag": "auto"}, desc,
        observatory={"subjectSelector": ["srv-"], "probeUrl": "https://www.gstatic.com/generate_204",
                     "probeInterval": probe_interval, "enableConcurrency": True},
        balancers=[{"tag": "auto", "selector": ["srv-"], "strategy": {"type": "leastPing"}, "fallbackTag": tags[0]}], lte=lte)

def top_profile(remarks, cfgs, desc, fallback):
    """TOP LTE group: burstObservatory (30 s, 3 samples) + leastLoad balancer, fallbackTag = proven VK relay (srv-001)."""
    cfgs = [fallback] + [c for c in cfgs if c is not fallback]
    cfgs = cfgs[:15]   # max 15, pinned VK relay stays first
    obs = [c.outbound(f"srv-{i:03d}", pin_ip=getattr(c, "entry_ip", None)) for i, c in enumerate(cfgs, 1)]
    cfg = _base_config(remarks, obs, {"balancerTag": "auto"}, desc,
        balancers=[{"tag": "auto", "selector": ["srv-"], "fallbackTag": "srv-001",
                    "strategy": {"type": "leastLoad", "settings": {"expected": 3, "maxRTT": "2500ms", "tolerance": 0.2,
                                                                    "baselines": ["1200ms", "2500ms"]}}}], lte=True)
    cfg["burstObservatory"] = {"subjectSelector": ["srv-"], "pingConfig": {
        "destination": "https://www.gstatic.com/generate_204", "connectivity": "", "interval": "30s", "sampling": 3, "timeout": "5s"}}
    return cfg

def single_profile(remarks, c, desc=None, lte=False):
    return _base_config(remarks, [c.outbound("proxy")], {"outboundTag": "proxy"}, desc, lte=lte)


def fragment_profile(now):
    """'Wi-Fi without VPN': direct freedom outbound with TLS ClientHello fragmentation (finalmask) + DoH DNS."""
    desc = f"напрямую, с фрагментацией TLS ClientHello (обход DPI) и DoH DNS, обновлено {now:%d.%m %H:%M} МСК"
    cfg = {
        "remarks": "⚡ Wi-Fi без VPN",
        "meta": {"serverDescription": desc},
        "log": {"loglevel": "warning"},
        "dns": {
            "queryStrategy": "UseIPv4",
            "servers": [
                {"address": "https://1.1.1.1/dns-query", "skipFallback": False},
                {"address": "https://8.8.8.8/dns-query", "skipFallback": False},
            ],
        },
        "inbounds": [{"tag": "socks-in", "listen": "127.0.0.1", "port": 10808, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": True},
                      "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True}}],
        "outbounds": [
            {"tag": "fragment", "protocol": "freedom",
             "streamSettings": {
                 "sockopt": {"tcpNoDelay": True, "domainStrategy": "UseIPv4"},
                 "finalmask": {"tcp": [{"type": "fragment",
                                        "settings": {"packets": "tlshello", "lengths": ["100-200"],
                                                     "delays": ["10-20"], "maxSplit": "10"}}]}}},
            {"tag": "direct", "protocol": "freedom", "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}}},
            {"tag": "dns-out", "protocol": "dns"},
            {"tag": "block", "protocol": "blackhole"},
        ],
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "port": "53", "network": "tcp,udp", "outboundTag": "dns-out"},
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"},
            {"type": "field", "domain": RU_DIRECT_DOMAINS, "outboundTag": "direct"},
            {"type": "field", "network": "tcp,udp", "outboundTag": "fragment"},
        ]},
    }
    return cfg

def short_org(c):
    org = (c.info[1] or "") if c.info else ""
    return re.sub(r"(?i)\b(llc|jsc|ltd|ooo|ao|inc|oao)\b\.?", "", org).strip(" ,.-")[:18]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="vladimir-vpn.txt")
    ap.add_argument("--report", default="selection-report.json")
    ap.add_argument("--n", type=int, default=10, help="Wi-Fi servers")
    ap.add_argument("--n-white", type=int, default=30, help="whitelist servers")
    ap.add_argument("--auto-wifi", type=int, default=300, help="max servers in the AUTO Wi-Fi profile")
    ap.add_argument("--auto-white-extra", type=int, default=80, help="non-CIDR RU-source servers appended to the LTE profile")
    ap.add_argument("--auto-white", type=int, default=300, help="max servers in the AUTO LTE (whitelist) profile")
    ap.add_argument("--auto-out", default="vladimir-vpn-auto.json")
    ap.add_argument("--group-size", type=int, default=15, help="max servers per AUTO/ТОП balancer group")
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
    cidr = Cidr()
    global TG_CIDR
    TG_CIDR = cidr
    global HOSTERS
    HOSTERS = Hosters()
    log(f"whitelisted-hoster prefixes (VK/Yandex/CDNvideo): {len(HOSTERS.nets)}")
    log(f"operator white-list CIDRs loaded: {len(cidr.nets)}")
    white_keys = set()
    # ---- whitelist pool first: its servers are not reused for Wi-Fi
    log("== pool white")
    wc = collect("white", log)
    if args.max_candidates: wc = wc[:args.max_candidates]
    wgood, wvalid = test_all(xray, wc, args, log)
    b_ch, white_acc = pick_white(wvalid, wgood, geo, cidr, args.n_white, log)
    white_keys = {c.key for c in wc}
    # ---- Wi-Fi pool
    log("== pool wifi")
    fc = [c for c in collect("wifi", log) if c.key not in white_keys]
    if args.max_candidates: fc = fc[:args.max_candidates]
    fgood, _ = test_all(xray, fc, args, log)
    w_ch, wifi_pool = pick_wifi(fgood, geo, args.n)
    rep_ru = {}
    # ==== STRICT RU RULE (Vladimir, 2026-12-09): keep only servers confirmed reachable from Russia (Globalping MTS/Beeline probes)
    #      and, for Wi-Fi, servers with reality/xhttp transports (better against DPI). Fewer working servers beat many dead ones.
    try:
        def _tgt(c):
            ip = getattr(c, "entry_ip", None) or (c.info[2] if c.info else None) or resolve(c.host)
            return f"{ip}:{c.port}"
        wtgt = [_tgt(c) for c in white_acc]
        ftgt = [_tgt(c) for c in wifi_pool]
        ru = ru_precheck(list(dict.fromkeys(wtgt + ftgt)), os.path.join(HERE, "ru-check.json"), log)
        keep_ips = set(CONFIRMED) | set(PROVEN_A) | set(PROVEN_B)
        def _ru_pass(c):
            t = _tgt(c)
            return ru.get(t) is True or (t.rsplit(":", 1)[0] in keep_ips) or ("pinned" in c.sources)
        def _dpi_resist(c):
            return (c.q.get("security") == "reality") or (c.q.get("type") == "xhttp")
        if len(ru) >= 10:           # otherwise fail open (API trouble)
            w_before, f_before = len(white_acc), len(wifi_pool)
            white_acc = [c for c in white_acc if _ru_pass(c)]
            b_keep = [c for c in b_ch if _ru_pass(c)]
            if b_keep: b_ch = b_keep
            wifi_pool = [c for c in wifi_pool if _ru_pass(c) and _dpi_resist(c)]
            w_ch = [c for c in w_ch if c in wifi_pool] or wifi_pool[:args.n]
            log(f"  STRICT RU: white {w_before}->{len(white_acc)}, wifi {f_before}->{len(wifi_pool)} (RU-confirmed + reality/xhttp)")
            rep_ru["strict"] = {"white_before": w_before, "white_after": len(white_acc), "wifi_before": f_before, "wifi_after": len(wifi_pool)}
        else:
            log(f"  STRICT RU: only {len(ru)} RU results known -> filter skipped (fail open)")
    except Exception as e:
        log(f"  STRICT RU error (ignored): {e}")
    now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=3)))
    lines, report = [], []
    for k, c in enumerate(w_ch, 1):
        lab = f"🌐 WiFi {k:02d} {flag(c.iso)} {c.cname}" + (" (CDN)" if c.cdn else "")
        lines.append(c.renamed(lab)); report.append((lab, c, "wifi"))
    n_real = sum(1 for c in b_ch if c.how == "real")
    for k, c in enumerate(b_ch, 1):
        detail = short_org(c)
        if c.how == "real" and c.iso: detail += f" → {flag(c.iso)}"
        elif c.how != "real": detail += " (RU-источник)"
        lab = f"📱 Белые списки {k:02d}" + (" (T2)" if c.t2 else "") + (f" · {detail}" if detail.strip() else "")
        lines.append(c.renamed(lab)); report.append((lab, c, "white"))
    order = sorted(range(len(lines)), key=lambda i: report[i][2] != "white")      # whitelist (LTE) entries first
    lines = [lines[i] for i in order]; report = [report[i] for i in order]
    ann = (f"Обновлено {now:%d.%m.%Y %H:%M} МСК · WiFi {len(w_ch)}/{args.n} · Белые списки {len(b_ch)}/{args.n_white} "
           f"(проверены тестом: {n_real}, по RU-источнику+TCP: {len(b_ch)-n_real}). Тесты идут из-за границы: для белых списков РФ это не гарантия.")
    header = [f"#profile-title: {args.title}", "#profile-update-interval: 1",
              "#announce: base64:" + base64.b64encode(ann.encode()).decode(),
              f"# Updated: {now:%Y-%m-%d %H:%M} MSK | wifi {len(w_ch)} of {len(fc)} candidates ({len(fgood)} working) | "
              f"white {len(b_ch)} of {len(wc)} candidates (real-tested {n_real}, RU-source+TCP {len(b_ch)-n_real})"]
    # xray batch failures show up as almost no real passes. Do not replace a good subscription with that.
    wifi_working, lte_working = len(fgood), len(wgood)
    if wifi_working < 30 or lte_working < 20:
        log(f"KEEP previous files: working Wi-Fi {wifi_working} (need 30), working LTE {lte_working} (need 20); "
            f"not overwriting {args.out} or {args.auto_out}")
        sys.exit(0)
    if len(w_ch) + len(b_ch) < args.min_total:
        log(f"ABORT: only {len(w_ch)+len(b_ch)} servers passed (< {args.min_total}); keeping the previous file untouched")
        sys.exit(1)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write("\n".join(header + lines) + "\n")
    rep = {"updated_msk": f"{now:%Y-%m-%d %H:%M}", "wifi_candidates": len(fc), "wifi_working": len(fgood),
           "white_candidates": len(wc), "white_real_tested": n_real, "white_ru_source_tcp": len(b_ch) - n_real,
           "servers": [{"label": lab, "pool": pool, "proto": c.proto, "host": c.host, "port": c.port,
                        "exit_country": getattr(c, "iso", None), "entry_country": getattr(c, "entry_iso", None),
                        "latency_ms": (round(c.lat) if getattr(c, "lat", None) else None), "ok": getattr(c, "okc", 0),
                        "source": c.source, "sources": sorted(c.sources), "how": getattr(c, "how", "real"),
                        "in_operator_whitelist_cidr": getattr(c, "in_cidr", None), "t2": c.t2,
                        "asn": (c.info[1] if c.info else None), "ip": (c.info[2] if c.info else None)} for lab, c, pool in report]}
    # ---- AUTO profiles (Happ JSON subscription: array of full Xray configs)
    auto_wifi_cfgs = sorted(wifi_pool, key=lambda c: c.lat)[:args.auto_wifi]
    # LTE profile: entry IP must sit in the operators' white-list CIDRs (or be RU by GeoIP) -- foreign IPs are cut off
    # by CIDR white lists no matter how well they test from abroad. A few RU-source servers outside the CIDR list
    # are appended after them as a last resort.
    def asn_num(c):
        m_ = re.match(r"\s*AS(\d+)", (c.info[1] if c.info and c.info[1] else "") or "")
        return int(m_.group(1)) if m_ else None
    pa = set(PROVEN_A); pb = set(PROVEN_B)
    pri = lambda c: (CONFIRMED.index(c.entry_ip) if c.entry_ip in CONFIRMED else 99, c.tier, 0 if c.how == "real" else 1)
    used = set()
    def take(pred, limit):
        out = []
        for c in sorted((c for c in white_acc if id(c) not in used and pred(c)), key=pri):
            if len(out) >= limit: break
            out.append(c); used.add(id(c))
        return out
    GS = args.group_size
    # LTE-1 / LTE-3: server types confirmed on Tele2 (same entry IPs), topped up with the most similar ones
    g1 = take(lambda c: c.entry_ip in pa, GS)
    g3 = take(lambda c: c.entry_ip in pb, GS)
    # top up groups 1/3 with the best hoster leftovers if short
    for g in (g1, g3):
        g.extend(take(lambda c: c.tier <= 2, max(0, 15 - len(g))))
    # LTE-4: NEW servers (not in groups 1-3) only if they sit in the same /24 blocks as the nodes of the working groups 1-3
    import ipaddress as _ipa
    def _b24(ip):
        try:
            a = _ipa.ip_address(ip or "")
        except ValueError:
            return None
        return str(_ipa.ip_network(f"{ip}/24", strict=False)) if a.version == 4 else None
    work_blocks = {_b24(ip) for ip in PROVEN_A + PROVEN_B + PROVEN_C} - {None}
    used_ep = {(c.entry_ip, c.port) for c in g1 + g3}
    g4 = take(lambda c: _b24(c.entry_ip) in work_blocks and (c.entry_ip, c.port) not in used_ep, GS)
    log(f"  LTE-4: {len(g4)} new servers in working /24 blocks {sorted(work_blocks)}")
    g2 = take(lambda c: c.tier <= 3 or (c.tier == 4 and c.entry_iso == "RU"), GS)
    g4_new = len(g4)
    if len(g4) < 8:                                   # too few new matches -> mix in proven nodes of groups 1-3
        proven = [c for c in g1 + g2 + g3]
        g4 = g4 + proven[:max(0, 12 - len(g4))]
    auto_white_cfgs = g1 + g2 + g3 + g4
    # ---- TOP LTE: best whitelist-dedicated sources x pattern of the nodes that work on Tele2 (own ranking, may reuse proven nodes)
    SRC_W = {"pinned": 9, "igareck-cidr-checked": 6, "igareck-cidr": 5, "igareck-mobile-wl": 5, "splate-white": 4, "kizyak-v8": 4, "kort-rusni-local": 4,
             "kort-rusni": 3, "zieng-lite": 3, "zieng-wl": 3, "apex-bs": 3, "apex-plain-bs": 3, "avia-ru-cidr": 2, "kort-vless": 1, "subzio-wl": 1, "tg-vlesstrojan": 3}
    proven_all = set(PROVEN_A + PROVEN_B + PROVEN_C)
    def top_score(c):
        sc = max([SRC_W.get(x, 1) for x in c.sources] or [0]) + 0.5 * (len(c.sources) - 1)
        if c.entry_ip in proven_all: sc += 8
        if _b24(c.entry_ip) in work_blocks: sc += 4
        if c.hoster and c.in_cidr: sc += 3
        elif c.hoster: sc += 2
        if c.in_cidr: sc += 1
        if c.how == "real": sc += 2
        if getattr(c, "fresh", False): sc += 2           # posted in Telegram within 24 h
        if (c.q.get("security") if c.proto in ("vless", "trojan") else "") == "tls": sc += 0.5
        return sc
    top_ok = [c for c in white_acc if c.in_cidr or c.hoster or _b24(c.entry_ip) in work_blocks]
    top_ok.sort(key=lambda c: (-top_score(c), c.lat if getattr(c, "lat", None) else 99999))
    relay = next((c for c in white_acc if c.entry_ip == CONFIRMED[0]), None) or next((c for c in white_acc if c.entry_ip in CONFIRMED), None)
    top_rest = [c for c in top_ok if c is not relay]
    TS = 14   # plus the pinned VK relay prepended by top_profile = 15 max
    ntop = min(4, max(1, round(len(top_rest) / TS))) if len(top_rest) >= 8 else 0
    top_groups = [top_rest[i::ntop][:14] for i in range(ntop)] if ntop else []     # round-robin, then cap at 14 (+ pinned relay = 15)
    top_new = sum(1 for g in top_groups for c in g if c.entry_ip not in proven_all)
    log(f"  TOP LTE: {len(top_ok)} qualified, {len(top_groups)} groups, sizes {[len(g) for g in top_groups]}, new (not in proven lists) {top_new}")
    jprofiles = []
    def add_groups(base, cfgs, desc, pin, gsize=None):
        if len(cfgs) < 3: return
        cap = gsize or args.group_size
        groups = [cfgs[i:i + cap] for i in range(0, len(cfgs), cap)]
        for gi, grp in enumerate(groups, 1):
            name = base if len(groups) == 1 else base.replace("АВТО ", f"АВТО-{gi} ", 1)
            jprofiles.append(auto_profile(name, grp, f"{desc}: {len(grp)} серверов (группа {gi}/{len(groups)}), обновлено {now:%d.%m %H:%M} МСК",
                                          pin=pin, probe_interval="1m", lte=pin))
    add_groups("🌐 АВТО Wi-Fi", auto_wifi_cfgs, "авто-выбор лучшего по пингу", False, gsize=15)
    def pin_first(cfgs, ip="185.86.147.158"):
        pin = [c for c in cfgs if getattr(c, "entry_ip", None) == ip]
        rest = [c for c in cfgs if getattr(c, "entry_ip", None) != ip]
        return (pin[:1] + rest)[:15]
    g1, g2, g3, g4 = pin_first(g1), pin_first(g2), pin_first(g3), pin_first(g4)
    if relay is not None:
        for ti, g in enumerate(top_groups, 1):
            jprofiles.append(top_profile(f"📱 ТОП LTE-{ti}", g, f"{len(g)+1} серверов: лучшие источники белых списков + шаблон рабочих узлов; "
                f"burstObservatory 30с + leastLoad, запасной — проверенное реле VK; обновлено {now:%d.%m %H:%M} МСК", relay))
    for nm, g, d in (("📱 АВТО-1 LTE (белые списки)", g1, "проверенный на Tele2 тип (VK, DDoS-Guard, G-Core, GTHost и др.)"),
                     ("📱 АВТО-2 LTE (белые списки)", g2, "VK/Яндекс/прочие в белых CIDR"),
                     ("📱 АВТО-3 LTE (белые списки)", g3, "проверенный на Tele2 тип (Selectel, VK, Cloud.ru, Timeweb и др.)"),
                     ("📱 АВТО-4 LTE (новые, похожие)", g4, "новые серверы в тех же /24-блоках, что и рабочие узлы групп 1-3")):
        if len(g) >= 2:
            jprofiles.append(auto_profile(nm, g, f"{len(g)} серверов: {d}, обновлено {now:%d.%m %H:%M} МСК", pin=True, probe_interval="1m", lte=True))
    star = []
    jprofiles[:0] = star
    jprofiles.append(fragment_profile(now))          # 3rd entry: "⚡ Wi-Fi без VPN" (no proxy, DPI fragmentation)
    for (lab, c, pool), line in zip(report, lines):
        jprofiles.append(single_profile(lab, c, lte=(pool == "white")))
    json.dump(jprofiles, open(args.auto_out, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    rep["ru_precheck"] = rep_ru
    rep["auto_wifi_servers"] = len(auto_wifi_cfgs); rep["auto_white_servers"] = len(auto_white_cfgs)
    rep["auto_white_real_tested"] = sum(1 for c in auto_white_cfgs if c.how == "real")
    rep["auto_white_ru_source_tcp"] = sum(1 for c in auto_white_cfgs if c.how != "real")
    json.dump(rep, open(args.report, "w"), ensure_ascii=False, indent=1)
    log(f"AUTO profiles: wifi {len(auto_wifi_cfgs)} servers, LTE/white {len(auto_white_cfgs)} servers "
        f"(real-tested {rep['auto_white_real_tested']}, RU-source+TCP {rep['auto_white_ru_source_tcp']}) -> {args.auto_out}")
    log(f"\nWROTE {args.out}: wifi {len(w_ch)}, white {len(b_ch)} (real-tested {n_real}, RU-source+TCP {len(b_ch)-n_real})")
    for r in rep["servers"]:
        lat = f"{r['latency_ms']} ms" if r['latency_ms'] else "no test"
        log(f"  {r['label']:<46} {r['proto']:<6} {r['host']}:{r['port']}  {lat:>9}  {r['how']:<14} cidr={r['in_operator_whitelist_cidr']} [{','.join(r['sources'])}]")

if __name__ == "__main__":
    main()
