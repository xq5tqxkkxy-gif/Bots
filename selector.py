#!/usr/bin/env python3
"""
Vladimir VPN selector v2 (2026-12-09): igareck/vpn-configs-for-russia -> tested, RU-checked Happ JSON subscription.

Sources: only igareck's raw lists (BLACK_* for normal/Wi-Fi bypass, WHITE-CIDR/Vless-Reality-White-Lists for LTE whitelist mode).
Every candidate is run through a real xray-core SOCKS proxy from the runner and must load
  https://www.youtube.com/generate_204 and https://i.ytimg.com/ .
LTE (whitelist) candidates are additionally TCP-pinged from Russian mobile probes (Globalping MTS/Beeline); Wi-Fi picks must also
be RU-reachable and prefer reality/xhttp. Pinned VK relays (pinned-relays.txt) always lead the LTE group.
Output: vladimir-vpn-auto.json (Happ JSON), vladimir-vpn.txt (plain top ~20), selection-report.json, ru-check.json (cache).
Overwrite guard: if too few servers pass, nothing is overwritten (exit 0).
"""
import argparse, copy, base64, collections, concurrent.futures as cf, datetime, json, os, re
import ipaddress, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.parse, urllib.request, zipfile, statistics

HERE = os.path.dirname(os.path.abspath(__file__))
UA = {"User-Agent": "Mozilla/5.0 (selector)"}
IG_BASES = ["https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/",
            "https://cdn.jsdelivr.net/gh/igareck/vpn-configs-for-russia@main/",
            "https://raw.githack.com/igareck/vpn-configs-for-russia/main/"]
# (file, priority) -- higher priority = better source
LISTS = {
    "wifi":  [("BLACK_VLESS_RUS_mobile.txt", 3), ("BLACK_VLESS_RUS.txt", 2), ("BLACK_SS%2BAll_RUS.txt", 1)],
    "white": [("WHITE-CIDR-RU-checked.txt", 3), ("Vless-Reality-White-Lists-Rus-Mobile.txt", 2), ("WHITE-CIDR-RU-all.txt", 1)],
}
XRAY_VERSION_URL = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"
CONFIRMED = ["185.86.147.158", "185.86.147.204"]       # VK relays confirmed on Tele2 (pinned-relays.txt)
RU_CACHE_TTL = 6 * 3600

# ---------------------------------------------------------------- download / parsing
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


# ---------------------------------------------------------------- Globalping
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


# ---------------------------------------------------------------- Happ JSON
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


# ---------------------------------------------------------------- testing through real xray
def validate(xray, c):
    try:
        conf = {"log": {"loglevel": "none"}, "inbounds": [{"tag": "i", "listen": "127.0.0.1", "port": 1, "protocol": "socks"}],
                "outbounds": [c.outbound("o")]}
    except Exception as e:
        return False
    d = tempfile.mkdtemp(); cp = os.path.join(d, "c.json"); json.dump(conf, open(cp, "w"))
    try:
        r = subprocess.run([xray, "run", "-test", "-c", cp], capture_output=True, text=True, timeout=20, cwd=os.path.dirname(xray))
        return r.returncode == 0
    except Exception:
        return False
    finally:
        shutil.rmtree(d, ignore_errors=True)

def _curl(port, url, to):
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-w", "%{http_code} %{time_total}", "--socks5-hostname", f"127.0.0.1:{port}",
                        "--max-time", str(to), "--connect-timeout", str(to), "-A", "Mozilla/5.0", url],
                       capture_output=True, text=True, timeout=to + 4)
    code, t = r.stdout.split()
    return int(code), float(t) * 1000

def run_batch(xray, items, to=8, tries=2, conc=24):
    """Returns {idx: (ok_count, median_ms, img_ok)} -- ok = youtube generate_204 answered 204; img_ok = i.ytimg.com answered (<500)."""
    base = 21000 + (os.getpid() % 150) * 100
    inb, outb, rules = [], [], []
    for i, c in enumerate(items):
        inb.append({"tag": f"in{i}", "listen": "127.0.0.1", "port": base + i, "protocol": "socks", "settings": {"udp": False, "auth": "noauth"}})
        outb.append(c.outbound(f"out{i}"))
        rules.append({"type": "field", "inboundTag": [f"in{i}"], "outboundTag": f"out{i}"})
    conf = {"log": {"loglevel": "none"}, "inbounds": inb, "outbounds": outb, "routing": {"domainStrategy": "AsIs", "rules": rules}}
    d = tempfile.mkdtemp(); cp = os.path.join(d, "c.json"); json.dump(conf, open(cp, "w"))
    p = subprocess.Popen([xray, "run", "-c", cp], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=os.path.dirname(xray))
    res = {}
    try:
        for _ in range(60):
            time.sleep(0.2)
            if p.poll() is not None:
                raise RuntimeError("xray exited: " + p.stderr.read().decode()[:300])
            try:
                socket.create_connection(("127.0.0.1", base + len(items) - 1), timeout=0.3).close(); break
            except Exception:
                pass
        def test(i):
            lat, img = [], False
            for _ in range(tries):
                try:
                    code, t = _curl(base + i, "https://www.youtube.com/generate_204", to)
                    if code == 204: lat.append(t)
                except Exception:
                    pass
            if lat:
                try:
                    code, _t = _curl(base + i, "https://i.ytimg.com/", to)
                    img = 200 <= code < 500
                except Exception:
                    pass
            return i, len(lat), (statistics.median(lat) if lat else None), img
        with cf.ThreadPoolExecutor(conc) as ex:
            for i, ok, med, img in ex.map(test, range(len(items))):
                res[i] = (ok, med, img)
    finally:
        p.terminate()
        try: p.wait(5)
        except Exception: p.kill()
        shutil.rmtree(d, ignore_errors=True)
    return res

def test_all(xray, cands, log, batch=60, to=8, tries=2):
    valid = [c for c in cands if validate(xray, c)]
    log(f"  valid outbound configs: {len(valid)}/{len(cands)}")
    for s in range(0, len(valid), batch):
        chunk = valid[s:s + batch]
        try:
            res = run_batch(xray, chunk, to, tries)
        except Exception as e:
            log(f"    batch failed: {e}"); continue
        for i, c in enumerate(chunk):
            c.okc, c.lat, c.img = res[i]
    good = [c for c in valid if getattr(c, "okc", 0) >= 1 and getattr(c, "img", False)]
    log(f"  passed (youtube 204 + ytimg): {len(good)}")
    return good, valid

# ---------------------------------------------------------------- collect
def collect(pool, log):
    seen, out = {}, []
    for fname, prio in LISTS[pool]:
        try:
            text, used = fetch([b + fname for b in IG_BASES])
        except Exception as e:
            log(f"  [{pool}] {fname}: FAILED {e}"); continue
        n = 0
        for l in decode_sub(text):
            c = Cfg(l)
            if c.is_placeholder() or c.proto in ("hysteria2", "hy2", "tuic") or not c.host:
                continue
            uk = l.split("#")[0]
            if uk in seen:
                seen[uk].prio = max(seen[uk].prio, prio); seen[uk].lists.add(fname); continue
            c.prio = prio; c.lists = {fname}; c.src = fname; c.uk = uk
            seen[uk] = c; out.append(c); n += 1
        log(f"  [{pool}] {fname}: {n} new unique ({used.split('/')[2]})")
    return out

def sec_of(c):
    if c.proto in ("vless", "trojan"):
        return c.q.get("security") or ("tls" if c.proto == "trojan" else "none")
    if c.proto == "vmess":
        return "tls" if c.vm and c.vm.get("tls") in ("tls", True) else "none"
    return "none"

def net_of(c):
    return (c.q.get("type") if c.proto in ("vless", "trojan") else (c.vm or {}).get("net")) or "tcp"

def dpi_resistant(c):
    return sec_of(c) == "reality" or net_of(c) == "xhttp"

def tag_of(c):
    return f"{c.proto}/{net_of(c)}/{sec_of(c)}"

# ---------------------------------------------------------------- RU check (Globalping, cached)
def ru_check(targets, cache_path, cap, log):
    cache = {}
    try: cache = json.load(open(cache_path, encoding="utf-8"))
    except Exception: cache = {}
    now = time.time()
    res = {t: bool(v["ok"]) for t, v in cache.items() if now - v.get("ts", 0) < RU_CACHE_TTL}
    todo = [t for t in dict.fromkeys(targets) if t not in res][:cap]
    log(f"  RU check (Globalping MTS/Beeline): {len(res)} cached, {len(todo)} to check")
    try:
        ru_check_globalping(todo, res, cache, log)
    except Exception as e:
        log(f"    globalping aborted: {e}")
    try:
        json.dump({k: v for k, v in cache.items() if now - v.get("ts", 0) < 7 * 86400}, open(cache_path, "w", encoding="utf-8"))
    except Exception:
        pass
    return res

def cap_per_host(lst, n=2):
    """Diversify: first one config per host:port (best first), then second variants of the same host to fill up."""
    first, rest, seen = [], [], set()
    for c in lst:
        (rest if c.key in seen else first).append(c); seen.add(c.key)
    return first + rest

def target_of(c):
    return f"{c.entry_ip}:{c.port}"

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="vladimir-vpn.txt")
    ap.add_argument("--auto-out", default="vladimir-vpn-auto.json")
    ap.add_argument("--report", default="selection-report.json")
    ap.add_argument("--n-wifi", type=int, default=12, help="servers in the Wi-Fi AUTO group")
    ap.add_argument("--n-lte", type=int, default=12, help="servers in the LTE AUTO group")
    ap.add_argument("--n-single", type=int, default=4, help="single profiles per type")
    ap.add_argument("--max-wifi-cand", type=int, default=260)
    ap.add_argument("--min-wifi", type=int, default=6, help="overwrite guard: min passing Wi-Fi servers")
    ap.add_argument("--min-lte", type=int, default=3, help="overwrite guard: min LTE servers besides pinned relays")
    ap.add_argument("--max-candidates", type=int, default=0, help="debug: limit per pool")
    args = ap.parse_args()
    log = lambda *a: print(*a, flush=True)
    xray = ensure_xray(os.path.join(HERE, "bin"))
    os.environ.setdefault("XRAY_LOCATION_ASSET", os.path.dirname(xray))
    log("xray:", subprocess.run([xray, "version"], capture_output=True, text=True).stdout.split("\n")[0])
    now = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=3)))

    # ---- LTE / whitelist pool
    log("== pool white (igareck WHITE lists)")
    wc = collect("white", log)
    if args.max_candidates: wc = wc[:args.max_candidates]
    pinned = []
    try:
        for l in open(os.path.join(HERE, "pinned-relays.txt"), encoding="utf-8"):
            if "://" in l:
                c = Cfg(l.strip())
                if c.host: c.prio = 9; c.lists = {"pinned"}; c.src = "pinned"; pinned.append(c)
    except Exception:
        pass
    pin_keys = {c.key for c in pinned}
    wc = [c for c in wc if c.key not in pin_keys]
    white_keys = {c.key for c in wc}   # hosts (host:port) belonging to the whitelist pool
    wgood, wvalid = test_all(xray, wc + pinned, log)
    for c in wc + pinned:
        c.entry_ip = resolve(c.host)
    # RU reachability for the whole LTE pool (box test alone says nothing about whitelist mode)
    cands = [c for c in wvalid if c.entry_ip]
    cands.sort(key=lambda c: (0 if getattr(c, "img", False) else 1, -c.prio, getattr(c, "lat", None) or 1e9))
    wtargets = [target_of(c) for c in cands]
    # ---- Wi-Fi pool
    log("== pool wifi (igareck BLACK lists)")
    fc = [c for c in collect("wifi", log) if c.key not in white_keys and c.key not in pin_keys]
    fc.sort(key=lambda c: (-c.prio, 0 if dpi_resistant(c) else 1))
    fc = fc[:args.max_wifi_cand] if not args.max_candidates else fc[:args.max_candidates]
    fgood, _ = test_all(xray, fc, log)
    for c in fgood:
        c.entry_ip = resolve(c.host)
    fgood = [c for c in fgood if c.entry_ip]
    fgood.sort(key=lambda c: (0 if dpi_resistant(c) else 1, c.lat))
    ftargets = [target_of(c) for c in fgood[:80]]
    ru = ru_check(wtargets[:90] + ftargets, os.path.join(HERE, "ru-check.json"), 150, log)
    ru_ok = len(ru) >= 10
    log(f"  RU results known: {len(ru)} ({'strict' if ru_ok else 'FAIL OPEN: filter skipped'})")

    def ru_pass(c):
        return (not ru_ok) or ru.get(target_of(c)) is True

    # LTE: pinned first, then box-verified & RU-reachable, then RU-reachable list members (igareck pre-checked them)
    lte_rest = [c for c in cands if ru_pass(c) and c.key not in pin_keys and (getattr(c, "img", False) or ru.get(target_of(c)) is True)]
    lte_rest.sort(key=lambda c: (0 if getattr(c, "img", False) else 1, -c.prio, 0 if sec_of(c) in ("reality", "tls") else 1, getattr(c, "lat", None) or 1e9))
    lte = [c for c in pinned if c.entry_ip] + cap_per_host(lte_rest)
    lte = lte[:args.n_lte]
    # Wi-Fi: box-verified + RU-reachable; reality/xhttp first
    wifi_all = [c for c in fgood if ru_pass(c)]
    wifi_pref = [c for c in wifi_all if dpi_resistant(c)] if ru_ok else wifi_all
    wifi_sel = cap_per_host(wifi_pref if len(wifi_pref) >= args.min_wifi else wifi_all)[:args.n_wifi]
    log(f"  Wi-Fi: tested-good {len(fgood)}, RU-ok {len(wifi_all)}, reality/xhttp {len(wifi_pref)} -> {len(wifi_sel)}")
    log(f"  LTE: candidates {len(cands)}, box-verified {sum(1 for c in cands if getattr(c, 'img', False))}, selected {len(lte)} (pinned {len(pinned)})")

    n_lte_real = len([c for c in lte if c.key not in pin_keys])
    if len(wifi_sel) < args.min_wifi or n_lte_real < args.min_lte:
        log(f"KEEP previous files: Wi-Fi {len(wifi_sel)} (need {args.min_wifi}), LTE {n_lte_real} (need {args.min_lte}); nothing overwritten")
        return 0

    # ---- outputs
    profiles = []
    profiles.append(auto_profile("🌐 Wi-Fi АВТО", wifi_sel, f"{len(wifi_sel)} серверов (проверены YouTube с раннера, доступны из РФ), обновлено {now:%d.%m %H:%M} МСК",
                                 pin=False, probe_interval="1m", lte=False))
    profiles.append(auto_profile("📱 LTE белые списки АВТО", lte, f"{len(lte)} серверов для белых списков (реле VK первым), обновлено {now:%d.%m %H:%M} МСК",
                                 pin=True, probe_interval="1m", lte=True))
    profiles.append(fragment_profile(now))
    plain = []
    n = args.n_single
    for k, c in enumerate(lte[:n], 1):
        lab = f"📱 LTE {k:02d} · {tag_of(c)}" + (" ★" if c.key in pin_keys else "")
        profiles.append(single_profile(lab, c, lte=True)); plain.append(c.renamed(lab))
    for k, c in enumerate(wifi_sel[:n], 1):
        lab = f"🌐 Wi-Fi {k:02d} · {tag_of(c)}"
        profiles.append(single_profile(lab, c, lte=False)); plain.append(c.renamed(lab))
    for k, c in enumerate(lte[n:n + 6], n + 1):
        plain.append(c.renamed(f"📱 LTE {k:02d} · {tag_of(c)}"))
    for k, c in enumerate(wifi_sel[n:n + 6], n + 1):
        plain.append(c.renamed(f"🌐 Wi-Fi {k:02d} · {tag_of(c)}"))
    header = [f"#profile-title: Vladimir VPN", "#profile-update-interval: 1",
              f"# Updated: {now:%Y-%m-%d %H:%M} MSK | source: igareck/vpn-configs-for-russia | wifi {len(wifi_sel)} lte {len(lte)}"]
    open(args.out, "w", encoding="utf-8").write("\n".join(header + plain[:20]) + "\n")
    json.dump(profiles, open(args.auto_out, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    rep = {"updated_msk": f"{now:%Y-%m-%d %H:%M}", "source": "igareck/vpn-configs-for-russia",
           "wifi": {"tested_good": len(fgood), "ru_ok": len(wifi_all), "selected": len(wifi_sel)},
           "lte": {"candidates": len(cands), "box_verified": sum(1 for c in cands if getattr(c, "img", False)), "selected": len(lte), "pinned": len(pinned)},
           "ru_results": len(ru), "ru_strict": ru_ok,
           "servers": [{"group": g, "host": c.host, "port": c.port, "ip": c.entry_ip, "kind": tag_of(c), "src": c.src,
                        "latency_ms": (round(c.lat) if getattr(c, "lat", None) else None),
                        "ru_ok": ru.get(target_of(c))} for g, lst in (("wifi", wifi_sel), ("lte", lte)) for c in lst]}
    json.dump(rep, open(args.report, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    log(f"WROTE {args.auto_out}: Wi-Fi {len(wifi_sel)}, LTE {len(lte)}, profiles {len(profiles)}; plain {min(len(plain), 20)} links")
    for g, lst in (("wifi", wifi_sel), ("lte", lte)):
        for c in lst:
            log(f"  {g:4s} {c.host}:{c.port} {tag_of(c):24s} {round(c.lat) if getattr(c,'lat',None) else '-':>5} ru={ru.get(target_of(c))} [{c.src}]")
    return 0

if __name__ == "__main__":
    sys.exit(main())
