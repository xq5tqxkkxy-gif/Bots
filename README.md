# Vladimir VPN — auto-tested Happ subscription

`vladimir-vpn.txt` is rebuilt every hour by GitHub Actions (`selector.py`) and contains
**10 Wi-Fi servers** (different countries, fastest first) and **up to 20 "white list" servers**.

Two subscriptions are published (both rebuilt hourly):

| File | Format | What's inside |
|---|---|---|
| `vladimir-vpn-auto.json` | Happ **JSON array** of full Xray configs | `📱 ★ АВТО LTE: реле VK/Яндекс` (first), `📱 АВТО LTE-2`, `🌐 АВТО-1…N Wi-Fi` (groups of ~30), more LTE groups, `⚡ Wi-Fi без VPN` (3rd) + the same 10 + 20 individual servers |
| `vladimir-vpn.txt` | plain list of `vless://…` links | the 10 Wi-Fi + 20 whitelist servers only (no AUTO) |

A subscription body is either a text list or a JSON array — they cannot be mixed in one URL, so use the JSON one for AUTO.
Add to Happ: «+» → «Вставить из буфера обмена» with the raw URL, then enable auto-update in the subscription settings
(JSON bodies cannot carry the `#profile-update-interval` header; raw.githubusercontent.com cannot set HTTP headers).

## AUTO profiles

Each AUTO profile is one Xray config with all servers as outbounds `srv-001…`, an `observatory` that probes
`https://www.gstatic.com/generate_204` through every outbound (concurrently, every 1 min) and a `leastPing` balancer;
all traffic except private IPs and Russian domains (`geosite:category-ru`, `.ru/.su/.рф`) goes through the balancer.
`fallbackTag` is the best-ranked server. Happ passes JSON configs to Xray 1:1 (its own routing is not applied).
The LTE profile pins hostnames to the IPs resolved at build time (SNI/Host kept), so it does not depend on the
operator's DNS. It deliberately contains *all* accepted whitelist candidates, including the "RU-source+TCP" ones that
cannot be verified from abroad: the observatory on the phone sorts out which really work on your operator.

## How servers are chosen

All servers come from public free subscriptions (igareck, splate, kizyak, zieng2/wl, Diversan313/apex-parser,
aviamastersgh/vpn-free-russia; see `SOURCES` in `selector.py`; mirrors are used as fallback).
Each candidate is started in a real xray-core SOCKS proxy and fetches `https://www.gstatic.com/generate_204`
3 times (2 successes needed); the real exit country is read through the proxy.

**Wi-Fi pool:** fastest working servers with a foreign exit, different countries first.

**Whitelist pool** — Russian-hosted servers often refuse connections from abroad, so a test from GitHub Actions
(USA) under-counts them. A server is accepted if

* **(A)** it passes the real xray test **and** its entry IP is plausible for a white list (inside the operators'
  white-list CIDRs from `hxehex/russia-mobile-internet-whitelist`, or Russian by GeoIP, or from a RU-checked source), or
* **(B)** it comes from a source whose author states that servers are checked from inside Russia
  (igareck, splate, kizyak) **and** it answers TCP (+TLS handshake where possible).

Ranking: Tele2-labelled (`T2`/`Tele2` in the remark) → real-test pass → RU-source+TCP → entry IP inside white-list
CIDRs → number of independent sources → latency; at most one server per entry IP first.
Label `📱 Белые списки NN (T2)` is used only if a source itself marks the config as Tele2 — **no public source
found so far does**.

If fewer than 8 servers pass in total, the previous file is kept untouched.

## Tele2 whitelist finding (2026-12-09, Aksay)

On Tele2 LTE in whitelist mode only two entries answered: `185.86.147.158:443` (ws+tls, sni portal.rerowros.ru, 648 ms) and
`185.86.147.204:14443` (ws+tls, sni ras.rtkdvbr.cc). Both are VK Cloud (AS47764, `*.mcs.mail.ru`) **and** inside the operator
white-list CIDRs. Other VK-hosted servers *outside* the CIDR list, and CIDR-listed servers of other hosters, did not work.
So `selector.py` now ranks whitelist candidates by tier: 0 = whitelisted hoster (VK/Yandex/CDNvideo ASN prefixes from RIPEstat)
+ in CIDR + genuine TLS, 1 = hoster + CIDR, 2 = hoster, 3 = CIDR only, 4 = rest; the two confirmed IPs are pinned first.
Extra source `subzio-wl` is scanned and only VK/Yandex/CDNvideo-hosted entries are kept. The LTE profiles use a
whitelist-safe wrapper (`domainStrategy AsIs`, no geoip, Yandex DNS 77.88.8.8, everything else resolved by the proxy).
`wifi-pool.txt` is a curated Wi-Fi source (re-tested every run).

## Happ wrapper

All JSON profiles reuse the dns / inbounds / routing wrapper of igareck's `Export/Happ/RU_DIRECT/*_Happ_rudirect.json`
(a structure known to work in Happ); only the outbounds, the observatory and the balancer are ours. LTE profiles keep
only servers whose entry IP is in the operators' white-list CIDRs (plus a few RU-source ones as a last resort), ranked
CIDR-first, then real-test pass. The workflow pushes with `git pull --rebase` + retry, so a manual run no longer
loses the race against the scheduled one.

## ⚡ Wi-Fi без VPN (no proxy)

Third entry in `vladimir-vpn-auto.json`. No proxy servers: traffic goes straight out through a `freedom` outbound that
splits the TLS ClientHello (`streamSettings.finalmask.tcp` → `{"type":"fragment","settings":{"packets":"tlshello",
"lengths":["100-200"],"delays":["10-20"],"maxSplit":"10"}}`, `tcpNoDelay`), which can stop a DPI box from reading the
site name (SNI). DNS uses DoH (`https://1.1.1.1/dns-query`, fallback `https://8.8.8.8/dns-query`); plain port-53 DNS
queries from apps are hijacked into Xray's DNS module, so they are not sent in clear text. Private IPs and Russian
domains (`.ru/.su/.рф`, `geosite:category-ru`) go plain direct without fragmentation. UDP/QUIC is not fragmented
(fragmentation is TCP-only). Effectiveness depends on the ISP and changes over time.

## Caveats

* Tests run outside Russia. Passing them does **not** prove a server works on Tele2 (or any operator) under white
  lists: the lists differ per operator and region and change without notice.
* Public free servers belong to unknown people; do not log into banks or other important accounts through them.

## LTE groups (whitelist mode)
`selector.py` emits four AUTO LTE groups: АВТО-1 / АВТО-3 = server types confirmed on Tele2 (PROVEN_A / PROVEN_B IPs, topped up with similar ones),
АВТО-2 = other VK/Yandex/CIDR servers, АВТО-4 = NEW servers of the same kind (VK / Selectel / Cloud.ru / Yandex hosters or proven ASNs),
plus "прочие" groups. Big general lists (PulseProxy, FreeProxyList, kort0881) are scanned only for servers in whitelisted hosters.

## ТОП LTE groups
`📱 ТОП LTE-1..N`: ranked (best whitelist-dedicated source + pattern of nodes that work on Tele2: proven IP / working /24 / VK-Selectel-Cloud.ru-Yandex hoster / in white CIDR), ~20 servers each,
round-robin so every group has a mix of ranks. burstObservatory (30 s, 3 samples) + leastLoad balancer, fallback = VK relay 185.86.147.158 (pinned-relays.txt).

## Проверка из России (check-host.net)
Перед сборкой LTE-групп `selector.py` проверяет TCP-доступность входного IP:порт с российских узлов check-host.net (ru1–ru5: Москва, Санкт-Петербург).
Сервер проходит, если подключился хотя бы один RU-узел; недоступные со всех RU-узлов отбрасываются (закреплённые реле 185.86.147.x — никогда).
Не больше 150 проверок за запуск, бюджет ≈5,5 мин, результаты кешируются на 6 часов в `ru-check.json`.
Если API отвечает ошибкой/лимитом или «проваливается» >70% целей — фильтр пропускается (fail open), защита от перезаписи сохраняется.
Важно: узлы check-host — дата-центры, а не мобильная сеть Tele2, поэтому проверка отсекает заведомо мёртвые адреса, но не гарантирует работу в режиме белых списков.

## Проверка из России (Globalping + check-host.net)
Перед сборкой LTE-групп `selector.py` проверяет TCP-доступность входного `IP:порт` с российских узлов.
1. **Globalping** (`api.globalping.io`, бесплатно, без ключа, лимит 250 проб/час): TCP-ping с мобильных/«домашних» RU-проб — MTS AS8359 (Новосибирск, Ростов-на-Дону) и Vimpelcom/Beeline AS3216 (Волгоград). Проб Tele2-RU и MegaFon в Globalping нет (волшебная локация «Tele2» — это Эстония/Швеция, её не используем). До 100 целей за запуск, по 1 пробе каждого оператора.
2. **check-host.net** (ru1–ru5, дата-центры Москвы/СПб) — запасной вариант для того, что Globalping не проверил (сейчас API отдаёт HTTP 500).
Сервер проходит, если ответил хотя бы один RU-узел; недоступные со всех — отбрасываются (закреплённые реле 185.86.147.x — никогда). Кеш 6 часов в `ru-check.json`. При ошибке/лимите/«проваливается >70%» фильтр пропускается (fail open); защита от перезаписи сохраняется.
Это не Tele2: проверка отсекает заведомо мёртвые адреса, но не гарантирует работу в белых списках Tele2.

## Telegram-каналы как источник (публичное веб-превью t.me/s/<канал>, без входа)
Каналы: `vlesstrojan`, `SOSkeyNET`, `proxy_mtm`, `v2ray_collector`, `slivpodpisokvpnv2`, `VlessConfig`, `PrivateVPNs`. Берутся ссылки vless/vmess/trojan/ss из постов (2 страницы, `?before=`) и подписки по ссылкам raw.githubusercontent/gist/pastebin (до 8 на канал, ≤3 МБ). Источник помечается `tg-<канал>`; серверы моложе 24 ч получают бонус в ранжировании. Дальше — тот же фильтр: белые CIDR / рабочие /24 / RU-хостеры, проверка xray, RU-проверка и защита от перезаписи. Если Telegram недоступен — источник тихо пропускается.

## Строгий отбор по России (2026-12-09)
После проверки серверов `selector.py` оставляет в пуле LTE только серверы, подтверждённые RU-проверкой (Globalping, пробы MTS/Beeline), а в Wi-Fi-пуле — подтверждённые RU-проверкой И с транспортом reality/xhttp (устойчивее к DPI). Закреплённые реле 185.86.147.x и проверенные IP из АВТО-1/3 сохраняются. Если RU-результатов меньше 10 — фильтр пропускается (fail open).
