# Vladimir VPN — auto-tested Happ subscription

`vladimir-vpn.txt` is rebuilt every hour by GitHub Actions (`selector.py`) and contains
**10 Wi-Fi servers** (different countries, fastest first) and **up to 20 "white list" servers**.

Add to Happ: «+» → «Вставить из буфера обмена» with the raw URL of `vladimir-vpn.txt`.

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

## Caveats

* Tests run outside Russia. Passing them does **not** prove a server works on Tele2 (or any operator) under white
  lists: the lists differ per operator and region and change without notice.
* Public free servers belong to unknown people; do not log into banks or other important accounts through them.
