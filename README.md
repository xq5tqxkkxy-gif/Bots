# Vladimir VPN — auto-tested Happ subscription

`vladimir-vpn.txt` is rebuilt every hour by GitHub Actions: `selector.py` downloads public free subscriptions
(igareck, splate, kizyak), tests each server through a real xray-core SOCKS proxy
(GET https://www.gstatic.com/generate_204, 3 tries), detects the real exit country, and keeps the 10 fastest
Wi-Fi servers (different countries) and up to 10 working "white list" servers (different hosts).

Add to Happ: «+» → «Вставить из буфера обмена» with the raw URL of `vladimir-vpn.txt`.

Tests run outside Russia, so white-list effectiveness inside Russian mobile networks is NOT verified.
Free public servers are run by unknown people: do not log into banks or important accounts through them.
