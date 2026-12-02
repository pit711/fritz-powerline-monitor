# FRITZ!Powerline Monitor

[![Ko-fi](https://img.shields.io/badge/Ko--fi-support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/711it)
[![PayPal](https://img.shields.io/badge/PayPal-tip-00457C?logo=paypal&logoColor=white)](https://paypal.me/711IT)

Real-time spectrum + link quality monitor for powerline adapters — AVM **FRITZ!Powerline** (tested) and Qualcomm-based adapters (backend confirmed on a QCA7420 chip, e.g. TP-Link AV1300 not yet tried) — with a self-contained web dashboard.

For FRITZ! adapters it polls the hidden `/net/plc_json.lua` endpoint to read the per-carrier SNR (the same data shown in the official AVM webui's "Powerline-Spektrum" view), for Qualcomm chips it reads the tone map via HomePlug management messages; it aggregates everything into a tiered SQLite store, and renders an SDR-style waterfall + line charts in the browser.

![Live tab — SNR spectrum, rolling waterfall, PHY rate and ping](docs/screenshot-live.png)

![Woche tab — V3 device patterns outlined in the frequency × time waterfall](docs/screenshot-week-v3.png)

![Device cards — appliance candidates with symbols, hour profile and confidence](docs/screenshot-device-cards.png)

*Woche tab showing rate + ping history, the frequency × time waterfall, and the device-pattern detection panel (Invertiert mode: cyan outlines around rhythmic SNR dips — household consumers whose switching-on suppresses specific carriers).*

## Features

- **Live mode** — spectrum + SDR-style waterfall + PHY rate + ICMP ping, pushed to the browser via Server-Sent Events.
- **Tag / Woche / Monat archive views** with phy/ping time series and a frequency × time waterfall heatmap. Click anywhere in the waterfall to load the spectrum snapshot at that moment.
- **Device-pattern detection (V3)** on the Woche and Monat tabs, for Rx or Tx. Splits the waterfall into spectral fingerprints with non-negative matrix factorisation (NMF), so overlapping appliances are separated instead of merged. Each fingerprint is classified from its on/off pattern: daily timer (24 h autocorrelation), cycling device like a fridge or pump (detected cycle length), always-on noise source, or irregular. A second pass scans what NMF left unexplained for narrow daily patterns. Every pattern has a confidence score, an hour-of-day profile and is outlined in the waterfall; pure noise is rejected by a significance test. A card dashboard shows each pattern with a symbol of the most plausible appliance type (fridge, heat pump, PV inverter, TV, lighting, night-storage heater, washer, EV charger, …) and the top three candidates with their share. These are plausibility hints from the time pattern, not an identification.
- **Context-aware guesses** — with an approximate location (latitude/longitude, entered in the dashboard and rounded to ~1 km) the detector adds sun times (computed locally) and hourly weather from [Open-Meteo](https://open-meteo.com/) (temperature, solar radiation). A light that burns in daylight is more likely an aquarium or grow light, one that switches on at sunset room lighting; a pattern that follows solar radiation points to a PV inverter, one that grows with cold to heating. Each card lists the reasons ("runs in daylight", "follows solar radiation (r = 0.8)", "mostly on weekdays"). Amateur-band notches and carriers the chip switched off are excluded.
- **Rhythmic-device detection V1/V2** (fixed dB threshold, same time of day on ≥N days) is still available for comparison.
- **Tiered storage** — full-resolution samples for the last ~25 h, then 5-minute buckets for 30 days. Daily rollup keeps total DB size under ~40 MB.
- **Compact spectrum codec** — uint16 + zlib, ~960 B per sample (vs. ~10 KB JSON).
- **Amateur-radio band overlay** — 160 m … 6 m bands labelled in every spectrum view, shows the regulatory notches.
- **Info tab** with adapter details, SNR statistics, time-window aggregates, notch detection, and a primer on how HomePlug AV2 works.
- **Cross-platform setup wizard** (Linux / macOS / Windows PowerShell) — asks for language (English / Deutsch), parallel-scans the local /24 for FRITZ devices, validates the login against the device with a retry loop on bad passwords, lets you pick between multiple locals/remotes if `ListAdapters` returns more than one, and stores the password encrypted (scrypt + HMAC-SHA256, machine-bound).

No build step, no JS framework, no external Python dependencies — only `python3` and the system `ping` binary. Node.js is needed only to run the detector tests.

## Tested with

- FRITZ!Powerline **540E** (local, with WiFi/repeater) ↔ **510E** (remote)
- FRITZ!OS 07.15 on the powerline adapter
- Python 3.10 / Linux

The protocol should also work on the 1240E / 1260E / 546E and similar HomePlug AV2 models from AVM, but is untested.

## Supported adapters

The waterfall and the device detection need per-carrier data, which only AVM FRITZ!Powerline and Qualcomm-based adapters expose. The table lists only those. US (60 Hz) and EU (50 Hz) mains are both handled (`mains_hz`); the adapter type is chosen in the setup wizard (`"backend"` in `config.json`).

The product links are Amazon affiliate links (amazon.de). They help fund the project, and the price stays the same for you. Pictures are Amazon product images. This project is not affiliated with AVM, TP-Link, Netgear or devolo.

| | Adapter | Backend | Status | Pro | Con |
|---|---|---|---|---|---|
| <a href="https://www.amazon.de/dp/B00I69NK9A?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/41CxkiqltPL._SL160_.jpg" width="80" alt="FRITZ!Powerline 540E / 510E WLAN Set"></a> | [FRITZ!Powerline 540E / 510E WLAN Set](https://www.amazon.de/dp/B00I69NK9A?tag=wobranding-21) | AVM web API | tested | Tested with this project; Wi-Fi access point; easy setup | 500 Mbit/s class, Fast Ethernet only |
| <a href="https://www.amazon.de/dp/B00AAO1AVO?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31SaVhwB5wL._SL160_.jpg" width="80" alt="FRITZ!Powerline 510E Set"></a> | [FRITZ!Powerline 510E Set](https://www.amazon.de/dp/B00AAO1AVO?tag=wobranding-21) | AVM web API | tested | Tested; cheap; pass-through socket | Fast Ethernet only, older generation |
| <a href="https://www.amazon.de/dp/B0CM6DM2GZ?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31sb7ttj2lL._SL160_.jpg" width="80" alt="FRITZ!Powerline 1240 AX WLAN Set"></a> | [FRITZ!Powerline 1240 AX WLAN Set](https://www.amazon.de/dp/B0CM6DM2GZ?tag=wobranding-21) | AVM web API | untested | Wi-Fi 6, FRITZ! Mesh, gigabit LAN | 2.4 GHz Wi-Fi only; same API assumed, not yet confirmed |
| <a href="https://www.amazon.de/dp/B0752V1XFG?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31onnD1vaJL._SL160_.jpg" width="80" alt="FRITZ!Powerline 1260 WLAN Set"></a> | [FRITZ!Powerline 1260 WLAN Set](https://www.amazon.de/dp/B0752V1XFG?tag=wobranding-21) | AVM web API | untested | Dual-band Wi-Fi 5, FRITZ! Mesh, gigabit LAN | Pricier; untested with this project |
| <a href="https://www.amazon.de/dp/B00SWI2UUK?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/41dwLS7HiyL._SL160_.jpg" width="80" alt="TP-Link TL-PA8010P Kit (AV1300)"></a> | [TP-Link TL-PA8010P Kit (AV1300)](https://www.amazon.de/dp/B00SWI2UUK?tag=wobranding-21) | Qualcomm MME (`qca`) | untested | Cheap gigabit AV2 with MIMO; Qualcomm QCA7500 exposes tone maps | Linux + root needed; backend not yet confirmed on hardware |
| <a href="https://www.amazon.de/dp/B08D8QTNKG?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/419PZniG8wL._SL160_.jpg" width="80" alt="TP-Link TL-WPA8631P Kit (AV1300 + Wi-Fi)"></a> | [TP-Link TL-WPA8631P Kit (AV1300 + Wi-Fi)](https://www.amazon.de/dp/B08D8QTNKG?tag=wobranding-21) | Qualcomm MME (`qca`) | untested | Dual-band Wi-Fi, 3 LAN ports, pass-through socket | Linux + root needed; untested |

"Untested" means nobody has run this project against that adapter yet. The Qualcomm backend itself is confirmed on real hardware: the FRITZ!Powerline 510E uses a QCA7420 and answers Qualcomm management messages, and its RX and TX tone maps match the same link measured through the AVM web API (r = 1.00 / 0.999). Other Qualcomm chips (QCA7500 in the TP-Link sets) should behave the same. Reports welcome.

**Not recommended for this project:** Broadcom-based HomePlug adapters (e.g. TP-Link AV1000/AV2000, Netgear PLP2000) and G.hn adapters (devolo Magic, TP-Link PG2400). Their chips expose no per-carrier data, so there is no spectrum, waterfall or device detection. Backends `homeplug` and `devolo` can record their PHY rate and ping history (untested on hardware). Details: [docs/multi-vendor-plan.md](docs/multi-vendor-plan.md).

## Quick start

1. Download the binary for your system from the [Releases](../../releases) page and start it — or, with Python 3.7+:

   ```bash
   git clone https://github.com/pit711/fritz-powerline-monitor.git
   cd fritz-powerline-monitor
   python3 monitor.py
   ```

2. Your browser opens the **setup page** by itself (`http://127.0.0.1:8089/setup`). It walks you through:
   adapter type → search the network → password + "Test connection" → pick your two adapters →
   optional location and ping target → **Save & start**. Collecting starts right away, no restart needed.
3. On the last page, **Enable autostart** starts the monitor at every boot/login
   (systemd on Linux, Startup folder on Windows, LaunchAgent on macOS).

The dashboard is at `http://<this-host>:8089/`; the ⚙ link in its header reopens the setup at any time.

**Headless server (no browser on that machine):** start it, then open `http://<server-ip>:8089/setup` from
any device on your network. The page asks for the **setup code** that the program prints at startup
(`journalctl -u fritz-powerline | grep "setup code"`). Setup calls from other machines — or through a reverse
proxy/tunnel — always need that code; only the machine itself is trusted without it.

The classic terminal wizard is still available: `python3 monitor.py --setup`.

## Tests

```bash
python3 -m unittest discover -s tests   # rollup + slot-mask scaling
node --test tests/                      # V3 detector on synthetic data
```

## Install as a systemd service

```bash
sudo cp fritz-powerline.service /etc/systemd/system/
# adjust WorkingDirectory / ExecStart paths in the unit file if you cloned elsewhere
sudo systemctl daemon-reload
sudo systemctl enable --now fritz-powerline
journalctl -u fritz-powerline -f
```

## Usage

```
python3 monitor.py            # collector + HTTP server (uses config.json)
python3 monitor.py --setup    # terminal setup wizard (the web setup at /setup does the same)
python3 monitor.py --once     # single API fetch, print summary, exit
python3 monitor.py --rollup   # force one rollup pass and exit
```

## Configuration

Edit `config.json` and `systemctl restart fritz-powerline` to apply.

| Key | Default | Notes |
|---|---|---|
| `backend` | `avm` | `avm`, `qca` (Qualcomm, spectrum), `homeplug` (Broadcom & others, rates), `devolo` (G.hn, rates) |
| `host` | `fritz.powerline` | IP or hostname of the **powerline adapter** for HTTP backends (not the FRITZ!Box) |
| `iface` | — | Network interface facing the adapter, for raw-Ethernet backends (`qca`, `homeplug`; Linux + root/`CAP_NET_RAW`) |
| `latitude` / `longitude` | — | Optional approximate location for sun times and weather context. Set it in the dashboard (Woche/Monat → device patterns); stored rounded to 2 decimals. Only these rounded values are sent to api.open-meteo.com |
| `mains_hz` | `50` | `50` (Europe) or `60` (US): number of tone-map slots per mains half-cycle |
| `password_enc` | — | Encrypted powerline password. Written by the setup wizard — do not edit by hand. |
| `password_scheme` | — | KDF/cipher identifier for `password_enc` (currently `scrypt-hmac-sha256-v1`). |
| `poll_seconds` | `3` | The chip refreshes spectrum data ~every 3 s; faster polling gets duplicates |
| `http_port` | `8089` | LAN-exposed dashboard port |
| `live_retention_hours` | `25` | How long to keep full-resolution samples before rollup |
| `arch_retention_days` | `30` | Archive retention; older buckets are pruned by the daily rollup |
| `arch_bucket_seconds` | `300` | Archive bucket size (5 min) |
| `rollup_hour` | `3` | Local hour at which the daily rollup runs |
| `granularity` | `4` | Carrier downsampling factor passed to the chip; 4 matches the AVM webui |
| `ping_target` | `null` | IP for ICMP RTT measurement. Set to a host **behind the remote adapter** to measure the powerline link itself; `null` disables ping entirely |
| `ping_timeout_seconds` | `2` | Per-ping wait timeout |

## API

| Endpoint | Purpose |
|---|---|
| `GET /` | Dashboard HTML |
| `GET /setup`, `GET /api/setup/state` | Web setup page and its state (no secrets) |
| `POST /api/setup/{scan,test,save,autostart,neighbors}` | Setup actions, JSON only; from other hosts or via a proxy only with the `X-Setup-Token` printed at startup |
| `GET /api/weather?from=&to=` | Hourly temperature/radiation/clouds (Open-Meteo, cached 3 h) plus the rounded location |
| `POST /api/location` | `{"lat":…, "lon":…}` as JSON — store the approximate location (empty values clear it) |
| `GET /detect.js` | Device-pattern detector (V3), loaded by the dashboard |
| `GET /api/info` | Static config (host, MACs, retention, ping target) |
| `GET /api/stats` | DB size, sample counts, last rollup, SSE subscribers |
| `GET /api/latest` | Most recent live sample (full spectrum, scaled in dB by the client) |
| `GET /api/range?from=&to=&max_buckets=&include_spectrum=0` | Bucketed phy + ping series; spectrum heatmap arrays optional |
| `GET /api/snapshot?ts=` | Nearest spectrum sample to the given timestamp |
| `GET /api/insights` | Adapter list, signal stats, time-window aggregates, notch detection |
| `GET /api/live` | **SSE** stream — one event per new sample (~3 s cadence), keep-alive every 20 s |

## Security notes

- The powerline password is **encrypted at rest** in `config.json` as `password_enc`. The encryption key is derived from `/etc/machine-id` plus a per-install random salt kept in `.secret` (chmod 600, next to `config.json`). Leaking one of the two files alone does not reveal the password.
- Both `config.json` and `.secret` are `chmod 600` and listed in `.gitignore`. If you move the install to a different host, re-run `python3 monitor.py --setup` — the ciphertext is not portable across machines.
- The HTTP server binds `0.0.0.0` by default — anyone on your LAN can read the dashboard. Set `bind_addr` to `127.0.0.1` if you want to restrict it and reverse-proxy with auth.
- ICMP ping requires either root or `CAP_NET_RAW` on the `ping` binary.

## Architecture

See [CLAUDE.md](./CLAUDE.md) for the architecture brief: the spectrum codec, SNR scaling formula, frequency mapping, and the live-vs-arch read merge.

HomePlug AV2 is OFDM over the AC mains in 1.8–67 MHz with adaptive bit-loading per carrier. The chip exposes per-carrier SNR (Min/Max/Mean across 6 AC-synchronous time slots) and a target carrier count. Each FRITZ poll yields ~672 carrier values per direction × 3 statistics; we re-scale them to dB the same way the AVM webui does and visualise the result.

## Support

This project is free and open-source. Tips:

- **Ko-fi:** https://ko-fi.com/711it
- **PayPal:** https://paypal.me/711IT
