# FRITZ!Powerline Monitor

[![Ko-fi](https://img.shields.io/badge/Ko--fi-support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/711it)
[![PayPal](https://img.shields.io/badge/PayPal-tip-00457C?logo=paypal&logoColor=white)](https://paypal.me/711IT)

Real-time spectrum + link quality monitor for powerline adapters — AVM **FRITZ!Powerline**, Qualcomm-based (TP-Link, Netgear, devolo dLAN), Broadcom-based and devolo Magic (G.hn) — with a self-contained web dashboard.

For FRITZ! adapters it polls the hidden `/net/plc_json.lua` endpoint to read the per-carrier SNR (the same data shown in the official AVM webui's "Powerline-Spektrum" view), for Qualcomm chips it reads the tone map via HomePlug management messages; it aggregates everything into a tiered SQLite store, and renders an SDR-style waterfall + line charts in the browser.

![Live tab — SNR spectrum, rolling waterfall, PHY rate and ping](docs/screenshot-live.png)

![Woche tab — V3 device patterns outlined in the frequency × time waterfall](docs/screenshot-week-v3.png)

![Device cards — appliance candidates with symbols, hour profile and confidence](docs/screenshot-device-cards.png)

*Woche tab showing rate + ping history, the frequency × time waterfall, and the device-pattern detection panel (Invertiert mode: cyan outlines around rhythmic SNR dips — household consumers whose switching-on suppresses specific carriers).*

## Features

- **Live mode** — spectrum + SDR-style waterfall + PHY rate + ICMP ping, pushed to the browser via Server-Sent Events.
- **Tag / Woche / Monat archive views** with phy/ping time series and a frequency × time waterfall heatmap. Click anywhere in the waterfall to load the spectrum snapshot at that moment.
- **Device-pattern detection (V3)** on the Woche and Monat tabs, for Rx or Tx. Splits the waterfall into spectral fingerprints with non-negative matrix factorisation (NMF), so overlapping appliances are separated instead of merged. Each fingerprint is classified from its on/off pattern: daily timer (24 h autocorrelation), cycling device like a fridge or pump (detected cycle length), always-on noise source, or irregular. A second pass scans what NMF left unexplained for narrow daily patterns. Every pattern has a confidence score, an hour-of-day profile and is outlined in the waterfall; pure noise is rejected by a significance test. A card dashboard shows each pattern with a symbol of the most plausible appliance type (fridge, heat pump, PV inverter, TV, lighting, night-storage heater, washer, EV charger, …) and the top three candidates with their share. These are plausibility hints from the time pattern, not an identification. Amateur-band notches and carriers the chip switched off are excluded.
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

One backend per protocol (`"backend"` in `config.json`, chosen in the setup wizard). Only AVM and Qualcomm chips expose per-carrier data, so waterfall and device detection need one of those; Broadcom and G.hn adapters get PHY-rate and ping history. US (60 Hz) and EU (50 Hz) mains are both handled (`mains_hz`). Details and sources: [docs/multi-vendor-plan.md](docs/multi-vendor-plan.md).

The product links are Amazon affiliate links (amazon.de). They help fund the project, and the price stays the same for you. Pictures are Amazon product images. This project is not affiliated with AVM, TP-Link, Netgear or devolo.

| | Adapter | Backend | Data | Pro | Con |
|---|---|---|---|---|---|
| <a href="https://www.amazon.de/dp/B00I69NK9A?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/41CxkiqltPL._SL160_.jpg" width="80" alt="FRITZ!Powerline 540E / 510E WLAN Set"></a> | [FRITZ!Powerline 540E / 510E WLAN Set](https://www.amazon.de/dp/B00I69NK9A?tag=wobranding-21) | AVM web API | Spectrum ✅ | Tested with this project; Wi-Fi access point; easy setup | 500 Mbit/s class, Fast Ethernet only |
| <a href="https://www.amazon.de/dp/B00AAO1AVO?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31SaVhwB5wL._SL160_.jpg" width="80" alt="FRITZ!Powerline 510E Set"></a> | [FRITZ!Powerline 510E Set](https://www.amazon.de/dp/B00AAO1AVO?tag=wobranding-21) | AVM web API | Spectrum ✅ | Tested; cheap; pass-through socket | Fast Ethernet only, older generation |
| <a href="https://www.amazon.de/dp/B0CM6DM2GZ?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31sb7ttj2lL._SL160_.jpg" width="80" alt="FRITZ!Powerline 1240 AX WLAN Set"></a> | [FRITZ!Powerline 1240 AX WLAN Set](https://www.amazon.de/dp/B0CM6DM2GZ?tag=wobranding-21) | AVM web API | Spectrum (untested) | Wi-Fi 6, FRITZ! Mesh, gigabit LAN | 2.4 GHz Wi-Fi only; same API assumed, not yet confirmed |
| <a href="https://www.amazon.de/dp/B0752V1XFG?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31onnD1vaJL._SL160_.jpg" width="80" alt="FRITZ!Powerline 1260 WLAN Set"></a> | [FRITZ!Powerline 1260 WLAN Set](https://www.amazon.de/dp/B0752V1XFG?tag=wobranding-21) | AVM web API | Spectrum (untested) | Dual-band Wi-Fi 5, FRITZ! Mesh, gigabit LAN | Pricier; untested with this project |
| <a href="https://www.amazon.de/dp/B00SWI2UUK?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/41dwLS7HiyL._SL160_.jpg" width="80" alt="TP-Link TL-PA8010P Kit (AV1300)"></a> | [TP-Link TL-PA8010P Kit (AV1300)](https://www.amazon.de/dp/B00SWI2UUK?tag=wobranding-21) | Qualcomm MME (`qca`) | Spectrum (untested) | Cheap gigabit AV2 with MIMO; Qualcomm QCA7500 exposes tone maps | Linux + root needed; backend not yet confirmed on hardware |
| <a href="https://www.amazon.de/dp/B08D8QTNKG?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/419PZniG8wL._SL160_.jpg" width="80" alt="TP-Link TL-WPA8631P Kit (AV1300 + Wi-Fi)"></a> | [TP-Link TL-WPA8631P Kit (AV1300 + Wi-Fi)](https://www.amazon.de/dp/B08D8QTNKG?tag=wobranding-21) | Qualcomm MME (`qca`) | Spectrum (untested) | Dual-band Wi-Fi, 3 LAN ports, pass-through socket | Linux + root needed; untested |
| <a href="https://www.amazon.de/dp/B0859MDSFX?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31FTo0la02L._SL160_.jpg" width="80" alt="TP-Link TL-PA7017P Kit (AV1000)"></a> | [TP-Link TL-PA7017P Kit (AV1000)](https://www.amazon.de/dp/B0859MDSFX?tag=wobranding-21) | HomePlug L2 (`homeplug`) | Rates only | Very cheap gigabit adapters | Broadcom chip: no spectrum, PHY rates only; Linux + root |
| <a href="https://www.amazon.de/dp/B01FFBN4MO?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/41Z51+tIf1L._SL160_.jpg" width="80" alt="TP-Link TL-PA9020P Kit (AV2000)"></a> | [TP-Link TL-PA9020P Kit (AV2000)](https://www.amazon.de/dp/B01FFBN4MO?tag=wobranding-21) | HomePlug L2 (`homeplug`) | Rates only | Fast, 2 gigabit ports, pass-through socket | Broadcom chip: rates only; Linux + root |
| <a href="https://www.amazon.de/dp/B07GBH7PXQ?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31LTznO67EL._SL160_.jpg" width="80" alt="devolo Magic 2 LAN Starter Kit (G.hn)"></a> | [devolo Magic 2 LAN Starter Kit (G.hn)](https://www.amazon.de/dp/B07GBH7PXQ?tag=wobranding-21) | devolo API (`devolo`) | Rates only | Fastest class (G.hn 2400), runs on any OS, no root | G.hn exposes no per-carrier data: rates only |
| <a href="https://www.amazon.de/dp/B086B2GZ1F?tag=wobranding-21"><img src="https://m.media-amazon.com/images/I/31d7cy67kaL._SL160_.jpg" width="80" alt="devolo Magic 2 WiFi next Starter Kit (G.hn)"></a> | [devolo Magic 2 WiFi next Starter Kit (G.hn)](https://www.amazon.de/dp/B086B2GZ1F?tag=wobranding-21) | devolo API (`devolo`) | Rates only | Mesh Wi-Fi, G.hn 2400, any OS | Rates only; expensive |

"Untested" means the protocol is implemented from documentation (AVM API family, qca/open-plc-utils, devolo API, pla-util) and covered by tests with recorded/synthetic frames, but nobody has run it against that adapter yet. Reports welcome. Not supported: TP-Link G.hn (PG2400P), Netgear PLP2000 spectrum, any vendor cloud.

## Quick start

```bash
git clone https://github.com/<you>/fritz-powerline-monitor.git
cd fritz-powerline-monitor
python3 monitor.py            # launches the setup wizard on first run
```

The wizard prompts for a language (English / Deutsch), offers to scan the local subnet for FRITZ devices, validates the login against the chosen host with a retry loop on bad passwords, auto-discovers the local + remote MAC addresses, and writes `config.json` (chmod 600, password encrypted) plus a machine-bound `.secret` salt file.

After setup, the same command starts the collector and the dashboard:

    Open http://<this-host>:8089/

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
python3 monitor.py --setup    # re-run the interactive setup wizard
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
