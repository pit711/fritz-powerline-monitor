# FRITZ!Powerline Monitor

[![Ko-fi](https://img.shields.io/badge/Ko--fi-support-ff5e5b?logo=ko-fi&logoColor=white)](https://ko-fi.com/711it)
[![PayPal](https://img.shields.io/badge/PayPal-tip-00457C?logo=paypal&logoColor=white)](https://paypal.me/711IT)

Real-time spectrum + link quality monitor for AVM **FRITZ!Powerline** HomePlug AV2 adapters, with a self-contained web dashboard.

Polls the adapter's hidden `/net/plc_json.lua` endpoint to read the per-carrier SNR (the same data shown in the official AVM webui's "Powerline-Spektrum" view), aggregates it into a tiered SQLite store, and renders an SDR-style waterfall + line charts in the browser.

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

## Hardware

You need at least two FRITZ!Powerline adapters, and the monitor talks to one of them (the one with a web UI). The links below are Amazon affiliate links (amazon.de). They help fund the project, and the price stays the same for you.

| Adapter set | Notes |
|---|---|
| [FRITZ!Powerline 540E WLAN Set](https://www.amazon.de/s?k=FRITZ%21Powerline+540E+WLAN+Set&tag=wobranding-21) | Tested combination (540E + 510E) |
| [FRITZ!Powerline 510E Set](https://www.amazon.de/s?k=FRITZ%21Powerline+510E+Set&tag=wobranding-21) | Tested as the remote adapter |
| [FRITZ!Powerline 1220 Set](https://www.amazon.de/s?k=FRITZ%21Powerline+1220+Set&tag=wobranding-21) | Gigabit LAN ports, untested |
| [FRITZ!Powerline 1260 WLAN Set](https://www.amazon.de/s?k=FRITZ%21Powerline+1260+WLAN+Set&tag=wobranding-21) | With Wi-Fi 5, untested |
| [FRITZ!Powerline 1240 AX WLAN Set](https://www.amazon.de/s?k=FRITZ%21Powerline+1240+AX+WLAN+Set&tag=wobranding-21) | With Wi-Fi 6, untested |

The links open an Amazon search, so they keep working when a listing changes. This project is not affiliated with AVM.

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
| `host` | `fritz.powerline` | IP or hostname of the **powerline adapter** (not the FRITZ!Box) |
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
