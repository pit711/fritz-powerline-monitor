# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A self-contained service that polls a FRITZ!Powerline adapter, records its OFDM spectrum + PHY rates + ICMP ping over time, and serves a real-time dashboard. Three source files (`monitor.py`, `dashboard.html`, `detect.js`), Python 3.7+ stdlib only — **no dependencies, no build step**. Node.js only for the detector tests.

## First-time setup

`python3 monitor.py` without `config.json` starts the HTTP server in **setup mode**: `/` redirects to `/setup` (`setup.html`, DE/EN), and on a desktop the browser opens by itself (`_open_browser`, skipped on Linux without DISPLAY). The page drives `POST /api/setup/{scan,test,save,autostart,neighbors}`; `setup_save()` writes `config.json` (password encrypted, location rounded) and `Runtime.start()` stops the old collector thread and starts a new one — no process restart. Setup calls are trusted only from 127.0.0.1/::1 **without proxy headers**; everything else needs the `X-Setup-Token` that is generated per start and logged ("setup code") — CT-style hosts run nginx/cloudflared locally, so loopback alone is not proof. `autostart.py` writes the boot/login launcher (systemd unit, Windows Startup .cmd, macOS LaunchAgent).

The terminal wizard still exists: `python3 monitor.py --setup`.

## Service management

A systemd unit template ships in `fritz-powerline.service` (install to `/etc/systemd/system/`). After editing `monitor.py` or `config.json`, restart via systemd:

```
systemctl restart fritz-powerline           # apply changes
systemctl status fritz-powerline            # health
journalctl -u fritz-powerline -f            # tail logs
```

Editing `dashboard.html` or `detect.js` does **not** need a restart — the file is served fresh on every request. Browser reload picks it up.

## Tests

```
python -m unittest discover -s tests   # rollup normalisation, per-row slot-mask scaling, arch migration
node --test tests/                      # detect.js V3 on synthetic weeks (timer, cycling, noise, ham, band scan)
```

Real-data check without touching the device: copy the DB from the host running the service (read-only `sqlite3` backup via Python, then copy the file over), then build `/api/range` payloads with `monitor.fetch_range()` on the copy and feed them to `detect.js` in Node. `.localdata/` is git-ignored for such copies.

## Direct invocations (debugging)

```
python3 monitor.py            # foreground: collector + HTTP + SSE
python3 monitor.py --setup    # (re-)run interactive setup
python3 monitor.py --once     # single fetch via FRITZ API, print, exit
python3 monitor.py --rollup   # force one rollup pass and exit
```

`--once` is the right tool for diagnosing FRITZ-side problems (auth, adapter discovery, response shape) without touching the DB. To exercise the rollup against fresh data, temporarily set `live_retention_hours: 0` in `config.json` and run `--rollup`.

## Quick API checks

```
curl -s http://127.0.0.1:8089/api/stats     | jq
curl -s http://127.0.0.1:8089/api/latest    | jq
curl -s http://127.0.0.1:8089/api/insights  | jq
curl -sN http://127.0.0.1:8089/api/live     | head -c 800   # SSE stream
```

## Backends

`backends/` holds one class per adapter protocol, selected by `cfg["backend"]` (`backends/__init__.py` registry, lazy imports):

| name | file | transport | spectrum |
|---|---|---|---|
| `avm` | `avm.py` (`FritzPlc` lives here) | HTTP `/net/plc_json.lua` | yes, raw AVM integers kept (`raw_avm`) |
| `qca` | `qca_l2.py` | raw Ethernet 0x88E1, Qualcomm vendor MMEs (port of qca/open-plc-utils, BSD) | yes, modulation → dB table from `SignalToNoise2.c`; **confirmed on QCA7420** (FRITZ!Powerline 510E). TX map (0xA070) is 12 carriers shorter and starts 12 later than RX (0xA090) — aligned by `tx_offset()` |
| `homeplug` | `homeplug_l2.py` | raw Ethernet: standard `CM_NW_STATS`, else Broadcom 0x8912 (protocol as in pla-util, not copied) | no |
| `devolo` | `devolo.py` | mDNS `_dvl-plcnetapi._tcp` + HTTP + own protobuf decoder (protocol as in devolo_plc_api, not copied — GPL) | no |

Interface in `backends/base.py`: `discover()`, `read() -> make_sample(...)`, `reset()`, `adapters()`. Non-AVM spectra come in dB per carrier (index i = carrier 74 + i·g) and `sample_to_raw()` in monitor.py encodes them into the AVM integer convention (mean × g·4·6, mask 0x3F), so DB, dashboard and detector are unchanged. Rate-only backends store `carrier_count = 0` and a NULL spectrum; `/api/info.has_spectrum` makes the dashboard hide spectrum cards. Raw-Ethernet backends need Linux + root/`CAP_NET_RAW` (`l2.L2Socket`). `avm` and `qca` (QCA7420) are confirmed on hardware; `homeplug` and `devolo` are tested with synthetic frames only. A FRITZ! adapter with a Qualcomm chip can be cross-checked: run `QcaBackend.read()` on the host next to the AVM collector and correlate with `samples_live` (both directions matched with r ≥ 0.999).

## Architecture

### One file, layered top-to-bottom

`monitor.py` is structured as discrete sections in this order:

1. **Password crypto** — `encrypt_password` / `decrypt_password`. Key = `scrypt(machine_id, salt=.secret, n=2**14)`; body = HMAC-SHA256 counter-mode stream cipher with HMAC-SHA256 auth tag. Stdlib only. Binds the stored password to the host: config leak alone or `.secret` leak alone does not reveal the plaintext. Ciphertext is **not portable** across machines — moving the install means re-running `--setup`.
2. **`FritzPlc`** — auth + JSON-RPC-style client. MD5 challenge-response on `/login_sid.lua?version=2` (UTF-16LE encoded; older AVM firmwares such as 07.15 do not support PBKDF2). Three-step spectrum read: `ListAdapters` → `RequestDataHandle` → `RequestData`. A `_lock` serializes calls because the device times out under concurrent requests.
3. **Schema + spectrum codec** — `samples_live` and `samples_arch` tables, `pack_spectrum`/`unpack_spectrum` (uint16 LE × 6 layers, zlib-compressed → ~960 B/sample vs. ~10 KB JSON).
4. **`Broadcaster`** — thread-safe SSE fan-out, one `queue.Queue` per subscriber, drops on full.
5. **Collector loop** — runs every `poll_seconds` (3 s default), pings `ping_target`, writes one row, publishes to broadcaster.
6. **`rollup()` + `rollup_scheduler()`** — daily at `rollup_hour` (03:00). Aggregates `samples_live` rows older than `live_retention_hours` into 5-min buckets in `samples_arch`, prunes arch beyond `arch_retention_days`, then `VACUUM`s.
7. **`compute_insights()` / `fetch_range()` / `fetch_snapshot()`** — read paths. `fetch_range` merges live + arch into one bucketed view.
8. **HTTP `Handler`** — routes; `/api/live` is the long-lived SSE stream that loops on the subscriber's queue with 20 s keepalive pings.
9. **Setup wizard** — `_scan_fritz_hosts` (parallel HTTP probe of local /24 + hostnames), `_probe_fritz` (model label from HTML body, not just `<title>` — powerline title is just "FRITZ!Powerline"), cross-platform discovery (`_local_ip` via UDP-connect trick, `_arp_neighbors` falls back from `ip neigh` to `arp -a`), and localized strings through `T()` against the `_TEXTS` dict.

### Data semantics — read these before changing anything spectrum-related

- **Carrier array length is `ceil(CarrierCount / Granularity)`**, NOT `CarrierCount`. The device reports `CarrierCount=2690` but the arrays are downsampled to ~672 elements when `Granularity=4`. We store the array length in `carrier_count`. Confusing this leads to 4× larger BLOBs full of trailing zeros.
- **`ProcFunction` codes**: `1=min`, `2=max`, `4=mean`. (Easy to misread `2` as "average".)
- **SNR scaling matches the AVM web UI**: `dB = raw / Granularity / divider / 4`, where `divider = popcount(slot_mask)` for `mean`, and `divider = 1` for `min`/`max`. Implemented in JS as `scaleArr()` and on the server in `compute_insights`.
- **Frequency mapping**: `MHz = (carrier_idx * Granularity + 74) / 40.96`. So with `g=4` the spectrum runs ~1.81–67.79 MHz.
- **Slot masks** are 6-bit fields representing 6 time slots per AC half-cycle. The chip enables/disables them adaptively and the divider math above depends on the popcount.
- **Scale per row, never per range.** `fetch_range()` applies each row's own divider. `rollup()` normalises every sample's mean layer to all 6 slots (`raw × 6 / popcount`) before averaging and stores `FULL_SLOT_MASK` (0x3F). Before Dec 2026 it averaged raw values of mixed masks and stored the last sample's mask, which produced values up to ~160 dB; `_normalize_arch_masks()` repaired those buckets once (meta key `arch_mask_normalized`) by assuming full mask — an approximation, the original masks are lost.

### Storage tiers

| Table | Cadence | Retention | Spectrum stored as |
|---|---|---|---|
| `samples_live` | `poll_seconds` (3 s) | `live_retention_hours` (25) | per-sample BLOB |
| `samples_arch` | `arch_bucket_seconds` (300) | `arch_retention_days` (30) | per-bucket BLOB (min-of-min, max-of-max, avg-of-mean) |

DB grows to ~36 MB total (28 MB live + 8 MB arch) at defaults.

### Schema migrations

Add new columns by appending to the `_MIGRATIONS` list — `_migrate()` runs `ALTER TABLE ADD COLUMN` if missing on every `db_connect()`. Don't drop the DB to add columns.

### Dashboard

`dashboard.html` plus `detect.js` (served at `/detect.js`, loaded with a plain `<script>`): vanilla JS, `<canvas>` rendering throughout, no libs, no CDN. If `detect.js` fails to load, V3 falls back to V2. Five tabs (`live`, `day`, `week`, `month`, `info`); the three archive tabs share one `<section data-tab="archive">` and call `loadArchive(name)` with different time spans.

Device-pattern detection lives in `detect.js` (V3, default) and inline in `dashboard.html` (`detectRhythmicDevices`, V1/V2). V3 pipeline, see `docs/klassifikator-v3.md`:
1. resample to ≥15 min, drop ham-band and dark carriers, average 8 valid carriers per sub-band;
2. deviation in noise units: σ from MAD of successive differences; dips vs. the 85th percentile (undisturbed level), spikes vs. the median;
3. NMF per polarity (smallest k reaching 85 % explained), components = fingerprint × activation;
4. per component: 2-means on/off split, significance gate (`minOnLevel` σ), 24 h autocorrelation, short-cycle period, hour profile → `taeglich` / `taktend` / `dauer` / `sporadisch` + confidence;
5. daily band scan on the NMF residual for weak narrow devices; spike components anti-correlated with a dip on the same band are dropped;
6. context (`contextFeatures`, optional `opts.context = {lat, lon, hourly}`): daylight share of the on-time (sun times computed locally, suncalc formulas), start offset to sunset, Pearson r of the hourly activation with temperature and solar radiation, weekday vs. weekend duty. `contextReasons()` turns them into the card's "why" chips; for spikes the context is inverted (the source runs when the pattern is off). Weather comes from `weather.py` (Open-Meteo, table `weather`, refreshed at most every 3 h, coordinates rounded to 2 decimals); location is set via `POST /api/location` (JSON only, so cross-site forms cannot change it);
7. `suggestAppliances()`: fuzzy match against `APPLIANCES` (time window, duration, cycle, duty, bandwidth) plus an "unknown" score; for daily spikes the complementary window is matched. Icons for each `id` live in `APPLIANCE_ICONS` in dashboard.html — add both together.
Runs on Woche and Monat for the shown direction (Rx/Tx); the confidence slider filters the cached result.

UI language: German is the source text; English (`?lang=en`, browser language, DE · EN link) is applied by the `UI_LANG` block at the top of the main script — exact strings in `I18N_EN`, strings with numbers via `I18N_PHRASES`, canvas text through wrapped `fillText`/`measureText`, later DOM changes via a MutationObserver. **New visible German text needs an entry there**, otherwise it stays German in the English UI. Device-supplied strings (adapter names, status) must go through `esc()` before `innerHTML`.

`scripts/screenshots.mjs <url> <chrome.exe> [YYYY-MM-DD]` regenerates the README images from a running dashboard (headless Chrome via DevTools protocol, masks MACs and private IPs); use `?lang=en` in the URL.

Key client-side details:
- **Live waterfall** uses two offscreen canvases (one per direction). New rows are pushed via `drawImage(self, …)` to shift the existing image down 1 px, then `putImageData` for the new top row — the standard SDR waterfall trick.
- **Archive heatmap** (Tag/Woche/Monat) is also a waterfall (X=freq, Y=time, newest on top), built into a `tmp` canvas at native resolution then `drawImage`-scaled.
- **Pre-fill on load**: `prefillLiveBuffers()` fetches `/api/range?include_spectrum=0` for the last 24 h to populate the rate/ping buffers immediately. `prefillWaterfall()` fetches the last 20 min with spectrum data to seed the waterfall canvas.
- **Live stream**: `EventSource('/api/live')`. SSE samples are deduped against the prefill (same `ts` not pushed twice).

## Configuration

`config.json` (chmod 600) is written by the wizard — **do not hand-edit the password fields**. All keys have defaults in `DEFAULT_CONFIG`. Notable knobs:

- `host` — FRITZ powerline adapter (NOT the FRITZ!Box).
- `password_enc` / `password_scheme` — encrypted password blob + KDF/cipher identifier. `load_config()` rejects old plaintext `password` fields (hard cutover); re-run `--setup` to migrate. Decryption also requires `.secret` (machine salt, same directory) and the host's `/etc/machine-id` — all three must be co-located.
- `language` — `"en"` or `"de"`, used by the wizard and by `load_config()` error messages.
- `local_mac` / `remote_mac` — auto-discovered from `ListAdapters` if `null`.
- `ping_target` — IP to ICMP ping each cycle. Set to a host *behind the remote adapter* so the round-trip traverses the powerline link. `null` disables ping.
- `granularity` — passed to `RequestData`. `4` matches the AVM UI default.

## Gotchas worth remembering

- **Don't ever poll the FRITZ from a second client while the daemon is running** — the device only handles one request at a time and will time out. Stop the service first if you need to test against the device manually.
- **Login lockout**: wrong password triggers exponential `BlockTime` (2 → 4 → 7 → … seconds). The client honours it, but if you've been spamming bad attempts, give the device a minute before retrying.
- **Mesh-integrated adapters expect the FRITZ!Box password, not the adapter's own "Powerline-Kennwort"**. The login page hints at this — *"Für die Anmeldung sind die Anmeldedaten Ihrer FRITZ!Box erforderlich"* — but the wizard can't detect it programmatically. If login keeps failing with the password printed on the adapter, try the FRITZ!Box admin password.
- **`RxSlotMask` / `TxSlotMask` change over time** as the chip adapts. The `divider` for SNR scaling must be derived per sample, not cached.
- **Amateur-band "notches"** (160 m, 80 m, 40 m, …) appear as carriers with `rx_max == 0`. This is regulatory (BNetzA / EN 50561-1), not a measurement error. The dashboard overlays these bands as yellow stripes via `HAM_BANDS` (defined identically in both `monitor.py` and `dashboard.html`).
