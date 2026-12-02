# Plan: support for powerline adapters beyond FRITZ! (US + EU)

Status: implemented 02.12.2026 (backends `avm`, `qca`, `homeplug`, `devolo`). `avm` and `qca` (QCA7420 in a FRITZ!Powerline 510E, RX and TX tone maps cross-checked against the AVM API) are confirmed on hardware; `homeplug` and `devolo` are tested against synthetic frames. Rate-only adapters are not recommended in the README.

## What the market allows

Research (sources in the session notes, summarised here):

| Chip family | Standard | Typical products (US/EU) | Per-carrier spectrum readable? | Rates readable? |
|---|---|---|---|---|
| AVM FRITZ! (own web API) | HomePlug AV2 / IEEE 1901 | FRITZ!Powerline 510E, 540E, 1220E, 1240E/AX, 1260E | **yes** (`/net/plc_json.lua`, current backend) | yes |
| Qualcomm QCA7420 / 7500 / 7550 | HomePlug AV / AV2 | TP-Link AV600–AV1300 (TL-PA8010P, TL-WPA8630), Netgear PL1200, devolo dLAN 550+/1200+, Ubiquiti | **yes**: vendor MME `VS_RX_TONE_MAP_CHAR` over raw Ethernet (ethertype 0x88E1), documented in qca/open-plc-utils (`amptone`, BSD) | yes |
| Broadcom BCM60355 / 60500 | HomePlug AV / AV2 | TP-Link AV1000/AV2000 (TL-PA7017, TL-PA9020), Netgear PLP1000/2000, D-Link DHP-700AV | **no** public method | yes (HomePlug AV network stats, as in pla-util) |
| MaxLinear G.hn (88LX5152) | ITU-T G.9960 | devolo Magic 1/2, Comtrend PowerGrid | **no** without NDA tools | yes (devolo HTTP/protobuf API, mDNS) |

US vs. EU: FCC Part 15 has no fixed notches, EN 50561-1 does; 60 Hz mains gives 5 tone-map slots instead of 6 at 50 Hz. The data model must take the slot count and the notch list per device instead of assuming EU/6.

Consequence: "spectrum + waterfall + V3 detection" works for FRITZ! and Qualcomm devices; Broadcom and G.hn devices can only get PHY-rate history, ping and rate-based anomaly detection.

## Architecture

1. `backends/` package with one class per protocol, common interface:
   `discover() -> [Adapter]`, `read(adapter) -> Sample` where `Sample` has `rx_phy`, `tx_phy`, optional `spectrum` (layers + carrier→MHz mapping + slot count) and `capabilities`.
   - `avm.py` — current `FritzPlc`, moved unchanged.
   - `qca_l2.py` — raw-socket MME client (Linux `AF_PACKET`, needs `CAP_NET_RAW`; stdlib only). Tone map → SNR/bit-loading per carrier.
   - `homeplug_l2.py` — generic AV network stats (rates) for Broadcom and others.
   - `devolo.py` — HTTP + minimal protobuf decoder (written from the protocol, not copied from GPL code) + mDNS discovery.
2. DB: add `device_id`, `backend`, `freq_map` / `slot_count` columns via `_MIGRATIONS`; spectrum optional per row.
3. Dashboard: device selector; spectrum views hidden when the backend has no spectrum; band overlay per region (EU notches vs. none).
4. Setup wizard: scan HTTP (AVM, devolo mDNS) and, on Linux with privileges, L2 (0x88E1 broadcast `VS_SW_VER` / `CM_NW_INFO`).

## Platform limits

- Raw Ethernet needs Linux + root/`CAP_NET_RAW`. Windows would need Npcap (external dependency), macOS BPF. Proposal: L2 backends Linux-only, HTTP backends everywhere.
- No test hardware here except FRITZ! 540E/510E. Qualcomm/Broadcom/devolo backends would be built from protocol documentation and tested against recorded/fake frames only, then marked "untested" until someone with the device confirms.

## Order (coverage per effort)

1. Backend interface + move AVM (no behaviour change, tests green).
2. Qualcomm L2 with spectrum (largest gain).
3. devolo HTTP (rates).
4. Generic HomePlug L2 rates (Broadcom).
5. Region-aware notches/slots in DB, detector and dashboard.

## Decisions (02.12.2026)

- Rate-only support for Broadcom and G.hn: kept as backends, but not listed as recommended hardware.
- L2 backends are Linux-only (stdlib `AF_PACKET`); no Npcap dependency.
- Open: real test with a Qualcomm-based pair (e.g. TP-Link TL-PA8010P kit).
