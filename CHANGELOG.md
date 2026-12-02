# Changelog

All notable changes to this project. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), versions follow [SemVer](https://semver.org/).
The release workflow uses the section of the pushed tag as release notes.

## [0.2.0-beta] - 2026-12-02

### Added
- **Web onboarding.** Without a configuration the program starts the server in setup mode and opens the browser on `/setup` (English/German). It searches the LAN for powerline adapters on its own (FRITZ! web UI, devolo mDNS, Qualcomm/HomePlug management messages on Linux as root), tests the connection, lets you pick the adapter pair, location and ping target, and starts collecting immediately. Remote setup needs the setup code printed at startup.
- **Autostart** from the setup page: systemd unit (Linux), Startup folder (Windows), LaunchAgent (macOS); detects installs that a service manager already starts.
- **Devices tab** with appliance cards for the last 7 days: symbol of the most plausible appliance type, top-3 candidates, hour-of-day profile, confidence and reasons.
- **Device-pattern detection V3**: non-negative matrix factorisation splits the waterfall into appliance fingerprints; each is classified as daily, cycling, always-on or irregular with a significance test against noise; a residual scan finds weak narrow daily devices.
- **Context-aware guesses**: optional approximate location (rounded to ~1 km) adds locally computed sun times and hourly weather from Open-Meteo (temperature, solar radiation), plus weekday vs. weekend activity — e.g. daylight lamp → aquarium/grow light, sunset lamp → room lighting, follows radiation → PV inverter, stronger when cold → heating.
- **More adapters**: backend interface with `avm` (FRITZ!, spectrum), `qca` (Qualcomm QCA74xx/75xx, spectrum via tone maps — confirmed on a QCA7420), `homeplug` (Broadcom & others, rates only, untested) and `devolo` (Magic/G.hn, rates only, untested). US (60 Hz) and EU (50 Hz) mains.
- **English dashboard** (follows the browser language, switchable), loading animation, README hardware table with affiliate links.

### Fixed
- Archive buckets mixed samples with different slot masks and were scaled with the last sample's mask (values up to ~160 dB that looked like devices); existing buckets are repaired once on start.
- `fetch_range` scaled a whole range with the first row's slot mask; now per row, archive spectra weighted by sample count.
- Charts grew on every redraw on scaled displays (devicePixelRatio ≠ 1).
- Qualcomm TX tone map is aligned to the carrier axis (12 carriers offset) and short slots no longer truncate the spectrum.
- devolo backend never contacts another mDNS announcer when a host is configured; device-supplied names are HTML-escaped.

### Changed
- Week/month views load ~8× faster (spectrum subsample per bucket, 0.015 dB mean deviation); the 24 h prefill skips spectra entirely (6.2 s → 0.2 s).
- Device patterns are on by default in Woche/Monat.
- The terminal wizard is still available with `--setup`.

## [0.1-beta] - 2026-04-19

### Added
- First public beta: FRITZ!Powerline spectrum, SDR-style waterfall, PHY rate and ping; Tag/Woche/Monat archive with rhythmic-device detection (V1/V2); tiered SQLite storage; encrypted password; terminal setup wizard; single-file binaries for Windows, macOS and Linux.

[0.2.0-beta]: https://github.com/pit711/fritz-powerline-monitor/compare/v0.1-beta...v0.2.0-beta
[0.1-beta]: https://github.com/pit711/fritz-powerline-monitor/releases/tag/v0.1-beta
