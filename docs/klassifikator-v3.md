# Device-pattern detection V3 (Dec 2026)

## Decision

The archive waterfall is analysed with non-negative matrix factorisation (NMF)
plus a statistical classification of each component, implemented in
`detect.js` (browser + Node). V1/V2 stay available for comparison.

## Why

V1/V2 flag a carrier as "active" when it is a fixed number of dB above its
median and then look for the same 30-min slot on several days. On real data
(14.11.–02.12.2026, one 540E/510E installation) that had three problems:

- **Mis-scaled archive buckets.** `rollup()` averaged raw values of samples
  with different slot masks and stored the last sample's mask. 913 of 4710
  buckets were affected, with values up to ~160 dB, and every such row looked
  like a device. Fixed in `rollup()`/`fetch_range()`, old rows repaired by
  approximation (see CLAUDE.md).
- **Fixed thresholds on quantised values.** The SNR values are coarse steps;
  the per-carrier MAD is often 0, so a fixed dB threshold is either blind or
  fires on noise.
- **Overlapping devices merge.** Contiguous "active" carriers are grouped into
  one band, so two appliances on neighbouring frequencies become one.

NMF models the deviation matrix as a sum of fingerprint × activation, which is
how independent appliances add up on the mains. On the real week it separated
an evening load at 15.8–58 MHz from a narrow afternoon timer at 11.6–12.3 MHz
(24 h autocorrelation 0.56–0.69), which V2 could not.

## Rejected alternatives

- **Sparse NMF (L1 on fingerprints, Hoyer 2004):** tested with weights 0.5
  and 1.0; it did not split off the narrow timer and slowed the run. Removed.
- **More components (explained ≥ 92–95 %):** produced more fragments of the
  broadband load instead of the narrow device. Kept 85 % and added the
  residual band scan instead.
- **Server-side analysis in Python:** stdlib only, no numpy; NMF on
  600×46 would take seconds per request. In the browser it takes ~1 s.

## Safeguards

- Significance gate: NMF fits pure noise too; components whose on-state is
  below `minOnLevel` σ are discarded (test "pure noise").
- Noise σ from successive differences, so on/off switching does not inflate it.
- Cycling is only claimed when the autocorrelation has a real peak at the
  cycle length (`minPeriodAcf`), not just because there are many short runs.
- The labels ("z. B. Kühlschrank") are examples for the time pattern, not an
  identification of the appliance.

## Limits

- Woche/Monat are calendar ranges; early in a week or month there are too few
  days for the 24 h autocorrelation, and only "taktend/dauer/unregelmäßig"
  can be told apart.
- Archive resolution is 5 min, and the analysis grid ≥ 15 min. Cycles shorter
  than ~45 min are not resolved.
