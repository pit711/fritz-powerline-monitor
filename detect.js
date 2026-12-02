// Device-pattern detection V3 for the archive waterfall.
//
// Idea: every appliance on the mains leaves a spectral "fingerprint" (the set
// of carriers whose SNR it degrades) and switches on/off over time. A matrix of
// SNR deviations (time × sub-band) is therefore approximately a sum of
// (activation(t) × fingerprint(f)) terms — exactly what non-negative matrix
// factorisation (NMF, Lee & Seung 2001, multiplicative updates) recovers.
// Each NMF component is then classified from its activation time series:
// daily rhythm (autocorrelation at 24 h), cycling (many short runs), always-on
// (high duty cycle) or sporadic.
//
// Runs in the browser (loaded by dashboard.html) and in Node (tests/).

(function (root) {
  "use strict";

  const DEFAULTS = {
    dir: "rx",              // which heat matrix to analyse
    hamBands: [],           // [{lo, hi}] MHz — regulatory notches, never devices
    darkLevel: 1.0,         // carriers with median below this are switched off by the chip
    groupSize: 8,           // valid carriers averaged into one sub-band (noise ↓, speed ↑)
    resampleSec: 900,       // analysis grid; coarser if the data itself is coarser
    maxK: 8,                // max NMF components per polarity
    explainTarget: 0.85,    // pick the smallest k that explains this share of energy
    minShare: 0.04,         // drop components explaining less than this
    zClip: 8,               // caps corrupted rows (e.g. mis-scaled archive buckets)
    noiseFloorDb: 0.1,      // lower bound for the per-band noise σ (values are quantised)
    minOnLevel: 3,          // on-state must stand this many σ above noise to count
    minPeriodAcf: 0.3,      // autocorrelation needed to call a short cycle "periodic"
    iterations: 300,
    bandScanAcf: 0.5,       // 24-h autocorrelation for the per-band daily scan (noise SE ≈ 1/√n ≈ 0.04)
    seed: 1,
    context: null,          // {lat, lon, hourly:[{ts,temp,rad}]} — sun/weather features, optional
  };

  // ---------- small numeric helpers ----------
  function median(arr) {
    const a = Float64Array.from(arr).sort();
    const n = a.length;
    if (!n) return 0;
    return n % 2 ? a[n >> 1] : 0.5 * (a[n / 2 - 1] + a[n / 2]);
  }
  function meanStd(arr) {
    let s = 0, s2 = 0;
    for (const v of arr) { s += v; s2 += v * v; }
    const m = s / arr.length;
    return [m, Math.sqrt(Math.max(0, s2 / arr.length - m * m))];
  }
  function mulberry32(seed) {
    return function () {
      seed |= 0; seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function freqMHz(idx, g) { return (idx * g + 74) / 40.96; }

  // ---------- 1. regular time grid ----------
  // Returns {T, rows} with rows[t] = Float32Array(N) or null for gaps.
  function resample(data, heat, stepSec) {
    const phy = data.phy;
    const t0 = Math.floor(phy[0].ts / stepSec) * stepSec;
    const nT = Math.floor((phy[phy.length - 1].ts - t0) / stepSec) + 1;
    const N = data.carrier_count;
    const sum = Array.from({ length: nT }, () => null);
    const cnt = new Int32Array(nT);
    for (let r = 0; r < phy.length; r++) {
      const row = heat[r];
      if (!row) continue;
      const i = Math.floor((phy[r].ts - t0) / stepSec);
      if (!sum[i]) sum[i] = new Float32Array(N);
      for (let c = 0; c < N; c++) sum[i][c] += row[c] || 0;
      cnt[i]++;
    }
    for (let i = 0; i < nT; i++) if (sum[i]) for (let c = 0; c < N; c++) sum[i][c] /= cnt[i];
    const T = Array.from({ length: nT }, (_, i) => t0 + i * stepSec);
    return { T, rows: sum };
  }

  // ---------- 2. sub-bands of valid carriers ----------
  function buildGroups(rows, N, g, opts) {
    const present = rows.filter(Boolean);
    const groups = [];
    let cur = [], excludedHam = 0, excludedDark = 0;
    const flush = () => { if (cur.length) groups.push(cur); cur = []; };
    for (let c = 0; c < N; c++) {
      const f = freqMHz(c, g);
      if (opts.hamBands.some(b => f >= b.lo && f <= b.hi)) { excludedHam++; flush(); continue; }
      if (median(present.map(r => r[c])) < opts.darkLevel) { excludedDark++; flush(); continue; }
      cur.push(c);
      if (cur.length >= opts.groupSize) flush();
    }
    flush();
    return { groups, excludedHam, excludedDark };
  }

  function quantile(arr, q) {
    const a = Float64Array.from(arr).sort();
    return a.length ? a[Math.min(a.length - 1, Math.floor(q * a.length))] : 0;
  }

  // ---------- 3. deviation matrices in noise units ----------
  // Noise σ per sub-band from successive differences (MAD of Δ / √2): robust
  // against level shifts and on/off states, which only add a few large Δ.
  // Dips are measured against the undisturbed level (85th percentile — devices
  // only ever lower the SNR), so a device that is on half the time is still a
  // clean dip. Spikes are measured against the median: they catch the off-times
  // of a noise source that runs most of the time.
  function deviations(S, nT, B, o) {
    const dip = new Float32Array(nT * B), spike = new Float32Array(nT * B);
    for (let b = 0; b < B; b++) {
      const col = [], diffs = [];
      let prev = NaN;
      for (let t = 0; t < nT; t++) {
        const v = S[t * B + b];
        if (isNaN(v)) { prev = NaN; continue; }
        col.push(v);
        if (!isNaN(prev)) diffs.push(Math.abs(v - prev));
        prev = v;
      }
      if (!col.length) continue;
      const sd = Math.max(1.4826 * median(diffs) / Math.SQRT2, o.noiseFloorDb);
      const clean = quantile(col, 0.85), mid = median(col);
      for (let t = 0; t < nT; t++) {
        const v = S[t * B + b];
        if (isNaN(v)) continue;
        dip[t * B + b] = Math.min(o.zClip, Math.max(0, (clean - v) / sd));
        spike[t * B + b] = Math.min(o.zClip, Math.max(0, (v - mid) / sd));
      }
    }
    return { dip, spike };
  }

  // ---------- 4. NMF (multiplicative updates, Frobenius loss) ----------
  // V: Float32Array nT×B (row-major), returns {W: nT×k, H: k×B, explained}.
  function nmf(V, nT, B, k, iterations, seed) {
    const rnd = mulberry32(seed);
    const W = new Float64Array(nT * k).map(() => rnd() + 0.1);
    const H = new Float64Array(k * B).map(() => rnd() + 0.1);
    const eps = 1e-9;
    const WtV = new Float64Array(k * B), WtW = new Float64Array(k * k);
    const VHt = new Float64Array(nT * k), HHt = new Float64Array(k * k);
    for (let it = 0; it < iterations; it++) {
      // H ← H ⊙ (WᵀV) / (WᵀW H)
      WtV.fill(0); WtW.fill(0);
      for (let t = 0; t < nT; t++) {
        for (let i = 0; i < k; i++) {
          const w = W[t * k + i];
          if (!w) continue;
          for (let b = 0; b < B; b++) WtV[i * B + b] += w * V[t * B + b];
          for (let j = 0; j < k; j++) WtW[i * k + j] += w * W[t * k + j];
        }
      }
      for (let i = 0; i < k; i++) for (let b = 0; b < B; b++) {
        let den = 0;
        for (let j = 0; j < k; j++) den += WtW[i * k + j] * H[j * B + b];
        H[i * B + b] *= WtV[i * B + b] / (den + eps);
      }
      // keep fingerprints at unit peak (rescale W accordingly): makes W
      // directly readable in σ units and avoids drift between the factors
      for (let i = 0; i < k; i++) {
        let mx = 0;
        for (let b = 0; b < B; b++) mx = Math.max(mx, H[i * B + b]);
        if (!mx) continue;
        for (let b = 0; b < B; b++) H[i * B + b] /= mx;
        for (let t = 0; t < nT; t++) W[t * k + i] *= mx;
      }
      // W ← W ⊙ (V Hᵀ) / (W H Hᵀ)
      HHt.fill(0);
      for (let i = 0; i < k; i++) for (let j = 0; j < k; j++) {
        let s = 0;
        for (let b = 0; b < B; b++) s += H[i * B + b] * H[j * B + b];
        HHt[i * k + j] = s;
      }
      for (let t = 0; t < nT; t++) {
        for (let i = 0; i < k; i++) {
          let num = 0;
          for (let b = 0; b < B; b++) num += V[t * B + b] * H[i * B + b];
          VHt[t * k + i] = num;
        }
        for (let i = 0; i < k; i++) {
          let den = 0;
          for (let j = 0; j < k; j++) den += W[t * k + j] * HHt[j * k + i];
          W[t * k + i] *= VHt[t * k + i] / (den + eps);
        }
      }
    }
    let tot = 0, res = 0;
    for (let t = 0; t < nT; t++) for (let b = 0; b < B; b++) {
      let r = 0;
      for (let i = 0; i < k; i++) r += W[t * k + i] * H[i * B + b];
      const v = V[t * B + b];
      tot += v * v; res += (v - r) * (v - r);
    }
    return { W, H, k, explained: tot ? 1 - res / tot : 1, total: tot };
  }

  function residualOf(V, f, nT, B) {
    const R = new Float32Array(nT * B);
    for (let t = 0; t < nT; t++) for (let b = 0; b < B; b++) {
      let r = 0;
      for (let i = 0; i < f.k; i++) r += f.W[t * f.k + i] * f.H[i * B + b];
      R[t * B + b] = V[t * B + b] - r;
    }
    return R;
  }

  function factorize(V, nT, B, opts) {
    let best = null;
    for (let k = 1; k <= Math.min(opts.maxK, B, nT); k++) {
      best = nmf(V, nT, B, k, opts.iterations, opts.seed);
      if (best.explained >= opts.explainTarget) break;
    }
    return best;
  }

  // ---------- 5. temporal analysis of one activation series ----------
  // valid[t] === false marks data gaps; they are left out instead of being
  // treated as "device off".
  function autocorr(w, lag, valid = null) {
    if (lag <= 0 || lag >= w.length / 2) return null;
    const ok = t => !valid || valid[t];
    let m = 0, n = 0;
    for (let i = 0; i < w.length; i++) if (ok(i)) { m += w[i]; n++; }
    if (!n) return null;
    m /= n;
    let num = 0, den = 0, pairs = 0;
    for (let i = 0; i < w.length; i++) {
      if (!ok(i)) continue;
      const a = w[i] - m;
      den += a * a;
      if (i + lag < w.length && ok(i + lag)) { num += a * (w[i + lag] - m); pairs++; }
    }
    // Rescale to the pair count a gap-free series would have, so gaps do not
    // bias the value down and gap-free results stay identical.
    if (pairs) num *= Math.max(0, n - lag) / pairs;
    return den ? num / den : 0;
  }

  // Analysis steps that divide a day exactly, so "lag = 24 h" is an integer
  // number of steps and daily patterns line up.
  const DAY_STEPS = [900, 1200, 1800, 2400, 2700, 3600, 4800, 5400, 7200, 10800, 14400, 21600, 43200, 86400];
  function dayAlignedStep(minSec) {
    return DAY_STEPS.find(s => s >= minSec) || 86400;
  }

  // Strongest local maximum of the autocorrelation between 2 steps and maxSec:
  // the cycle length of a compressor, pump or thermostat.
  function shortPeriod(w, stepSec, maxSec, valid = null) {
    const maxLag = Math.min(Math.floor(maxSec / stepSec) + 1, Math.floor(w.length / 2) - 1);
    const acf = [];
    for (let L = 0; L <= maxLag + 1; L++) acf.push(autocorr(w, L, valid) ?? 0);
    let best = null;
    for (let L = 2; L <= maxLag; L++) {
      if (acf[L] > acf[L - 1] && acf[L] >= acf[L + 1] && (!best || acf[L] > best.acf)) {
        best = { periodMin: L * stepSec / 60, acf: acf[L] };
      }
    }
    return best;
  }

  // On/off split of a bimodal series (1-D 2-means, equivalent in spirit to
  // Otsu's method). Works for any duty cycle, unlike median + σ.
  function twoClassThreshold(w) {
    let lo = Infinity, hi = -Infinity;
    for (const v of w) { if (v < lo) lo = v; if (v > hi) hi = v; }
    let thr = (lo + hi) / 2;
    for (let it = 0; it < 20; it++) {
      let s0 = 0, n0 = 0, s1 = 0, n1 = 0;
      for (const v of w) { if (v > thr) { s1 += v; n1++; } else { s0 += v; n0++; } }
      if (!n0 || !n1) break;
      const next = (s0 / n0 + s1 / n1) / 2;
      if (Math.abs(next - thr) < 1e-6) break;
      thr = next;
    }
    return thr;
  }

  function pearson(a, b) {
    const [ma, sa] = meanStd(a), [mb, sb] = meanStd(b);
    if (!sa || !sb) return 0;
    let s = 0;
    for (let i = 0; i < a.length; i++) s += (a[i] - ma) * (b[i] - mb);
    return s / (a.length * sa * sb);
  }

  function runsOf(on, T, stepSec) {
    const runs = [];
    for (let i = 0; i < on.length; i++) {
      if (!on[i]) continue;
      let j = i;
      // bridge single-step gaps so one flicker does not split a run
      while (j + 1 < on.length && (on[j + 1] || (j + 2 < on.length && on[j + 2]))) j++;
      runs.push({ t0: T[i], t1: T[j] + stepSec });
      i = j;
    }
    return runs;
  }

  // Contiguous (circular) hour window where the on-profile is ≥ half its peak.
  function peakWindow(profile) {
    const mx = Math.max(...profile);
    if (mx <= 0) return null;
    const hot = profile.map(v => v >= 0.5 * mx);
    if (hot.every(Boolean)) return { start: 0, end: 24, hours: 24 };
    let peak = profile.indexOf(mx), s = peak, e = peak;
    while (hot[(s + 23) % 24] && s - 1 > peak - 24) s--;
    while (hot[(e + 1) % 24] && e + 1 < peak + 24) e++;
    return { start: (s + 24) % 24, end: (e + 1) % 24, hours: e - s + 1 };
  }

  function classify(c, minPeriodAcf = DEFAULTS.minPeriodAcf) {
    if (c.duty >= 0.6) return "dauer";
    // Checked before "daily": a cycle that divides 24 h also correlates at 24 h.
    if (c.period && c.period.acf >= minPeriodAcf && c.runsPerDay >= 4) return "taktend";
    if (c.acf24 != null && c.acf24 >= 0.35) return "taeglich";
    return "sporadisch";
  }

  // Human-readable guess. Deliberately phrased as an example, not a claim.
  function describe(c) {
    const w = c.window;
    const bw = c.freqHiMHz - c.freqLoMHz;
    const spectral = bw >= 15 ? "breitbandig" : bw <= 3 ? "schmalbandig" : "";
    let text;
    if (c.polarity === "spike") {
      text = c.kind === "taeglich"
        ? "Sonst laufender Störer pausiert täglich"
        : "Sonst laufender Störer pausiert zeitweise";
    } else if (c.kind === "dauer") {
      text = "Dauerstörer (z. B. Schaltnetzteil, Router)";
    } else if (c.kind === "taktend") {
      text = "Taktendes Gerät (z. B. Kühlschrank, Pumpe)";
    } else if (c.kind === "taeglich" && w) {
      if (w.start >= 21 || w.start <= 2) text = "Nachts aktiv (z. B. Ladegerät, Nachtspeicher)";
      else if (w.start >= 4 && w.start <= 9 && w.hours <= 5) text = "Morgengerät (z. B. Kaffeemaschine, Boiler)";
      else if (w.start >= 5 && w.start <= 12 && w.hours >= 8) text = "Tagsüber per Timer (z. B. Aquarium-/Pflanzenlicht)";
      else if (w.start >= 15 && w.start <= 21) text = "Abendgerät (z. B. TV, Beleuchtung)";
      else text = "Täglich zur gleichen Zeit";
    } else {
      text = "Unregelmäßig (z. B. Waschmaschine, Werkzeug)";
    }
    return spectral ? `${text} · ${spectral}` : text;
  }

  function analyseComponent(W, H, k, i, ctx) {
    const { groups, B, nT, total } = ctx;
    let hMax = 0;
    for (let b = 0; b < B; b++) hMax = Math.max(hMax, H[i * B + b]);
    if (!hMax) return null;
    const w = new Float64Array(nT);
    let wEnergy = 0;
    for (let t = 0; t < nT; t++) { w[t] = W[t * k + i] * hMax; wEnergy += w[t] * w[t]; }
    let hEnergy = 0;
    const bands = [];
    for (let b = 0; b < B; b++) {
      const h = H[i * B + b] / hMax;
      hEnergy += h * h;
      if (h >= 0.5) bands.push(b);
    }
    const share = total ? (wEnergy * hEnergy) / total : 0;
    return analyseActivation(w, groups[bands[0]][0], groups[bands[bands.length - 1]].slice(-1)[0],
      bands.length, share, ctx);
  }

  // Temporal analysis + classification of one activation series w (σ units)
  // that belongs to carriers carrierLo..carrierHi.
  function analyseActivation(w, carrierLo, carrierHi, bandCount, share, ctx) {
    const { T, stepSec, g, nT, polarity, valid } = ctx;
    const thr = Math.max(ctx.minOnLevel * 0.66, twoClassThreshold(w));
    const on = Array.from(w, (v, t) => valid[t] && v > thr);
    const nValid = Math.max(1, valid.filter(Boolean).length);
    const onVals = w.filter((_, t) => on[t]);
    // Significance gate: NMF happily fits pure noise; a real device lifts the
    // deviation of its fingerprint far above the per-band noise σ.
    const onLevel = onVals.length ? median(onVals) : 0;
    if (onLevel < ctx.minOnLevel) return null;
    const runs = runsOf(on, T, stepSec);
    const days = (T[nT - 1] + stepSec - T[0]) / 86400;
    const durs = runs.map(r => (r.t1 - r.t0) / 60);
    const profileOn = new Float64Array(24), profileN = new Float64Array(24);
    for (let t = 0; t < nT; t++) {
      if (!valid[t]) continue;
      const h = new Date(T[t] * 1000).getHours();
      profileN[h]++;
      if (on[t]) profileOn[h]++;
    }
    const profile = Array.from(profileOn, (v, h) => (profileN[h] ? v / profileN[h] : 0));
    const comp = {
      polarity, share,
      carrierLo, carrierHi,
      freqLoMHz: freqMHz(carrierLo, g), freqHiMHz: freqMHz(carrierHi, g),
      bandCount,
      duty: on.filter(Boolean).length / nValid,
      runs, runsPerDay: runs.length / Math.max(days, 1e-9),
      medianRunMin: durs.length ? median(durs) : 0,
      acf24: autocorr(w, 86400 / stepSec, valid),
      acf7d: autocorr(w, 7 * 86400 / stepSec, valid),
      period: shortPeriod(w, stepSec, 6 * 3600, valid),
      onLevel,
      profile, window: peakWindow(profile),
      days,
      activation: w,
    };
    comp.kind = classify(comp, ctx.minPeriodAcf);
    // Confidence = how well the pattern repeats + how far it stands out of the
    // noise + how much of the total deviation it explains.
    const repeat = comp.kind === "taeglich" ? comp.acf24
      : comp.kind === "dauer" ? comp.duty
      : comp.kind === "taktend" ? comp.period.acf
      : 0.3;
    const strength = Math.min(1, (onLevel - ctx.minOnLevel + 1) / 4);
    comp.confidence = Math.max(0, Math.min(1, 0.5 * repeat + 0.3 * strength + 0.2 * Math.min(1, share * 5)));
    comp.label = describe(comp);
    comp._onThreshold = thr;
    return comp;
  }

  // Second detector: sub-bands whose NMF residual still repeats every 24 h.
  // NMF ranks components by energy, so a weak narrow device (or one on a
  // jumpy band with large σ) is absorbed or ignored; what the factorisation
  // leaves unexplained is scanned band by band with the 24-h autocorrelation.
  function dailyBandScan(residual, found, c) {
    const { T, stepSec, groups, g, B, nT, o, valid } = c;
    const lag = 86400 / stepSec;
    if (lag >= nT / 2) return [];
    const series = (polarity, b, e) => {
      const w = new Float64Array(nT);
      for (let t = 0; t < nT; t++) {
        let s = 0;
        for (let bb = b; bb <= e; bb++) s += residual[polarity][t * B + bb];
        w[t] = Math.max(0, s / (e - b + 1));
      }
      return w;
    };
    const bestOf = (b, e) => {
      let best = null;
      for (const polarity of ["dip", "spike"]) {
        const w = series(polarity, b, e);
        const acf = autocorr(w, lag, valid) ?? 0;
        if (!best || acf > best.acf) best = { polarity, w, acf };
      }
      return best;
    };
    const hot = [];
    for (let b = 0; b < B; b++) hot.push(bestOf(b, b).acf >= o.bandScanAcf);
    const out = [];
    for (let b = 0; b < B; b++) {
      if (!hot[b]) continue;
      let e = b;
      while (e + 1 < B && hot[e + 1] && groups[e + 1][0] - groups[e].slice(-1)[0] <= o.groupSize) e++;
      const best = bestOf(b, e);
      const lo = groups[b][0], hi = groups[e].slice(-1)[0];
      const dup = found.some(d => d.polarity === best.polarity && d.carrierLo <= hi && d.carrierHi >= lo &&
        pearson(d.activation, best.w) > 0.5);
      if (!dup) {
        const comp = analyseActivation(best.w, lo, hi, e - b + 1, 0,
          { T, stepSec, g, nT, valid, polarity: best.polarity, minOnLevel: 0, minPeriodAcf: o.minPeriodAcf });
        if (comp && comp.runs.length && comp.kind === "taeglich") { comp.source = "bandscan"; out.push(comp); }
      }
      b = e;
    }
    return out;
  }

  // ---------- 7. context: sun position, weather, weekday ----------
  // Sunrise/sunset after the formulas of suncalc (Vladimir Agafonkin, BSD-2,
  // https://github.com/mourner/suncalc), which follow the NOAA/astronomy
  // approximations; accurate to a few minutes, plenty for "is it daylight".
  const RAD = Math.PI / 180, J1970 = 2440588, J2000 = 2451545, OBLIQUITY = RAD * 23.4397;
  const toDays = ts => ts / 86400 - 0.5 + J1970 - J2000;
  const fromJulian = j => (j + 0.5 - J1970) * 86400;
  const meanAnomaly = d => RAD * (357.5291 + 0.98560028 * d);
  function eclipticLongitude(M) {
    const C = RAD * (1.9148 * Math.sin(M) + 0.02 * Math.sin(2 * M) + 0.0003 * Math.sin(3 * M));
    return M + C + RAD * 102.9372 + Math.PI;
  }

  /**
   * Sunrise and sunset (Unix seconds) for the day containing ts at lat/lon.
   * Returns {rise, set}; {polar: "day"|"night"} when the sun does not cross the horizon.
   */
  function sunTimes(ts, lat, lon) {
    const lw = RAD * -lon, phi = RAD * lat, J0 = 0.0009;
    const n = Math.round(toDays(ts) - J0 - lw / (2 * Math.PI));
    const ds = J0 + lw / (2 * Math.PI) + n;
    const M = meanAnomaly(ds), L = eclipticLongitude(M);
    const dec = Math.asin(Math.sin(L) * Math.sin(OBLIQUITY));
    const jNoon = J2000 + ds + 0.0053 * Math.sin(M) - 0.0069 * Math.sin(2 * L);
    const cosW = (Math.sin(-0.833 * RAD) - Math.sin(phi) * Math.sin(dec)) / (Math.cos(phi) * Math.cos(dec));
    if (cosW < -1) return { polar: "day" };
    if (cosW > 1) return { polar: "night" };
    const w = Math.acos(cosW);
    const a = J0 + (w + lw) / (2 * Math.PI) + n;
    const jSet = J2000 + a + 0.0053 * Math.sin(M) - 0.0069 * Math.sin(2 * L);
    return { rise: fromJulian(jNoon - (jSet - jNoon)), set: fromJulian(jSet) };
  }

  function isDaylight(ts, lat, lon, cache) {
    const key = Math.floor(ts / 86400);
    let s = cache.get(key);
    if (!s) { s = sunTimes(ts, lat, lon); cache.set(key, s); }
    if (s.polar) return s.polar === "day";
    return ts >= s.rise && ts < s.set;
  }

  // Hourly mean of an activation series, aligned with weather hours.
  function hourlyCorrelation(T, w, valid, stepSec, hourly, field) {
    if (!hourly || !hourly.length) return null;
    const byHour = new Map();
    for (let t = 0; t < T.length; t++) {
      if (!valid[t]) continue;
      const h = Math.floor(T[t] / 3600) * 3600;
      const e = byHour.get(h) || [0, 0];
      e[0] += w[t]; e[1]++;
      byHour.set(h, e);
    }
    const a = [], b = [];
    for (const row of hourly) {
      const e = byHour.get(row.ts), v = row[field];
      if (e && v != null) { a.push(e[0] / e[1]); b.push(v); }
    }
    return a.length >= 24 ? pearson(a, b) : null;
  }

  /**
   * Context features of one pattern. ctx = {lat, lon, hourly:[{ts,temp,rad}]};
   * every feature is null when its input is missing.
   */
  function contextFeatures(dev, T, valid, stepSec, ctx) {
    const w = dev.activation, out = { daylightFrac: null, sunsetOffsetMin: null,
      corrTemp: null, corrRad: null, weekdayDuty: null, weekendDuty: null };
    const thr = dev._onThreshold;
    const on = t => valid[t] && w[t] > thr;
    if (ctx && ctx.lat != null && ctx.lon != null) {
      const cache = new Map();
      let onN = 0, dayN = 0;
      for (let t = 0; t < T.length; t++) if (on(t)) { onN++; if (isDaylight(T[t] + stepSec / 2, ctx.lat, ctx.lon, cache)) dayN++; }
      out.daylightFrac = onN ? dayN / onN : null;
      const offs = [];
      for (const r of dev.runs) {
        const s = sunTimes(r.t0, ctx.lat, ctx.lon);
        if (s.set) offs.push((r.t0 - s.set) / 60);
      }
      // only meaningful near dusk: runs starting within ±3 h of sunset
      const near = offs.filter(o => Math.abs(o) <= 180);
      out.sunsetOffsetMin = near.length >= Math.max(2, dev.runs.length * 0.4) ? median(near) : null;
    }
    if (ctx && ctx.hourly) {
      out.corrTemp = hourlyCorrelation(T, w, valid, stepSec, ctx.hourly, "temp");
      out.corrRad = hourlyCorrelation(T, w, valid, stepSec, ctx.hourly, "rad");
    }
    let wdOn = 0, wdN = 0, weOn = 0, weN = 0;
    for (let t = 0; t < T.length; t++) {
      if (!valid[t]) continue;
      const day = new Date(T[t] * 1000).getDay(), weekend = day === 0 || day === 6;
      if (weekend) { weN++; if (on(t)) weOn++; } else { wdN++; if (on(t)) wdOn++; }
    }
    if (wdN >= 86400 / stepSec && weN >= 86400 / stepSec) {
      out.weekdayDuty = wdOn / wdN; out.weekendDuty = weOn / weN;
    }
    return out;
  }

  // Human-readable evidence for a card ("why this guess").
  function contextReasons(c) {
    const r = [];
    if (c.daylightFrac != null) {
      if (c.daylightFrac >= 0.75) r.push(`läuft bei Tageslicht (${Math.round(c.daylightFrac * 100)} %)`);
      else if (c.daylightFrac <= 0.25) r.push(`läuft im Dunkeln (${Math.round((1 - c.daylightFrac) * 100)} %)`);
    }
    if (c.sunsetOffsetMin != null && Math.abs(c.sunsetOffsetMin) <= 75)
      r.push(`startet bei Sonnenuntergang (${c.sunsetOffsetMin >= 0 ? "+" : "−"}${Math.round(Math.abs(c.sunsetOffsetMin))} min)`);
    if (c.corrRad != null && c.corrRad >= 0.45) r.push(`folgt der Sonneneinstrahlung (r = ${c.corrRad.toFixed(2)})`);
    if (c.corrTemp != null && c.corrTemp <= -0.3) r.push(`stärker bei Kälte (r = ${c.corrTemp.toFixed(2)})`);
    if (c.corrTemp != null && c.corrTemp >= 0.4) r.push(`stärker bei Wärme (r = ${c.corrTemp.toFixed(2)})`);
    if (c.weekdayDuty != null) {
      if (c.weekdayDuty >= 0.08 && c.weekendDuty < 0.35 * c.weekdayDuty) r.push("vor allem werktags");
      else if (c.weekendDuty >= 0.08 && c.weekdayDuty < 0.35 * c.weekendDuty) r.push("vor allem am Wochenende");
    }
    return r;
  }

  // ---------- 6. appliance candidates ----------
  // Fuzzy match of a pattern against typical appliance behaviour. The
  // memberships encode common timer/cycle habits (e.g. fridge compressors
  // cycle every ~30–90 min, PV inverters run in daylight, night-storage
  // heaters on off-peak tariff 22–06 h); they are plausibility hints, not an
  // identification — the spectrum alone cannot name an appliance.
  function trap(x, a, b, c, d) {
    if (x == null || isNaN(x)) return 0;
    if (x <= a || x >= d) return 0;
    if (x >= b && x <= c) return 1;
    return x < b ? (x - a) / (b - a) : (d - x) / (d - c);
  }
  // Same on the 24-h clock: hour ranges may wrap midnight (a > d allowed).
  function trapHour(h, a, b, c, d) {
    const rel = x => (x - a + 24) % 24;
    return trap(rel(h) + 1e-9, 0, rel(b), rel(c), rel(d) || 24);
  }

  // Context factor: x when the condition holds, y when it is known to be
  // false, 1 when the feature is unknown (no location / weather).
  const when = (known, cond, x, y = 1) => (known ? (cond ? x : y) : 1);
  const cold = f => when(f.corrTemp != null, f.corrTemp <= -0.3, 1.7, f.corrTemp >= 0.3 ? 0.5 : 1);
  const sunny = f => when(f.dayFrac != null, f.dayFrac >= 0.75, 1.6, f.dayFrac <= 0.4 ? 0.35 : 1);

  const APPLIANCES = [
    { id: "fridge", name: "Kühl-/Gefrierschrank",
      m: f => f.taktend * trap(f.periodMin, 15, 30, 90, 150) * trap(f.duty, 0.1, 0.25, 0.65, 0.85) },
    { id: "pump", name: "Heizungs-/Umwälzpumpe",
      m: f => Math.max(f.taktend * trap(f.periodMin, 60, 120, 360, 480), 0.5 * f.dauer) * (f.narrow ? 1 : 0.7) * cold(f) },
    { id: "heatpump", name: "Wärmepumpe / Klimagerät",
      m: f => Math.max(f.taktend * trap(f.periodMin, 40, 90, 300, 420), 0.4 * f.dauer) * (f.broad ? 1 : 0.5) * cold(f) },
    { id: "pv", name: "PV-Wechselrichter",
      m: f => Math.max(f.daily * trapHour(f.start, 5, 7, 10, 12) * trap(f.hours, 5, 7, 14, 16), f.corrRad >= 0.5 ? 0.6 : 0) *
        (f.broad ? 1 : 0.4) * when(f.corrRad != null, f.corrRad >= 0.5, 2.5, f.corrRad < 0.15 ? 0.3 : 1) *
        when(f.dayFrac != null, f.dayFrac < 0.6, 0.2) },
    { id: "aquarium", name: "Aquarium-Beleuchtung (Timer)",
      m: f => f.daily * trapHour(f.start, 5, 6, 12, 14) * trap(f.hours, 5, 8, 13, 15) * sunny(f) },
    { id: "grow", name: "Pflanzen-/Grow-Lampe",
      m: f => f.daily * trap(f.hours, 9, 11, 18, 20) * sunny(f) * when(f.corrRad != null, f.corrRad >= 0.5, 0.4) },
    { id: "tv", name: "TV / Unterhaltung",
      m: f => f.daily * trapHour(f.start, 15, 17, 21, 22) * trap(f.hours, 1, 2, 6, 8) *
        when(f.dayFrac != null, f.dayFrac <= 0.3, 1.2, f.dayFrac >= 0.7 ? 0.5 : 1) },
    { id: "light", name: "Raumbeleuchtung (LED/Dimmer)",
      m: f => f.daily * trapHour(f.start, 14, 16, 20, 21) * trap(f.hours, 2, 3, 8, 10) * (f.broad ? 1 : 0.6) *
        (f.sunset ? 2.2 : 1) * when(f.dayFrac != null, f.dayFrac >= 0.7, 0.25, f.dayFrac <= 0.3 ? 1.3 : 1) },
    { id: "night", name: "Nachtspeicher / Boiler (Nachtstrom)",
      m: f => f.daily * trapHour(f.start, 20, 21, 1, 3) * trap(f.hours, 3, 5, 9, 11) * cold(f) *
        when(f.dayFrac != null, f.dayFrac >= 0.6, 0.3) },
    { id: "coffee", name: "Kaffeemaschine / Wasserkocher",
      m: f => Math.max(f.daily, 0.5 * f.sporadic) * trapHour(f.start, 4, 5, 9, 10) * trap(f.hours, 0, 0.5, 2, 4) },
    { id: "office", name: "Homeoffice / PC-Arbeitsplatz",
      m: f => Math.max(f.daily, 0.5 * f.sporadic) * trapHour(f.start, 6, 7, 10, 13) * trap(f.hours, 3, 5, 10, 12) *
        when(f.weekdayDuty != null, f.weekdayOnly, 1.6, 0.2) },
    { id: "ac", name: "Klimaanlage / Ventilator",
      m: f => (f.corrTemp != null && f.corrTemp >= 0.4 ? 0.9 * f.corrTemp : 0) * (f.dauer ? 0.5 : 1) },
    { id: "charger", name: "Ladegerät / Schaltnetzteil",
      m: f => (f.narrow ? 1 : 0.3) * Math.max(f.sporadic * 0.7, f.daily * trapHour(f.start, 19, 21, 1, 3)) },
    { id: "ev", name: "E-Auto / Wallbox",
      m: f => (f.broad ? 1 : 0.3) * trap(f.medianRunMin, 120, 240, 600, 900) *
        Math.max(0.6 * f.sporadic, 0.5 * f.daily * trapHour(f.start, 16, 18, 23, 1)) },
    { id: "washer", name: "Wasch-/Spülmaschine, Trockner",
      m: f => f.sporadic * trap(f.medianRunMin, 30, 60, 180, 300) * (f.weekendOnly ? 1.2 : 1) },
    { id: "router", name: "Router / NAS / PC (Dauerbetrieb)",
      m: f => f.dauer * (f.narrow ? 1 : 0.7) },
    { id: "tool", name: "Staubsauger / Werkzeug / Föhn",
      m: f => f.sporadic * trap(f.medianRunMin, 0, 10, 40, 70) },
    { id: "timer", name: "Gerät mit Zeitschaltuhr",
      m: f => 0.3 * f.daily },
  ];
  const UNKNOWN_SCORE = 0.15;  // "none of the above" competes with every candidate

  /**
   * Rank plausible appliance types for one detected pattern.
   * @param {object} dev  device from detectDevicesV3
   * @returns {{id, name, p}[]}  up to 3 candidates, p = share of total score (incl. "unknown")
   */
  function suggestAppliances(dev) {
    const w = dev.window || { start: 0, hours: 24 };
    let kind = dev.kind, start = w.start, hours = w.hours;
    // A spike = a usually running source is OFF in this window, so the
    // appliance itself runs in the complementary window.
    if (dev.polarity === "spike" && kind === "taeglich") {
      start = w.end; hours = 24 - w.hours;
    } else if (dev.polarity === "spike") {
      kind = "dauer";
    }
    const bw = dev.freqHiMHz - dev.freqLoMHz;
    const c = dev.context || {};
    // For a spike the source runs when the pattern is OFF: invert its context.
    const inv = dev.polarity === "spike";
    const flip = v => (v == null ? null : inv ? -v : v);
    const f = {
      dayFrac: c.daylightFrac == null ? null : inv ? 1 - c.daylightFrac : c.daylightFrac,
      sunset: !inv && c.sunsetOffsetMin != null && Math.abs(c.sunsetOffsetMin) <= 75,
      corrRad: flip(c.corrRad), corrTemp: flip(c.corrTemp),
      weekdayDuty: c.weekdayDuty,
      weekdayOnly: c.weekdayDuty != null && c.weekdayDuty >= 0.08 && c.weekendDuty < 0.35 * c.weekdayDuty,
      weekendOnly: c.weekdayDuty != null && c.weekendDuty >= 0.08 && c.weekdayDuty < 0.35 * c.weekendDuty,
      daily: kind === "taeglich" ? 1 : 0, taktend: kind === "taktend" ? 1 : 0,
      dauer: kind === "dauer" ? 1 : 0, sporadic: kind === "sporadisch" ? 1 : 0,
      start, hours, duty: dev.duty, medianRunMin: dev.medianRunMin,
      periodMin: dev.period ? dev.period.periodMin : null,
      broad: bw >= 15, narrow: bw <= 3,
    };
    const scored = APPLIANCES.map(a => ({ id: a.id, name: a.name, s: a.m(f) })).filter(a => a.s > 0);
    const total = scored.reduce((t, a) => t + a.s, UNKNOWN_SCORE);
    return scored
      .map(a => ({ id: a.id, name: a.name, p: a.s / total }))
      .filter(a => a.p >= 0.05)
      .sort((a, b) => b.p - a.p)
      .slice(0, 3);
  }

  /**
   * Detect device patterns in an archive range.
   * @param {object} data  /api/range response (needs phy[].ts, rx_heat/tx_heat, carrier_count, granularity)
   * @param {object} opts  see DEFAULTS
   * @returns {{devices: object[], diag: object}|null}  null if there is too little data
   */
  function detectDevicesV3(data, opts = {}) {
    const o = Object.assign({}, DEFAULTS, opts);
    const heat = data && data[o.dir + "_heat"];
    if (!heat || !data.phy || data.phy.length < 8) return null;
    const N = data.carrier_count, g = data.granularity || 4;
    const stepSec = dayAlignedStep(Math.max(o.resampleSec, data.bucket_seconds || 0));
    const { T, rows } = resample(data, heat, stepSec);
    const nT = T.length;
    if (nT < 8) return null;
    const valid = rows.map(Boolean);
    const { groups, excludedHam, excludedDark } = buildGroups(rows, N, g, o);
    const B = groups.length;
    if (!B) return null;

    const S = new Float32Array(nT * B).fill(NaN);
    for (let t = 0; t < nT; t++) {
      const row = rows[t];
      if (!row) continue;
      for (let b = 0; b < B; b++) {
        let s = 0;
        for (const c of groups[b]) s += row[c];
        S[t * B + b] = s / groups[b].length;
      }
    }
    const dev = deviations(S, nT, B, o);
    let devices = [];
    const residual = {};
    const diag = { nT, stepSec, nBands: B, excludedHam, excludedDark, gaps: rows.filter(r => !r).length };
    for (const polarity of ["dip", "spike"]) {
      // Dips = SNR below normal → a device is ON and injects noise.
      // Spikes = SNR above normal → an otherwise-running noise source is OFF.
      const f = factorize(dev[polarity], nT, B, o);
      diag[polarity] = { k: f.k, explained: f.explained };
      residual[polarity] = residualOf(dev[polarity], f, nT, B);
      const ctx = { T, stepSec, groups, g, B, nT, valid, total: f.total, polarity,
                    minOnLevel: o.minOnLevel, minPeriodAcf: o.minPeriodAcf };
      for (let i = 0; i < f.k; i++) {
        const comp = analyseComponent(f.W, f.H, f.k, i, ctx);
        if (comp && comp.share >= o.minShare && comp.runs.length) devices.push(comp);
      }
    }
    // A device that is on part of the time can show up twice: as dips while
    // on and as spikes (relative to the median) while off. Same band +
    // anti-correlated activation → keep only the dip.
    const dips = devices.filter(d => d.polarity === "dip");
    devices = devices.filter(d => d.polarity === "dip" || !dips.some(p =>
      p.carrierLo <= d.carrierHi && p.carrierHi >= d.carrierLo && pearson(p.activation, d.activation) < -0.5));
    devices.push(...dailyBandScan(residual, devices, { T, stepSec, groups, g, B, nT, o, valid }));
    for (const d of devices) {
      d.context = contextFeatures(d, T, valid, stepSec, o.context);
      d.reasons = contextReasons(d.context);
      d.candidates = suggestAppliances(d);
      delete d.activation; delete d._onThreshold;
    }
    diag.context = o.context ? { location: o.context.lat != null, weather: !!(o.context.hourly && o.context.hourly.length) } : null;
    devices.sort((a, b) => b.confidence - a.confidence);
    return { devices, diag };
  }

  const api = { detectDevicesV3, suggestAppliances, contextFeatures, contextReasons, sunTimes, APPLIANCES, nmf, autocorr, peakWindow, classify, DEFAULTS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.PlcDetect = api;
})(typeof window !== "undefined" ? window : globalThis);
