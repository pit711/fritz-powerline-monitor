// Run: node --test tests/
// Synthetic week: noisy baseline plus known devices; V3 must find them.
"use strict";
process.env.TZ = "UTC";
const test = require("node:test");
const assert = require("node:assert");
const { detectDevicesV3, suggestAppliances, sunTimes, nmf, peakWindow } = require("../detect.js");

const N = 200, G = 4, STEP = 900;
const freq = c => (c * G + 74) / 40.96;

function makeWeek({ days = 7, devices = [], seed = 7 }) {
  let s = seed;
  const rnd = () => ((s = (s * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff);
  const t0 = Date.UTC(2026, 10, 2) / 1000;
  const phy = [], rx_heat = [];
  for (let t = t0; t < t0 + days * 86400; t += STEP) {
    const hour = new Date(t * 1000).getUTCHours();
    const row = new Array(N);
    for (let c = 0; c < N; c++) row[c] = c < 20 ? 0 : 10 + (rnd() - 0.5) * 1.5;
    for (const d of devices) {
      if (d.on(hour, t)) for (let c = d.lo; c <= d.hi; c++) row[c] -= d.depth;
    }
    phy.push({ ts: t });
    rx_heat.push(row);
  }
  return { phy, rx_heat, tx_heat: rx_heat, carrier_count: N, granularity: G, bucket_seconds: STEP };
}

const overlaps = (d, lo, hi) => d.carrierLo <= hi && d.carrierHi >= lo;

test("finds a daily timer device with the right band and hours", () => {
  const data = makeWeek({ devices: [{ lo: 60, hi: 90, depth: 4, on: h => h >= 8 && h < 18 }] });
  const res = detectDevicesV3(data);
  const hit = res.devices.find(d => d.polarity === "dip" && overlaps(d, 60, 90));
  assert.ok(hit, "device not found");
  assert.strictEqual(hit.kind, "taeglich");
  assert.ok(hit.acf24 > 0.6, `acf24 ${hit.acf24}`);
  assert.ok(Math.abs(hit.window.start - 8) <= 1 && Math.abs(hit.window.end - 18) <= 1,
    JSON.stringify(hit.window));
  assert.ok(hit.carrierLo >= 55 && hit.carrierHi <= 95, `${hit.carrierLo}-${hit.carrierHi}`);
  assert.ok(hit.confidence >= 0.5);
});

test("separates two devices with different bands and schedules", () => {
  const data = makeWeek({
    devices: [
      { lo: 40, hi: 60, depth: 4, on: h => h >= 19 && h < 23 },            // evening
      { lo: 140, hi: 170, depth: 4, on: (h, t) => Math.floor(t / 2700) % 2 === 0 }, // 45-min cycling
    ],
  });
  const res = detectDevicesV3(data);
  const evening = res.devices.find(d => d.polarity === "dip" && overlaps(d, 40, 60));
  const cycling = res.devices.find(d => d.polarity === "dip" && overlaps(d, 140, 170));
  assert.ok(evening && cycling, "both devices expected");
  assert.ok(!overlaps(evening, 140, 170), "evening device leaked into the other band");
  assert.strictEqual(evening.kind, "taeglich");
  assert.strictEqual(cycling.kind, "taktend");
});

test("pure noise yields no confident device", () => {
  const res = detectDevicesV3(makeWeek({}));
  assert.ok(res.devices.every(d => d.confidence < 0.4),
    JSON.stringify(res.devices.map(d => [d.kind, d.confidence])));
});

test("ham bands and dark carriers are never reported", () => {
  const lo = 60, hi = 90;
  const data = makeWeek({ devices: [{ lo, hi, depth: 4, on: h => h >= 8 && h < 18 }] });
  const res = detectDevicesV3(data, { hamBands: [{ lo: freq(lo) - 0.01, hi: freq(hi) + 0.01 }] });
  assert.ok(!res.devices.some(d => overlaps(d, lo, hi) && d.confidence >= 0.4));
  assert.ok(!res.devices.some(d => d.carrierLo < 20));
  assert.ok(res.diag.excludedDark >= 20);
});

test("band scan finds a narrow daily device next to a dominant broadband one", () => {
  const data = makeWeek({
    devices: [
      { lo: 20, hi: 199, depth: 5, on: h => h >= 18 && h < 23 },   // dominant broadband evening load
      { lo: 100, hi: 107, depth: 1.5, on: h => h >= 14 && h < 17 }, // weak narrow afternoon timer
    ],
  });
  // make the narrow band jumpy so its noise σ is large (as on real data)
  let s = 3;
  data.rx_heat.forEach(row => { for (let c = 100; c <= 107; c++) row[c] += ((s = (s * 69069 + 1) % 4096) / 4096 - 0.5) * 3; });
  const res = detectDevicesV3(data);
  const hit = res.devices.find(d => d.kind === "taeglich" && overlaps(d, 100, 107) && d.carrierHi - d.carrierLo < 30);
  assert.ok(hit, JSON.stringify(res.devices.map(d => [d.kind, d.carrierLo, d.carrierHi])));
  assert.ok(Math.abs(hit.window.start - 14) <= 1, JSON.stringify(hit.window));
});

test("data gaps do not count as device off", () => {
  const data = makeWeek({ devices: [{ lo: 60, hi: 90, depth: 4, on: h => h >= 8 && h < 18 }] });
  const perDay = 86400 / STEP;
  for (let r = 2 * perDay; r < 4 * perDay; r++) data.rx_heat[r] = null; // 2 days offline
  const hit = detectDevicesV3(data).devices.find(d => d.polarity === "dip" && overlaps(d, 60, 90));
  assert.ok(hit && hit.kind === "taeglich", JSON.stringify(hit && [hit.kind, hit.acf24]));
  assert.ok(hit.acf24 > 0.6, `acf24 ${hit.acf24}`);
  assert.ok(Math.abs(hit.duty - 10 / 24) < 0.08, `duty ${hit.duty}`);
});

test("bucket sizes that do not divide a day are aligned to one that does", () => {
  const data = makeWeek({ devices: [{ lo: 60, hi: 90, depth: 4, on: h => h >= 8 && h < 18 }] });
  data.bucket_seconds = 1008;
  const res = detectDevicesV3(data);
  assert.strictEqual(86400 % res.diag.stepSec, 0, `step ${res.diag.stepSec}`);
});

test("nmf reconstructs an exact rank-2 matrix", () => {
  const nT = 30, B = 10, V = new Float32Array(nT * B);
  for (let t = 0; t < nT; t++) for (let b = 0; b < B; b++) {
    V[t * B + b] = (t % 3 === 0 ? 1 : 0) * (b < 5 ? 2 : 0) + (t % 2) * (b >= 5 ? 1 : 0);
  }
  assert.ok(nmf(V, nT, B, 2, 500, 1).explained > 0.99);
});

test("peakWindow handles windows across midnight", () => {
  const p = new Array(24).fill(0);
  [22, 23, 0, 1].forEach(h => (p[h] = 1));
  assert.deepStrictEqual(peakWindow(p), { start: 22, end: 2, hours: 4 });
});

const dev = o => Object.assign({ polarity: "dip", kind: "sporadisch", duty: 0.2, medianRunMin: 60, period: null,
  freqLoMHz: 10, freqHiMHz: 20, window: { start: 0, end: 24, hours: 24 } }, o);

test("appliance candidates follow the time pattern", () => {
  const top = d => suggestAppliances(dev(d))[0].id;
  assert.strictEqual(top({ kind: "taktend", duty: 0.4, period: { periodMin: 50, acf: 0.6 }, freqHiMHz: 12 }), "fridge");
  assert.strictEqual(top({ kind: "taeglich", window: { start: 18, end: 22, hours: 4 } }), "tv");
  assert.strictEqual(top({ kind: "taeglich", window: { start: 22, end: 5, hours: 7 } }), "night");
  assert.strictEqual(top({ kind: "dauer", duty: 0.9, freqHiMHz: 11 }), "router");
  // spike = source pauses at night → runs in daylight, broadband → PV inverter
  assert.strictEqual(top({ polarity: "spike", kind: "taeglich", freqLoMHz: 5, freqHiMHz: 40,
    window: { start: 19, end: 7, hours: 12 } }), "pv");
});

test("candidate shares never exceed 100 % and leave room for unknown", () => {
  const c = suggestAppliances(dev({ kind: "taeglich", window: { start: 8, end: 18, hours: 10 } }));
  const sum = c.reduce((t, x) => t + x.p, 0);
  assert.ok(c.length >= 1 && sum < 1, String(sum));
});

test("sun times match published values within a few minutes", () => {
  // Munich 2026-06-21: sunrise 05:12, sunset 21:17 CEST (timeanddate.com) = 03:12 / 19:17 UTC
  const s = sunTimes(Date.UTC(2026, 5, 21, 12) / 1000, 48.14, 11.58);
  const utcMin = ts => new Date(ts * 1000).getUTCHours() * 60 + new Date(ts * 1000).getUTCMinutes();
  assert.ok(Math.abs(utcMin(s.rise) - (3 * 60 + 12)) <= 5, String(utcMin(s.rise)));
  assert.ok(Math.abs(utcMin(s.set) - (19 * 60 + 17)) <= 5, String(utcMin(s.set)));
  assert.deepStrictEqual(sunTimes(Date.UTC(2026, 5, 21, 12) / 1000, 78, 15), { polar: "day" });
});

test("context: daylight lamp → aquarium/grow, dusk lamp → room lighting", () => {
  const ctx = { lat: 48.14, lon: 11.58, hourly: null };   // UTC test clock; Munich November ≈ 06:20–15:30 UTC daylight
  const dayLamp = makeWeek({ devices: [{ lo: 60, hi: 90, depth: 4, on: h => h >= 8 && h < 14 }] });
  const d1 = detectDevicesV3(dayLamp, { context: ctx }).devices.find(d => overlaps(d, 60, 90));
  assert.ok(d1.context.daylightFrac > 0.9, String(d1.context.daylightFrac));
  assert.ok(["aquarium", "grow"].includes(d1.candidates[0].id), JSON.stringify(d1.candidates));
  assert.ok(d1.reasons.some(r => r.startsWith("läuft bei Tageslicht")));

  const duskLamp = makeWeek({ devices: [{ lo: 60, hi: 90, depth: 4, on: h => h >= 15 && h < 21 }] });
  const d2 = detectDevicesV3(duskLamp, { context: ctx }).devices.find(d => overlaps(d, 60, 90));
  assert.ok(d2.context.daylightFrac < 0.3, String(d2.context.daylightFrac));
  assert.strictEqual(d2.candidates[0].id, "light", JSON.stringify(d2.candidates));
});

test("context: activity that follows radiation → PV inverter, that follows cold → heating", () => {
  const rad = h => Math.max(0, Math.sin(Math.PI * (h - 6) / 10)) * 500;       // daylight bell 06–16 UTC
  const temp = (h, day) => (day % 2 ? -5 : 8) + 3 * Math.sin(Math.PI * h / 24); // cold and mild days alternate
  const t0 = Date.UTC(2026, 10, 2) / 1000;
  const hourly = [];
  for (let t = t0; t < t0 + 7 * 86400; t += 3600) {
    const h = new Date(t * 1000).getUTCHours(), day = Math.floor((t - t0) / 86400);
    hourly.push({ ts: t, rad: rad(h), temp: temp(h, day) });
  }
  const pv = makeWeek({ devices: [{ lo: 30, hi: 190, depth: 4, on: h => rad(h) > 150 }] });
  const d = detectDevicesV3(pv, { context: { lat: 48.14, lon: 11.58, hourly } }).devices
    .find(x => overlaps(x, 30, 190) && x.polarity === "dip");
  assert.ok(d.context.corrRad > 0.6, String(d.context.corrRad));
  assert.strictEqual(d.candidates[0].id, "pv", JSON.stringify(d.candidates));

  const heat = makeWeek({ devices: [{ lo: 60, hi: 90, depth: 4,
    on: (h, t) => Math.floor((t - t0) / 86400) % 2 === 1 && Math.floor(t / 2700) % 2 === 0 }] });
  const e = detectDevicesV3(heat, { context: { lat: 48.14, lon: 11.58, hourly } }).devices.find(x => overlaps(x, 60, 90));
  assert.ok(e.context.corrTemp < -0.3, String(e.context.corrTemp));
  assert.ok(e.reasons.some(r => r.startsWith("stärker bei Kälte")));
});

test("without context everything still works and features are null", () => {
  const d = detectDevicesV3(makeWeek({ devices: [{ lo: 60, hi: 90, depth: 4, on: h => h >= 8 && h < 18 }] }))
    .devices.find(x => overlaps(x, 60, 90));
  assert.strictEqual(d.context.daylightFrac, null);
  assert.strictEqual(d.context.corrRad, null);
  assert.ok(d.candidates.length >= 1);
});
