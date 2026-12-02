// Run: node --test tests/
// Smoke test: the dashboard's main script must start in both UI languages.
// (A self-reference in the LOCALE constant once killed the whole page in
// German browsers while English ones worked.)
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

const html = fs.readFileSync(path.join(__dirname, "..", "dashboard.html"), "utf8");
const main = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1])[0];
const langBlock = main.slice(main.indexOf("const UI_LANG"), main.indexOf("if (UI_LANG === \"en\")"));

for (const [navLang, expect] of [["de-DE", "de-DE"], ["en-US", "en-GB"]]) {
  test(`language block initialises for browser language ${navLang}`, () => {
    const env = {
      location: { search: "" },
      localStorage: { getItem: () => null, setItem: () => {} },
      navigator: { language: navLang },
    };
    const fn = new Function("location", "localStorage", "navigator",
      `${langBlock}; return { UI_LANG, LOCALE, tr: typeof tr };`);
    const r = fn(env.location, env.localStorage, env.navigator);
    assert.strictEqual(r.LOCALE, expect);
    assert.strictEqual(r.tr, "function");
  });
}

test("every visible German string used as a key is unique (no silent overrides)", () => {
  const keys = [...langBlock.matchAll(/^\s+"([^"]+)":/gm)].map(m => m[1]);
  const dup = keys.filter((k, i) => keys.indexOf(k) !== i);
  assert.deepStrictEqual(dup, []);
});

test("setupCanvas keeps the CSS height stable on scaled displays", () => {
  // regression: canvas.height = h*dpr rewrote the height attribute that the
  // next call read back, so every redraw grew the chart at dpr != 1
  const src = main.match(/function setupCanvas\(c\) \{[\s\S]*?\n\}/)[0];
  const setupCanvas = new Function("dpr", `${src}; return setupCanvas;`)(() => 1.5);
  const attrs = { height: "420" };
  const c = {
    clientWidth: 800, parentElement: { clientWidth: 800 }, dataset: {}, style: {},
    getAttribute: k => attrs[k], getContext: () => ({ setTransform() {} }),
    set height(v) { attrs.height = String(v); }, get height() { return +attrs.height; }, width: 0,
  };
  for (let i = 0; i < 5; i++) setupCanvas(c);
  assert.strictEqual(c.style.height, "420px");
  assert.strictEqual(c.height, 630);
});

test("analysis wait does not depend on requestAnimationFrame (never fires in hidden tabs)", () => {
  const line = main.match(/const nextFrame = .*/)[0];
  assert.ok(!line.includes("requestAnimationFrame"), line);
});
