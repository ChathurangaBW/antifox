#!/usr/bin/env node
// Verify: Sweep src All t("key")/t('key') Quote, reconcile against every locale.
// Reporting:① Code quotes but JSON Missing keys (original will be shown) key,To be completed);② Locale key/placeholder drift;③ Residual Chinese hard-coded files.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";

const SRC = new URL("../web/src/", import.meta.url).pathname;
const LOCALES = ["en-US", "zh-TW", "zh-CN"];
const localeData = Object.fromEntries(
  LOCALES.map((l) => [l, JSON.parse(readFileSync(join(SRC, `i18n/locales/${l}.json`), "utf8"))]),
);
const zhCN = localeData["zh-CN"];

function walk(dir, acc = []) {
  for (const e of readdirSync(dir)) {
    const p = join(dir, e);
    const s = statSync(p);
    if (s.isDirectory()) walk(p, acc);
    else if (/\.(tsx?|ts)$/.test(e)) acc.push(p);
  }
  return acc;
}

function hasKey(obj, dotted) {
  return dotted.split(".").reduce((o, k) => (o && typeof o === "object" ? o[k] : undefined), obj) !== undefined;
}

const files = walk(SRC);
const KEY_RE = /\bt\(\s*["'`]([a-zA-Z0-9_.]+)["'`]/g;
const missing = new Map(); // key -> [files]
let refCount = 0;

for (const f of files) {
  const src = readFileSync(f, "utf8");
  let m;
  while ((m = KEY_RE.exec(src))) {
    const key = m[1];
    if (!key.includes(".")) continue; // Skip non-named spatial keys (e. g. variables)
    refCount++;
    if (!hasKey(zhCN, key)) {
      const rel = f.replace(SRC, "");
      if (!missing.has(key)) missing.set(key, new Set());
      missing.get(key).add(rel);
    }
  }
}

console.log(`Scan ${files.length} Documentation,${refCount} Location t() Reference.`);
if (missing.size === 0) {
  console.log("✓ All t() Key in zh-CN.json It's all there.");
} else {
  console.log(`✗ ${missing.size} A key in zh-CN.json Missing:`);
  for (const [k, fs] of missing) console.log(`  ${k}  ← ${[...fs].join(", ")}`);
}

// Key and placeholder parity across every locale, with en-US as the reference.
function flatten(obj, prefix = "", acc = {}) {
  for (const [k, v] of Object.entries(obj)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === "object" && !Array.isArray(v)) flatten(v, key, acc);
    else acc[key] = v;
  }
  return acc;
}
const flat = Object.fromEntries(LOCALES.map((l) => [l, flatten(localeData[l])]));
const base = flat["en-US"];
const placeholders = (v) =>
  [...String(v).matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map((m) => m[1]).sort().join(",");
const drift = [];
for (const l of LOCALES) {
  for (const k of Object.keys(base)) if (!(k in flat[l])) drift.push(`${l}: missing key ${k}`);
  for (const k of Object.keys(flat[l])) if (!(k in base)) drift.push(`${l}: extra key ${k}`);
  for (const k of Object.keys(flat[l])) {
    if (!(k in base)) continue;
    if (placeholders(flat[l][k]) !== placeholders(base[k])) drift.push(`${l}: placeholder mismatch ${k}`);
  }
}
if (drift.length === 0) {
  console.log(`✓ ${LOCALES.join(", ")} have identical keys and placeholders.`);
} else {
  console.log(`✗ ${drift.length} locale drift item(s):`);
  for (const d of drift) console.log(`  ${d}`);
}

// Residual Chinese (excludes comment lines and locales Contents
const CJK = /[One.-Zenium]/;
const residual = [];
for (const f of files) {
  if (f.includes("/i18n/locales/") || f.includes("/lib/mock/")) continue;
  const lines = readFileSync(f, "utf8").split("\n");
  let n = 0;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("//") || trimmed.startsWith("*")) continue; // Comment
    if (CJK.test(line)) n++;
  }
  if (n > 0) residual.push([f.replace(SRC, ""), n]);
}
residual.sort((a, b) => b[1] - a[1]);
console.log(`\nResidues in Chinese (non-notes, non- mock/locale)Documentation ${residual.length} One:`);
for (const [f, n] of residual) console.log(`  ${String(n).padStart(4)}  ${f}`);

process.exit(missing.size === 0 && drift.length === 0 ? 0 : 1);
