import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = readFileSync(new URL("../src/lib/stable-keys.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { stableEntries } = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);

test("stable entries keep identity across reordering and insertions", () => {
  const first = stableEntries(["alpha", "beta", "gamma"], (value) => value);
  const reordered = stableEntries(["gamma", "alpha", "beta"], (value) => value);
  const keyOf = (entries, value) => entries.find((entry) => entry.item === value).key;
  for (const value of ["alpha", "beta", "gamma"]) {
    assert.equal(keyOf(first, value), keyOf(reordered, value));
  }
});

test("duplicate values receive distinct, deterministic keys", () => {
  const entries = stableEntries(["same", "same", "other", "same"], (value) => value);
  assert.deepEqual(entries.map((entry) => entry.key), ["same#0", "same#1", "other#0", "same#2"]);
  assert.deepEqual(stableEntries(["same", "same"], (value) => value), entries.slice(0, 2));
  assert.equal(new Set(entries.map((entry) => entry.key)).size, entries.length);
});

test("the item itself is preserved unchanged", () => {
  const object = { id: 7, name: "fixture" };
  assert.equal(stableEntries([object], (item) => String(item.id))[0].item, object);
});
