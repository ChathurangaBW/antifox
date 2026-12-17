import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import ts from "typescript";

const source = readFileSync(new URL("../src/lib/search-snippet.ts", import.meta.url), "utf8");
const compiled = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext } }).outputText;
const { splitSearchSnippet } = await import(`data:text/javascript;base64,${Buffer.from(compiled).toString("base64")}`);

// Retain the previous parser as a reference contract, not as the implementation.
function previousParser(text) {
  const parts = [];
  let last = 0;
  const start = String.fromCharCode(1);
  const end = String.fromCharCode(2);
  const pattern = new RegExp(`${start}([^${end}]*)${end}`, "g");
  for (const match of text.matchAll(pattern)) {
    if (match.index > last) parts.push({ text: text.slice(last, match.index), highlighted: false });
    parts.push({ text: match[1], highlighted: true });
    last = match.index + match[0].length;
  }
  if (last < text.length) parts.push({ text: text.slice(last), highlighted: false });
  return parts;
}

test("search snippets retain plain text, empty/nested hits, Unicode and unmatched markers", () => {
  for (const text of [
    "", "plain", "\x01hit\x02", "a\x01hit\x02b", "\x01\x02",
    "\x01a\x01b\x02", "a\x01unclosed", "\x02unopened",
    "🙂\x01測試\x02", "<script>\x01<img onerror=alert(1)>\x02</script>",
    "\x01first\x02\x01second\x02", "line\n\x01hit\nline\x02",
  ]) {
    assert.deepEqual(splitSearchSnippet(text), previousParser(text), JSON.stringify(text));
  }
});

test("search snippet parser matches the previous contract on 10,000 generated inputs", () => {
  const alphabet = ["a", "b", "\x01", "\x02", "\n", "<", "🙂"];
  let seed = 12345;
  for (let n = 0; n < 10000; n++) {
    let text = "";
    for (let i = 0; i < n % 53; i++) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      text += alphabet[seed % alphabet.length];
    }
    assert.deepEqual(splitSearchSnippet(text), previousParser(text));
  }
});
