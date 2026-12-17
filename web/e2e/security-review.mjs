// Browser E2E for the security review and settings surfaces.
// Requires a running web + API pair; run-security-review.sh provisions both.
import { chromium } from "playwright";

const base = process.env.ANTIFOX_WEB_URL ?? "http://127.0.0.1:13000";
const username = process.env.ANTIFOX_E2E_USER ?? "admin";
const password = process.env.ANTIFOX_E2E_PASSWORD;
if (!password) {
  console.error("ANTIFOX_E2E_PASSWORD is required");
  process.exit(2);
}

const failures = [];
const check = (condition, message) => {
  if (!condition) failures.push(message);
};

const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  page.on("pageerror", (error) => failures.push(`page error: ${error.message}`));

  await page.goto(`${base}/login`, { waitUntil: "domcontentloaded" });
  await page.fill("#username", username);
  await page.fill("#password", password);
  await page.click('button[type="submit"]');
  await page.waitForURL("**/function/tasks", { timeout: 30000 });

  await page.goto(`${base}/system/settings`, { waitUntil: "domcontentloaded" });
  for (const id of ["feed-sources", "policy-bundles", "security-timeline"]) {
    await page.locator(`[data-testid="${id}"]`).waitFor({ timeout: 30000 });
  }

  await page.goto(`${base}/system/security-review`, { waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="security-review"]').waitFor({ timeout: 30000 });
  await page.fill('[data-testid="evidence-input"]', "host,severity,message\nnode-a,high,browser fixture\n");
  await page.click('[data-testid="parse-evidence"]');
  const records = page.locator('[data-testid="evidence-records"]');
  await records.waitFor({ timeout: 15000 });
  const text = await records.innerText();
  check(text.includes("csv"), `missing csv format in: ${text}`);
  check(text.includes("node-a"), `missing parsed host in: ${text}`);
  check(text.includes("browser fixture"), `missing parsed message in: ${text}`);

  await page.fill('[data-testid="rule-input"]', 'alert tcp any any -> any 80 (msg:"Browser rule"; sid:3000001;)');
  await page.click('[data-testid="parse-rule"]');
  const ruleRecords = page.locator('[data-testid="rule-records"]');
  await ruleRecords.waitFor({ timeout: 15000 });
  const ruleText = await ruleRecords.innerText();
  check(ruleText.includes("suricata"), `missing rule engine in: ${ruleText}`);
  check(ruleText.includes("Browser rule"), `missing rule name in: ${ruleText}`);
  await page.click('[data-testid="quarantine-rule"]');
  await page.locator('[data-testid="rule-quarantine-list"]').getByText(/Browser rule/).waitFor({ timeout: 15000 });
} finally {
  await browser.close();
}

if (failures.length > 0) {
  console.error("browser E2E failures:\n- " + failures.join("\n- "));
  process.exit(1);
}
console.log("browser E2E: PASS");
