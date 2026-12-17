// Browser E2E for the security review and settings surfaces.
// Requires a running web + API pair; run-security-review.sh provisions both,
// generates the policy signing key and passes it through the environment.
import crypto from "node:crypto";
import { chromium } from "playwright";

const base = process.env.ANTIFOX_WEB_URL ?? "http://127.0.0.1:13000";
const apiBase = process.env.ANTIFOX_API_URL ?? "http://127.0.0.1:18787";
const username = process.env.ANTIFOX_E2E_USER ?? "admin";
const password = process.env.ANTIFOX_E2E_PASSWORD;
const policyKey = process.env.ANTIFOX_E2E_POLICY_PRIVATE_KEY;
if (!password || !policyKey) {
  console.error("ANTIFOX_E2E_PASSWORD and ANTIFOX_E2E_POLICY_PRIVATE_KEY are required");
  process.exit(2);
}

const failures = [];
const check = (condition, message) => {
  if (!condition) failures.push(message);
};

const browser = await chromium.launch();
const login = async (page, user) => {
  page.setDefaultNavigationTimeout(60000);
  await page.goto(`${base}/login`, { waitUntil: "domcontentloaded" });
  await page.fill("#username", user);
  await page.fill("#password", password);
  await page.click('button[type="submit"]');
  await page.waitForURL("**/function/tasks", { timeout: 30000 });
};

try {
  const now = Date.now();
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultNavigationTimeout(60000);
  page.on("pageerror", (error) => failures.push(`page error: ${error.message}`));
  await login(page, username);

  // --- Settings: signed policy bundle and sealed audit timeline ---
  await page.goto(`${base}/system/settings`, { waitUntil: "domcontentloaded" });
  for (const id of ["feed-sources", "policy-bundles", "security-timeline"]) {
    await page.locator(`[data-testid="${id}"]`).waitFor({ timeout: 30000 });
  }
  const policyID = `browser-policy-${now}`;
  const bundle = JSON.stringify({
    version: 1,
    policy_id: policyID,
    issued_at: new Date(now - 3600_000).toISOString(),
    expires_at: new Date(now + 3600_000).toISOString(),
    policies: [{ id: "browser-deny", action: "deny", match: "tool_name == 'fixture-inert'" }],
  });
  const signature = crypto.sign("sha256", Buffer.from(bundle), policyKey).toString("base64");
  await page.fill('[data-testid="policy-bundle-input"]', bundle);
  await page.fill('[data-testid="policy-signature-input"]', signature);
  await page.click('[data-testid="submit-policy-bundle"]');
  await page.locator('[data-testid="policy-bundle-row"]').filter({ hasText: policyID }).waitFor({ timeout: 15000 });
  await page.click('[data-testid="policy-trust"]');
  await page.locator('[data-testid="policy-trust-result"][data-trusted="true"]').waitFor({ timeout: 15000 });

  // Distribute a signed trust manifest carrying the policy key and bundle digest.
  const policyPublicKey = process.env.ANTIFOX_E2E_POLICY_PUBLIC_KEY;
  const manifestKey = process.env.ANTIFOX_E2E_TRUST_MANIFEST_PRIVATE_KEY;
  if (!policyPublicKey || !manifestKey) throw new Error("manifest key material missing");
  const policyFingerprint = crypto.createHash("sha256")
    .update(crypto.createPublicKey(policyPublicKey).export({ type: "spki", format: "der" }))
    .digest("hex");
  const bundleDigest = crypto.createHash("sha256").update(Buffer.from(bundle)).digest("hex");
  const manifest = JSON.stringify({
    version: 1,
    generated_at: new Date().toISOString(),
    keys: [{ fingerprint: policyFingerprint, algorithm: "ecdsa", public_key_pem: policyPublicKey }],
    bundles: [{ digest: bundleDigest, policy_id: policyID, expires_at: new Date(now + 3600_000).toISOString() }],
  });
  const manifestSignature = crypto.sign("sha256", Buffer.from(manifest), manifestKey).toString("base64");
  await page.fill('[data-testid="trust-manifest-input"]', manifest);
  await page.fill('[data-testid="trust-manifest-signature"]', manifestSignature);
  await page.click('[data-testid="submit-trust-manifest"]');
  await page.locator('[data-testid="trust-manifest-row"][data-verified="true"]').first().waitFor({ timeout: 15000 });
  await page.fill('[data-testid="activation-reason"]', "browser activation drill");
  await page.click('[data-testid="policy-activate"]');
  await page.locator('[data-testid="activation-row"][data-status="active"]').first().waitFor({ timeout: 15000 });
  await page.click('[data-testid="revoke-activation"]');
  await page.locator('[data-testid="activation-row"][data-status="revoked"]').first().waitFor({ timeout: 15000 });
  await page.click('[data-testid="seal-timeline"]');
  await page.locator('[data-testid="timeline-segment"]').first().waitFor({ timeout: 15000 });
  await page.locator('[data-testid="egress-allowlist"]').waitFor({ timeout: 15000 });
  await page.fill('[data-testid="egress-patterns"]', "api.example.com");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-egress"]'),
  ]);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="egress-allowlist"]').waitFor({ timeout: 30000 });
  await page.waitForFunction(() =>
    (document.querySelector('[data-testid="egress-patterns"]')?.value ?? "").includes("api.example.com"),
    { timeout: 15000 });
  check((await page.locator('[data-testid="egress-patterns"]').inputValue()).includes("api.example.com"),
    "outbound allowlist did not persist");
  await page.locator('[data-testid="first-contact"]').waitFor({ timeout: 15000 });
  await page.click("#first-contact-enabled");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-first-contact"]'),
  ]);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="first-contact"]').waitFor({ timeout: 30000 });
  await page.waitForFunction(() =>
    document.querySelector("#first-contact-enabled")?.getAttribute("data-state") === "checked",
    { timeout: 15000 });
  // Restore the default before the review flow.
  await page.click("#first-contact-enabled");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-first-contact"]'),
  ]);
  await page.fill('[data-testid="risk-threshold-input"]', "55");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-risk-threshold"]'),
  ]);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="risk-threshold"]').waitFor({ timeout: 30000 });
  await page.waitForFunction(() =>
    document.querySelector('[data-testid="risk-threshold-input"]')?.value === "55",
    { timeout: 15000 });
  await page.fill('[data-testid="risk-threshold-input"]', "0");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-risk-threshold"]'),
  ]);
  await page.click("#artifact-approval");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-artifact-approval"]'),
  ]);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="risk-threshold"]').waitFor({ timeout: 30000 });
  await page.waitForFunction(() =>
    document.querySelector("#artifact-approval")?.getAttribute("data-state") === "unchecked",
    { timeout: 15000 });
  await page.click("#artifact-approval");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-artifact-approval"]'),
  ]);
  await page.click("#task-sandbox");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-task-sandbox"]'),
  ]);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="risk-threshold"]').waitFor({ timeout: 30000 });
  await page.waitForFunction(() =>
    document.querySelector("#task-sandbox")?.getAttribute("data-state") === "checked",
    { timeout: 15000 });
  await page.click("#task-sandbox");
  await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/settings") && response.request().method() === "PUT"),
    page.click('[data-testid="save-task-sandbox"]'),
  ]);

  // --- Review page: evidence parser and rule intake ---
  await page.goto(`${base}/system/security-review`, { waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="security-review"]').waitFor({ timeout: 30000 });
  await page.fill('[data-testid="evidence-input"]', "host,severity,message\nnode-a,high,browser fixture\n");
  await page.click('[data-testid="parse-evidence"]');
  const records = page.locator('[data-testid="evidence-records"]');
  await records.waitFor({ timeout: 15000 });
  const evidenceText = await records.innerText();
  check(evidenceText.includes("csv"), `missing csv format in: ${evidenceText}`);
  check(evidenceText.includes("node-a"), `missing parsed host in: ${evidenceText}`);
  check(evidenceText.includes("browser fixture"), `missing parsed message in: ${evidenceText}`);

  await page.fill('[data-testid="rule-input"]', 'alert tcp any any -> any 80 (msg:"Browser rule"; sid:3000001;)');
  await page.click('[data-testid="parse-rule"]');
  const ruleRecords = page.locator('[data-testid="rule-records"]');
  await ruleRecords.waitFor({ timeout: 15000 });
  const ruleText = await ruleRecords.innerText();
  check(ruleText.includes("suricata"), `missing rule engine in: ${ruleText}`);
  check(ruleText.includes("Browser rule"), `missing rule name in: ${ruleText}`);
  await page.click('[data-testid="quarantine-rule"]');
  await page.locator('[data-testid="rule-quarantine-list"]').getByText(/Browser rule/).waitFor({ timeout: 15000 });

  await page.click('[data-testid="assess-honeypot"]');
  const honeypotResult = page.locator('[data-testid="honeypot-result"]');
  await honeypotResult.waitFor({ timeout: 15000 });
  check((await honeypotResult.getAttribute("data-level")) === "medium", "honeypot level was not medium");
  check((await honeypotResult.innerText()).includes("35"), `missing honeypot score in: ${await honeypotResult.innerText()}`);

  await page.click('[data-testid="run-safety-lab"]');
  const labResult = page.locator('[data-testid="safety-lab-result"][data-failed="0"]');
  await labResult.waitFor({ timeout: 15000 });
  check((await labResult.innerText()).includes("passed"), "safety lab did not report passes");

  // --- Two-approver proposal, release gate and emergency stop ---
  const title = `Browser proposal ${now}`;
  await page.fill('[data-testid="review-title"]', title);
  await page.fill('[data-testid="review-change"]', "Browser fixture change");
  await page.fill('[data-testid="review-test"]', "Browser fixture test");
  await page.fill('[data-testid="review-rollback"]', "Browser fixture rollback");
  await page.click('[data-testid="save-revision"]');
  await page.getByText(title, { exact: false }).first().waitFor({ timeout: 15000 });

  const token = await page.evaluate(() => localStorage.getItem("antifox_token"));
  const headers = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
  const rolesResponse = await fetch(`${apiBase}/api/rbac/roles`, { headers });
  if (!rolesResponse.ok) throw new Error(`roles: ${rolesResponse.status}`);
  const roles = await rolesResponse.json();
  const approveRole = (roles.roles ?? []).find((role) => (role.permissions ?? []).includes("security:approve"));
  if (!approveRole) throw new Error("no role with security:approve");
  const approvers = [];
  for (const suffix of ["a", "b"]) {
    const name = `e2e-approver-${suffix}-${now}`;
    const created = await fetch(`${apiBase}/api/rbac/users`, {
      method: "POST", headers,
      body: JSON.stringify({ username: name, display_name: name, password, enabled: true, role_ids: [approveRole.id] }),
    });
    if (!created.ok) throw new Error(`create approver ${name}: ${created.status}`);
    approvers.push(name);
  }
  for (const approver of approvers) {
    const approverContext = await browser.newContext();
    const approverPage = await approverContext.newPage();
    await login(approverPage, approver);
    await approverPage.goto(`${base}/system/security-review`, { waitUntil: "domcontentloaded" });
    const approve = approverPage.locator('[data-testid="approve-revision"]').first();
    await approve.waitFor({ timeout: 30000 });
    await Promise.all([
      approverPage.waitForResponse((response) => response.url().includes("/approve") && response.request().method() === "POST"),
      approve.click(),
    ]);
    await approverContext.close();
  }

  await page.reload({ waitUntil: "domcontentloaded" });
  const requestGates = page.locator('[data-testid="request-gates"]').first();
  await requestGates.waitFor({ timeout: 30000 });
  await Promise.all([
    page.waitForResponse((response) => response.url().includes("/release-request")),
    requestGates.click(),
  ]);
  const evaluateGate = page.locator('[data-testid="evaluate-gate"]').first();
  await evaluateGate.waitFor({ timeout: 15000 });
  await Promise.all([
    page.waitForResponse((response) => response.url().includes("/gate") && response.request().method() === "POST"),
    evaluateGate.click(),
  ]);
  await page.locator('[data-testid="gate-result"][data-status="ready"]').first().waitFor({ timeout: 15000 });

  await page.fill('[data-testid="emergency-reason"]', "browser E2E drill");
  await page.click('[data-testid="emergency-stop"]');
  await page.waitForURL("**/login", { timeout: 30000 });
} finally {
  await browser.close();
}

if (failures.length > 0) {
  console.error("browser E2E failures:\n- " + failures.join("\n- "));
  process.exit(1);
}
console.log("browser E2E: PASS");
