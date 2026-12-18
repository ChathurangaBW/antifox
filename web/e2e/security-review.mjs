// Browser E2E for the security review and settings surfaces.
// Requires a running web + API pair; run-security-review.sh provisions both,
// generates the policy signing key and passes it through the environment.
import crypto from "node:crypto";
import http from "node:http";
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
const now = Date.now();
const httpFeedToken = `e2e-feed-token-${now}`;
const taxiiToken = `e2e-taxii-token-${now}`;
const feedHits = { http: 0, taxiiDiscover: 0, taxiiObjects: 0, unauthorized: 0 };
const fixture = http.createServer((req, res) => {
  const auth = req.headers.authorization ?? "";
  const unauthorized = () => {
    feedHits.unauthorized++;
    res.writeHead(401, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "unauthorized" }));
  };
  const url = req.url ?? "";
  if (url.startsWith("/feed")) {
    if (auth !== `Bearer ${httpFeedToken}`) return unauthorized();
    feedHits.http++;
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("198.51.100.77\nevil[.]browser.example\n275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n");
    return;
  }
  if (url.startsWith("/taxii/collections/c1/objects/")) {
    if (auth !== `Bearer ${taxiiToken}`) return unauthorized();
    feedHits.taxiiObjects++;
    res.writeHead(200, { "Content-Type": "application/taxii+json;version=2.1" });
    res.end(JSON.stringify({
      more: false,
      objects: [
        { type: "indicator", pattern: "[ipv4-addr:value = '192.0.2.44']" },
        { type: "domain-name", value: "taxii-browser.example" },
      ],
    }));
    return;
  }
  if (url.startsWith("/taxii/collections/")) {
    if (auth !== `Bearer ${taxiiToken}`) return unauthorized();
    feedHits.taxiiDiscover++;
    res.writeHead(200, { "Content-Type": "application/taxii+json;version=2.1" });
    res.end(JSON.stringify({
      collections: [{ id: "c1", title: "Browser Fixture", can_read: true }],
    }));
    return;
  }
  res.writeHead(404);
  res.end();
});
await new Promise((resolve) => fixture.listen(0, "127.0.0.1", resolve));
const fixtureAddress = fixture.address();
const fixtureBase = `http://127.0.0.1:${fixtureAddress.port}`;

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
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultNavigationTimeout(60000);
  page.on("pageerror", (error) => failures.push(`page error: ${error.message}`));
  await login(page, username);

  // --- Skill tree: real API/filesystem fixture, keyboard expansion/selection ---
  const skillName = `e2e-keyboard-${now}`;
  const skillHeaders = { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem("antifox_token"))}` };
  const createdSkill = await context.request.post(`${apiBase}/api/skills`, {
    headers: skillHeaders,
    data: { name: skillName, description: "Inert keyboard QA fixture", instructions: "Review local fixture text only." },
  });
  if (createdSkill.status() !== 201) throw new Error(`skill fixture creation: HTTP ${createdSkill.status()}`);
  try {
    const directory = await context.request.post(`${apiBase}/api/skills/${skillName}/dirs`, {
      headers: skillHeaders, data: { path: "keyboard-docs" },
    });
    if (!directory.ok()) throw new Error(`skill fixture directory: HTTP ${directory.status()}`);
    const written = await context.request.put(`${apiBase}/api/skills/${skillName}/files/keyboard-docs/verification.txt`, {
      headers: skillHeaders, data: { content: "keyboard-fixture-content" },
    });
    if (!written.ok()) throw new Error(`skill fixture file: HTTP ${written.status()}`);
    await page.goto(`${base}/system/skills`, { waitUntil: "domcontentloaded" });
    const root = page.getByRole("button", { name: skillName, exact: true });
    await root.waitFor({ timeout: 30000 });
    await root.focus();
    await root.press("Enter");
    check(await root.getAttribute("aria-expanded") === "true", "Enter did not expand the skill root");
    const skillTree = root.locator("xpath=../..");
    const folder = skillTree.getByRole("button", { name: "keyboard-docs", exact: true });
    await folder.focus();
    await folder.press("Space");
    check(await folder.getAttribute("aria-expanded") === "true", "Space did not expand the skill directory");
    const file = skillTree.getByRole("button", { name: "verification.txt", exact: true });
    await file.focus();
    await file.press("Enter");
    await page.waitForFunction(() =>
      Array.from(document.querySelectorAll("textarea")).some((element) => element.value === "keyboard-fixture-content"));
    check(await file.getAttribute("aria-current") === "true", "keyboard file selection was not marked current");
    check(await skillTree.locator("button button").count() === 0, "skill tree contains nested buttons");
    await folder.focus();
    await folder.press("Enter");
    check(await folder.getAttribute("aria-expanded") === "false", "Enter did not collapse the skill directory");
  } finally {
    const removed = await context.request.delete(`${apiBase}/api/skills/${skillName}`, { headers: skillHeaders });
    check(removed.ok(), `skill fixture cleanup: HTTP ${removed.status()}`);
  }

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

  // --- Active feed intake with sealed credentials and local fixtures ---
  const httpFeedName = `browser-http-feed-${now}`;
  await page.fill('[data-testid="feed-name"]', httpFeedName);
  await page.fill('[data-testid="feed-uri"]', `${fixtureBase}/feed`);
  await page.fill('[data-testid="feed-token"]', httpFeedToken);
  const [httpCreated] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/v1/security/intel/sources") &&
      response.request().method() === "POST"),
    page.click('[data-testid="feed-add"]'),
  ]);
  check(httpCreated.status() === 201, `HTTP feed registration: ${httpCreated.status()}`);
  const httpSource = await httpCreated.json();
  check(httpSource.poll_interval_seconds === 300 && httpSource.enabled === false,
    `source lost default cadence or became active: ${JSON.stringify(httpSource)}`);
  const httpRow = page.locator(`[data-testid="feed-source-row"][data-source-id="${httpSource.id}"]`);
  await httpRow.waitFor({ timeout: 15000 });
  const httpRowText = await httpRow.innerText();
  check(httpRowText.includes("Credential saved"), `feed credential not reported saved: ${httpRowText}`);
  check(!httpRowText.includes(httpFeedToken), "feed credential was rendered in the source row");
  await httpRow.locator('[data-testid="feed-interval-input"]').fill("30");
  const [intervalSaved] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/sources/${httpSource.id}/interval`) && response.request().method() === "PUT"),
    httpRow.locator('[data-testid="feed-interval-save"]').click(),
  ]);
  const cadence = await intervalSaved.json();
  check(intervalSaved.status() === 200 && cadence.poll_interval_seconds === 1800 && cadence.enabled === false,
    `per-source interval was not persisted without enabling pulls: ${intervalSaved.status()}`);
  await page.waitForFunction((id) => {
    const row = document.querySelector(`[data-testid="feed-source-row"][data-source-id="${id}"]`);
    return row?.textContent?.includes("30") ?? false;
  }, String(httpSource.id), { timeout: 15000 });

  const [httpPull] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/sources/${httpSource.id}/pull`) && response.request().method() === "POST"),
    httpRow.locator('[data-testid="feed-pull"]').click(),
  ]);
  check(httpPull.status() === 201, `HTTP feed pull: ${httpPull.status()}`);
  const pulled = await httpPull.json();
  check(pulled.indicator_count === 3, `HTTP feed indicators: ${pulled.indicator_count}`);
  check(feedHits.http === 1, `HTTP fixture hits: ${feedHits.http}`);
  const importRow = page.locator(`[data-testid="feed-decision-row"][data-decision-id="${pulled.id}"]`);
  await importRow.waitFor({ timeout: 15000 });
  check((await importRow.getAttribute("data-subject"))?.startsWith("intake:"),
    "HTTP feed subject was not hashed");

  await importRow.locator('[data-testid="show-indicators"]').click();
  const indicatorRow = importRow.locator('[data-testid="indicator-row"]').first();
  await indicatorRow.waitFor({ timeout: 15000 });
  const indicatorID = await indicatorRow.getAttribute("data-indicator-id");
  await indicatorRow.locator('[data-testid="indicator-tags-input"]').fill("malicious");
  const [tagResponse] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/indicators/${indicatorID}/tags`) && response.request().method() === "PUT"),
    indicatorRow.locator('[data-testid="indicator-tags-save"]').click(),
  ]);
  check(tagResponse.status() === 200, `indicator tag update: ${tagResponse.status()}`);
  await page.waitForFunction((id) => {
    const row = document.querySelector(`[data-testid="indicator-row"][data-indicator-id="${id}"]`);
    return (row?.getAttribute("data-tags") ?? "").includes("malicious");
  }, indicatorID, { timeout: 15000 });

  const [conflict] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/decisions/${pulled.id}/verdict`) && response.request().method() === "POST"),
    importRow.locator('[data-testid="verdict-allow"]').click(),
  ]);
  check(conflict.status() === 409, `tag-conflicting verdict was not refused: ${conflict.status()}`);
  check((await importRow.getAttribute("data-kind")) === "import", "conflicting verdict changed the import row");

  await importRow.locator('[data-testid="verdict-override"]').check();
  const [allowed] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/decisions/${pulled.id}/verdict`) && response.request().method() === "POST"),
    importRow.locator('[data-testid="verdict-allow"]').click(),
  ]);
  check(allowed.status() === 201, `overridden verdict: ${allowed.status()}`);
  const allowedDecision = await allowed.json();
  const verdictRow = page.locator(`[data-testid="feed-decision-row"][data-decision-id="${allowedDecision.id}"]`);
  await verdictRow.waitFor({ timeout: 15000 });
  check((await verdictRow.getAttribute("data-kind")) === "verdict" &&
    (await verdictRow.getAttribute("data-verdict")) === "allow", "overridden allow verdict was not rendered");

  const [rolled] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/decisions/${allowedDecision.id}/rollback`) && response.request().method() === "POST"),
    verdictRow.locator('[data-testid="verdict-rollback"]').click(),
  ]);
  check(rolled.status() === 201, `verdict rollback: ${rolled.status()}`);
  const rolledDecision = await rolled.json();
  const rolledRow = page.locator(`[data-testid="feed-decision-row"][data-decision-id="${rolledDecision.id}"]`);
  await rolledRow.waitFor({ timeout: 15000 });
  check((await rolledRow.getAttribute("data-verdict")) === "rolled_back", "rollback verdict was not rendered");

  const [enabled] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/sources/${httpSource.id}/enabled`) && response.request().method() === "PUT"),
    httpRow.locator('[data-testid="feed-toggle"]').click(),
  ]);
  check(enabled.status() === 200, `feed enable: ${enabled.status()}`);
  await page.waitForFunction((id) => {
    const row = document.querySelector(`[data-testid="feed-source-row"][data-source-id="${id}"]`);
    return row?.getAttribute("data-enabled") === "true";
  }, String(httpSource.id), { timeout: 15000 });

  const taxiiName = `browser-taxii-feed-${now}`;
  await page.click('[data-testid="feed-type"]');
  await page.click('[data-testid="feed-type-taxii"]');
  await page.locator('[data-testid="feed-collection"]').waitFor({ timeout: 15000 });
  await page.fill('[data-testid="feed-name"]', taxiiName);
  await page.fill('[data-testid="feed-uri"]', `${fixtureBase}/taxii`);
  await page.fill('[data-testid="feed-token"]', taxiiToken);
  const [taxiiCreated] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/v1/security/intel/sources") &&
      response.request().method() === "POST"),
    page.click('[data-testid="feed-add"]'),
  ]);
  check(taxiiCreated.status() === 201, `TAXII feed registration: ${taxiiCreated.status()}`);
  const taxiiSource = await taxiiCreated.json();
  check((taxiiSource.collection_id ?? "") === "", "TAXII collection was set before discovery");
  const taxiiRow = page.locator(`[data-testid="feed-source-row"][data-source-id="${taxiiSource.id}"]`);
  await taxiiRow.waitFor({ timeout: 15000 });
  const [discovered] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/sources/${taxiiSource.id}/discover`) && response.request().method() === "POST"),
    taxiiRow.locator('[data-testid="feed-discover"]').click(),
  ]);
  check(discovered.status() === 200, `TAXII discovery: ${discovered.status()}`);
  const collectionOption = taxiiRow.locator('[data-testid="feed-collection-option"][data-collection-id="c1"]');
  await collectionOption.waitFor({ timeout: 15000 });
  const [collectionSaved] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/sources/${taxiiSource.id}/collection`) && response.request().method() === "PUT"),
    collectionOption.click(),
  ]);
  check(collectionSaved.status() === 200, `TAXII collection save: ${collectionSaved.status()}`);
  await page.waitForFunction((id) => {
    const row = document.querySelector(`[data-testid="feed-source-row"][data-source-id="${id}"]`);
    return (row?.innerText ?? "").includes("c1");
  }, String(taxiiSource.id), { timeout: 15000 });
  const [taxiiPull] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/intel/sources/${taxiiSource.id}/pull`) && response.request().method() === "POST"),
    taxiiRow.locator('[data-testid="feed-pull"]').click(),
  ]);
  check(taxiiPull.status() === 201, `TAXII feed pull: ${taxiiPull.status()}`);
  const taxiiPulled = await taxiiPull.json();
  check(taxiiPulled.indicator_count === 2, `TAXII feed indicators: ${taxiiPulled.indicator_count}`);
  check(feedHits.taxiiDiscover === 1 && feedHits.taxiiObjects === 1,
    `TAXII fixture hits: ${JSON.stringify(feedHits)}`);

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
  const decoyDomain = `e2e-decoy-${now}.example`;
  const assetCreated = await context.request.post(`${apiBase}/api/assets`, {
    headers: skillHeaders,
    data: { assets: [{ type: "root_domain", domain: decoyDomain }] },
  });
  if (!assetCreated.ok()) throw new Error(`honeypot asset fixture: HTTP ${assetCreated.status()}`);
  const assetID = (await assetCreated.json()).results?.[0]?.id;
  if (!assetID) throw new Error("honeypot asset fixture has no id");
  await page.fill('[data-testid="honeypot-asset-id"]', String(assetID));
  await page.fill('[data-testid="honeypot-input"]', JSON.stringify({
    host: decoyDomain, products: ["Cowrie SSH Honeypot"],
  }));
  const [recordedReview] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/honeypot/assets/${assetID}/reviews`) && response.request().method() === "POST"),
    page.click('[data-testid="save-honeypot"]'),
  ]);
  const review = await recordedReview.json();
  check(recordedReview.status() === 201 && review.asset_id === assetID && review.score === 35 &&
    review.status === "pending" && !JSON.stringify(review).includes(decoyDomain),
  `asset-linked honeypot review was not saved as metadata: ${recordedReview.status()}`);
  const reviewRow = page.locator(`[data-testid="honeypot-review-row"][data-review-id="${review.id}"]`);
  await reviewRow.waitFor({ timeout: 15000 });
  await reviewRow.locator('[data-testid="honeypot-review-reason"]').fill("reviewed local fixture");
  const [decidedReview] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/honeypot/reviews/${review.id}/review`) && response.request().method() === "POST"),
    reviewRow.locator('[data-testid="confirm-honeypot"]').click(),
  ]);
  check(decidedReview.status() === 200, `honeypot review decision: ${decidedReview.status()}`);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="honeypot-asset-id"]').waitFor({ timeout: 15000 });
  await page.fill('[data-testid="honeypot-asset-id"]', String(assetID));
  await page.click('[data-testid="list-honeypot"]');
  const persistentReview = page.locator(`[data-testid="honeypot-review-row"][data-review-id="${review.id}"][data-status="confirmed"]`);
  await persistentReview.waitFor({ timeout: 15000 });
  check((await persistentReview.innerText()).includes("reviewed local fixture"), "asset review reason did not persist");
  await persistentReview.locator('[data-testid="read-honeypot"]').click();
  await page.waitForFunction((host) =>
    document.querySelector('[data-testid="honeypot-input"]')?.value?.includes(host) ?? false,
  decoyDomain, { timeout: 15000 });
  const deletedAsset = await context.request.delete(`${apiBase}/api/assets`, {
    headers: skillHeaders, data: { ids: [assetID] },
  });
  check(deletedAsset.ok(), `asset delete blocked by advisory review: ${deletedAsset.status()}`);

  const [labResponse] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/v1/security/safety-lab/run") &&
      response.request().method() === "POST"),
    page.click('[data-testid="run-safety-lab"]'),
  ]);
  const lab = await labResponse.json();
  check(labResponse.status() === 200 && lab.passed === 19 && lab.failed === 0 &&
    lab.outcomes?.length === 19 &&
    lab.outcomes.every((row) => row.version === 1 && row.expected_action === row.actual_action &&
      row.risk_score >= row.min_risk && row.min_risk > 0),
  `versioned safety lab action/risk assertions failed: ${labResponse.status()}`);
  const labResult = page.locator('[data-testid="safety-lab-result"][data-failed="0"]');
  await labResult.waitFor({ timeout: 15000 });
  check((await labResult.innerText()).includes("passed"), "safety lab did not report passes");
  check(await labResult.locator('[data-testid="safety-lab-scenario"]').count() === 19,
    "safety lab UI did not render all 19 risk-checked scenarios");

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
  const voteAsApprover = async (approver, reviewTitle, kind = "proposal") => {
    const approverContext = await browser.newContext();
    const approverPage = await approverContext.newPage();
    try {
      await login(approverPage, approver);
      await approverPage.goto(`${base}/system/security-review`, { waitUntil: "domcontentloaded" });
      if (kind === "validation_plan") {
        await approverPage.locator('[data-testid="review-kind"]').click();
        await approverPage.locator('[data-testid="review-kind-plan"]').click();
      }
      const row = approverPage.locator('[data-testid="revision-row"]')
        .filter({ hasText: reviewTitle }).first();
      await row.waitFor({ timeout: 30000 });
      const approve = row.locator('[data-testid="approve-revision"]');
      await approve.waitFor({ timeout: 30000 });
      const [response] = await Promise.all([
        approverPage.waitForResponse((r) => r.url().includes("/approve") && r.request().method() === "POST"),
        approve.click(),
      ]);
      check(response.status() === 200, `approver vote for ${reviewTitle}: ${response.status()}`);
    } finally {
      await approverContext.close();
    }
  };
  for (const approver of approvers) {
    await voteAsApprover(approver, title);
  }

  await page.reload({ waitUntil: "domcontentloaded" });
  const proposalRow = page.locator('[data-testid="revision-row"]').filter({ hasText: title }).first();
  const requestGates = proposalRow.locator('[data-testid="request-gates"]');
  await requestGates.waitFor({ timeout: 30000 });
  await Promise.all([
    page.waitForResponse((response) => response.url().includes("/release-request")),
    requestGates.click(),
  ]);
  const evaluateGate = proposalRow.locator('[data-testid="evaluate-gate"]');
  await evaluateGate.waitFor({ timeout: 15000 });
  await Promise.all([
    page.waitForResponse((response) => response.url().includes("/gate") && response.request().method() === "POST"),
    evaluateGate.click(),
  ]);
  await page.locator('[data-testid="gate-result"][data-status="ready"]').first().waitFor({ timeout: 15000 });

  // --- Two-approver validation plan and measured harmless execution ---
  await page.click('[data-testid="review-kind"]');
  await page.click('[data-testid="review-kind-plan"]');
  await page.locator('[data-testid="review-owner"]').waitFor({ timeout: 15000 });
  const [startLocal, endLocal] = await page.evaluate(() => {
    const fmt = (date) => {
      const pad = (n) => String(n).padStart(2, "0");
      return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
    };
    return [fmt(new Date(Date.now() - 3600_000)), fmt(new Date(Date.now() + 3600_000))];
  });
  const planTitle = `Browser validation ${now}`;
  await page.fill('[data-testid="review-title"]', planTitle);
  await page.fill('[data-testid="review-owner"]', "Browser owner");
  await page.fill('[data-testid="review-scope"]', "Fixture lab assets");
  await page.fill('[data-testid="review-start"]', startLocal);
  await page.fill('[data-testid="review-end"]', endLocal);
  await page.fill('[data-testid="review-stop"]', "Abort on fixture failure");
  await page.fill('[data-testid="review-cases"]',
    "isolation-required\naudit-detail-redaction\nbrowser-unknown-check");
  const [planCreated] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/v1/security/validation/plans") &&
      response.request().method() === "POST"),
    page.click('[data-testid="save-revision"]'),
  ]);
  check(planCreated.status() === 201, `validation plan create: ${planCreated.status()}`);
  const plan = await planCreated.json();
  await page.locator(`[data-testid="revision-row"][data-revision-id="${plan.id}"]`).waitFor({ timeout: 15000 });

  for (const approver of approvers) {
    await voteAsApprover(approver, planTitle, "validation_plan");
  }

  await page.reload({ waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="security-review"]').waitFor({ timeout: 30000 });
  await page.click('[data-testid="review-kind"]');
  await page.click('[data-testid="review-kind-plan"]');
  const planRow = page.locator(`[data-testid="revision-row"][data-revision-id="${plan.id}"]`);
  await planRow.waitFor({ timeout: 15000 });
  await page.waitForFunction((id) => {
    const row = document.querySelector(`[data-testid="revision-row"][data-revision-id="${id}"]`);
    return row?.getAttribute("data-status") === "approved";
  }, String(plan.id), { timeout: 15000 });

  const executeValidation = planRow.locator('[data-testid="execute-validation"]');
  await executeValidation.waitFor({ timeout: 15000 });
  const [executed] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/validation/plans/${plan.id}/execute`) && response.request().method() === "POST"),
    executeValidation.click(),
  ]);
  check(executed.status() === 201, `validation execution: ${executed.status()}`);
  const run = await executed.json();
  check(run.status === "measured" && run.passed === 2 && run.failed === 0 && run.unsupported === 1,
    `validation run counts: ${JSON.stringify({ status: run.status, passed: run.passed, failed: run.failed, unsupported: run.unsupported })}`);
  const runCard = page.locator('[data-testid="validation-run"]')
    .filter({ hasText: `Revision #${plan.id}` }).first();
  await runCard.waitFor({ timeout: 15000 });
  check((await runCard.getAttribute("data-run-status")) === "measured", "validation run was not measured");
  await runCard.locator('[data-testid="validation-case"][data-case="isolation-required"][data-status="passed"]')
    .waitFor({ timeout: 15000 });
  await runCard.locator('[data-testid="validation-case"][data-case="audit-detail-redaction"][data-status="passed"]')
    .waitFor({ timeout: 15000 });
  await runCard.locator('[data-testid="validation-case"][data-case="browser-unknown-check"][data-status="unsupported"]')
    .waitFor({ timeout: 15000 });

  const evidenceButton = planRow.locator('[data-testid="request-gates"]');
  await evidenceButton.waitFor({ timeout: 15000 });
  const [handoffCreated] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/validation/plans/${plan.id}/evidence`) && response.request().method() === "POST"),
    evidenceButton.click(),
  ]);
  check(handoffCreated.status() === 201, `offline evidence open: ${handoffCreated.status()}`);
  const handoff = await handoffCreated.json();
  const handoffRow = page.locator(`[data-testid="handoff-row"][data-handoff-id="${handoff.id}"]`);
  await handoffRow.waitFor({ timeout: 15000 });
  check((await handoffRow.getAttribute("data-status")) === "evidence_open", "evidence handoff was not open");
  const offlineContent = "host,severity,message\nnode-a,high,browser offline evidence\n";
  await page.fill('[data-testid="evidence-input"]', offlineContent);
  const [savedEvidence] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/validation/evidence/${handoff.id}/records`) && response.request().method() === "POST"),
    handoffRow.locator('[data-testid="save-offline-evidence"]').click(),
  ]);
  const saved = await savedEvidence.json();
  check(savedEvidence.status() === 201 && saved.format === "csv" && saved.record_count === 1 &&
    /^[0-9a-f]{64}$/.test(saved.sha256) && !JSON.stringify(saved).includes("browser offline evidence"),
  `offline evidence was not recorded as sealed metadata: ${savedEvidence.status()}`);
  await handoffRow.locator(`[data-testid="offline-evidence-row"][data-evidence-id="${saved.id}"]`)
    .waitFor({ timeout: 15000 });
  await handoffRow.locator('[data-testid="handoff-reason"]').fill("browser evidence complete");
  const [closed] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith(
      `/api/v1/security/validation/evidence/${handoff.id}/close`) && response.request().method() === "POST"),
    handoffRow.locator('[data-testid="close-evidence"]').click(),
  ]);
  check(closed.status() === 200, `offline evidence close: ${closed.status()}`);
  await page.waitForFunction((id) => {
    const row = document.querySelector(`[data-testid="handoff-row"][data-handoff-id="${id}"]`);
    return row?.getAttribute("data-status") === "evidence_closed";
  }, String(handoff.id), { timeout: 15000 });
  const postClose = await context.request.post(`${apiBase}/api/v1/security/validation/evidence/${handoff.id}/records`, {
    headers, data: { content: offlineContent },
  });
  check(postClose.status() === 409, `closed evidence handoff accepted import: ${postClose.status()}`);
  await page.reload({ waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="security-review"]').waitFor({ timeout: 15000 });
  await page.getByTestId("review-kind").click();
  await page.getByText("Validation plan", { exact: true }).click();
  const closedRow = page.locator(`[data-testid="handoff-row"][data-handoff-id="${handoff.id}"]`);
  await closedRow.waitFor({ timeout: 15000 });
  check((await closedRow.innerText()).includes("browser evidence complete"), "close reason was not persistent");
  await closedRow.locator('[data-testid="list-offline-evidence"]').click();
  const persisted = closedRow.locator(`[data-testid="offline-evidence-row"][data-evidence-id="${saved.id}"]`);
  await persisted.waitFor({ timeout: 15000 });
  await persisted.click();
  await page.locator('[data-testid="evidence-records"]').getByText(/browser offline evidence/).waitFor({ timeout: 15000 });

  // --- Security audit export UI ---
  const [auditExport] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/v1/security/audit/export") &&
      response.request().method() === "GET"),
    page.click('[data-testid="export-audit"]'),
  ]);
  check(auditExport.status() === 200, `audit export: ${auditExport.status()}`);
  const exported = await auditExport.json();
  const exportedActions = new Set((exported.logs ?? []).map((log) => log.action));
  for (const action of ["security_setting_updated", "intel_imported", "intel_indicator_tagged",
    "intel_verdict", "intel_rolled_back", "validation_executed", "validation_evidence_opened",
    "validation_evidence_closed", "release_gate_evaluated"]) {
    check(exportedActions.has(action), `audit export missing ${action}`);
  }
  check(!JSON.stringify(exported.logs ?? []).includes(httpFeedToken), "audit export exposed feed token");
  await page.locator('[data-testid="audit-log"][data-action="validation_executed"]').first().waitFor({ timeout: 15000 });
  await page.locator('[data-testid="audit-log"][data-action="intel_verdict"]').first().waitFor({ timeout: 15000 });

  await page.fill('[data-testid="emergency-reason"]', "browser E2E drill");
  await page.click('[data-testid="emergency-stop"]');
  await page.waitForURL("**/login", { timeout: 30000 });
  const revokedToken = await context.request.get(`${apiBase}/api/v1/security/runtime/emergency-stop`, { headers });
  check(revokedToken.status() === 401, `emergency stop did not revoke old token: ${revokedToken.status()}`);
  await login(page, username);
  await page.goto(`${base}/system/security-review`, { waitUntil: "domcontentloaded" });
  await page.locator('[data-testid="emergency-resume"]').waitFor({ timeout: 30000 });
  await page.fill('[data-testid="emergency-reason"]', "browser E2E reviewed recovery");
  const [recovery] = await Promise.all([
    page.waitForResponse((response) => response.url().endsWith("/api/v1/security/runtime/emergency-resume") &&
      response.request().method() === "POST"),
    page.click('[data-testid="emergency-resume"]'),
  ]);
  check(recovery.status() === 200, `emergency recovery: ${recovery.status()}`);
  await page.locator('[data-testid="emergency-stop"]').waitFor({ timeout: 15000 });
  const status = await context.request.get(`${apiBase}/api/v1/security/runtime/emergency-stop`, {
    headers: { Authorization: `Bearer ${await page.evaluate(() => localStorage.getItem("antifox_token"))}` },
  });
  check(status.ok() && (await status.json()).stopped === false, `emergency stop remained active: ${status.status()}`);
} finally {
  await browser.close();
  await new Promise((resolve) => fixture.close(resolve));
}

if (failures.length > 0) {
  console.error(`browser E2E failures:\n- ${failures.join("\n- ")}`);
  process.exit(1);
}
console.log("browser E2E: PASS");
