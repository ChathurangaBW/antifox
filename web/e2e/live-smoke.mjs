// Read-only authenticated smoke against a running deployment.
//   ANTIFOX_LIVE_URL, ANTIFOX_LIVE_USER, ANTIFOX_LIVE_PASSWORD
// It never mutates data beyond the login itself and reports console/page errors.
import { chromium } from "playwright";

const base = process.env.ANTIFOX_LIVE_URL;
const username = process.env.ANTIFOX_LIVE_USER;
const password = process.env.ANTIFOX_LIVE_PASSWORD;
if (!base || !username || !password) {
  console.error("ANTIFOX_LIVE_URL, ANTIFOX_LIVE_USER and ANTIFOX_LIVE_PASSWORD are required");
  process.exit(2);
}

const routes = [
  ["/function/tasks", "tasks"],
  ["/function/findings", "findings"],
  ["/function/assets", "assets"],
  ["/function/traffic", "traffic"],
  ["/system/security-review", "security-review"],
  ["/system/settings", "settings"],
  ["/system/rbac", "rbac"],
  ["/system/tools", "tools"],
  ["/system/mcp", "mcp"],
  ["/system/llm", "llm"],
  ["/system/skills", "skills"],
  ["/system/knowledge", "knowledge"],
  ["/system/reports", "reports"],
];

const failures = [];
const browser = await chromium.launch();
try {
  const context = await browser.newContext();
  const page = await context.newPage();
  page.setDefaultNavigationTimeout(60000);
  page.on("pageerror", (error) => failures.push(`page error: ${error.message}`));
  page.on("console", (message) => {
    if (message.type() === "error") failures.push(`console error: ${message.text()}`);
  });
  page.on("response", (response) => {
    if (response.status() >= 400) failures.push(`HTTP ${response.status()}: ${response.url()}`);
  });
  await page.goto(`${base}/login`, { waitUntil: "domcontentloaded" });
  await page.fill("#username", username);
  await page.fill("#password", password);
  await page.click('button[type="submit"]');
  await page.waitForURL(/\/function\/tasks\/?$/, { timeout: 30000 });
  console.log("live smoke: authenticated login OK");
  for (const [route, name] of routes) {
    await page.goto(`${base}${route}`, { waitUntil: "domcontentloaded" });
    // A page with a poller never reaches networkidle; the body check below still applies.
    await page.waitForLoadState("networkidle", { timeout: 30000 }).catch(() => undefined);
    const body = await page.locator("body").innerText();
    if (/sign in|login|unauthorized/i.test(body) && !body.includes(name)) {
      failures.push(`${route}: rendered the login flow instead of the page`);
    }
    if (body.trim().length < 20) failures.push(`${route}: empty rendering`);
    console.log(`live smoke: ${route} rendered (${body.length} chars)`);
  }
  const search = await page.request.get(`${base}/api/settings`);
  if (!search.ok()) failures.push(`settings API: HTTP ${search.status()}`);
  else {
    const settings = await search.json();
    if (!("web_search_backend" in settings) || !("searxng_url" in settings)) {
      failures.push("web search settings are missing from the live configuration");
    } else {
      console.log(`live smoke: web search backend=${settings.web_search_backend}`);
    }
  }
} finally {
  await browser.close();
}

if (failures.length > 0) {
  console.error(`live smoke failures:\n- ${failures.join("\n- ")}`);
  process.exit(1);
}
console.log("live smoke: PASS");
