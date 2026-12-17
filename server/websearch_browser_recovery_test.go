//go:build browserintegration

package server

import (
	"context"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"antifox/agent"
	"antifox/db"
	"antifox/security/processenv"
)

// Opt-in: run only with a fresh disposable database and a current static UI
// export. No live provider, feed puller or network search is used.
func TestDisposableBrowserSearchAndFeedCredentialRecovery(t *testing.T) {
	dsn := os.Getenv("ANTIFOX_PG_DSN")
	uiDir := os.Getenv("ANTIFOX_WEBSEARCH_BROWSER_UI")
	chrome := os.Getenv("TEST_CHROMIUM_PATH")
	playwright := os.Getenv("PLAYWRIGHT_PATH")
	if dsn == "" || uiDir == "" || chrome == "" || playwright == "" {
		t.Skip("requires isolated browser runner, static export and disposable PostgreSQL")
	}
	if !strings.Contains(dsn, "antifox_websearch_browser_") {
		t.Fatal("refusing a browser recovery test without a named disposable database")
	}
	if _, err := os.Stat(filepath.Join(uiDir, "system/settings/index.html")); err != nil {
		t.Fatalf("build the current static export before browser testing: %v", err)
	}
	t.Setenv("ANTIFOX_UI_DIR", uiDir)
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	original := "synthetic-search-original-browser"
	if err := m.SetWebSearch(true, "brave-free", &original, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	foreign, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	foreignSearch, err := foreign.secretBox.Seal("synthetic-foreign-search-browser")
	if err != nil {
		t.Fatal(err)
	}
	foreignFeed, err := foreign.secretBox.Seal("synthetic-foreign-feed-browser")
	if err != nil {
		t.Fatal(err)
	}
	_ = foreign.Close()
	if err := m.pg.SetSetting(settingBraveKey, foreignSearch); err != nil {
		t.Fatal(err)
	}
	_ = m.Close()

	restarted, err := NewManager(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer restarted.Close()
	s := New(ctx, restarted, t.TempDir(), dir)
	admin, err := restarted.pg.CreateRBACUser("search-browser-recovery-fixture", "",
		"synthetic-unusable-hash", true, []string{db.RBACRoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restarted.pg.DeleteRBACUser(admin.ID) }()
	token, err := signJWT(s.jwtKey, admin.ID, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	source, err := restarted.pg.CreateSecuritySource("browser-recovery-feed", "misp",
		"https://example.invalid/review-only", foreignFeed, admin.ID, admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = restarted.pg.Exec(`DELETE FROM audit_logs WHERE category='security'
			AND detail->>'source_id'=$1`, source.ID)
		_, _ = restarted.pg.Exec(`DELETE FROM sec_sources WHERE id=$1`, source.ID)
	}()
	server := httptest.NewServer(s.Handler())
	defer server.Close()

	script := `const { chromium } = require(process.env.PLAYWRIGHT_PATH);
(async () => {
 const browser = await chromium.launch({headless:true,executablePath:process.env.TEST_CHROMIUM_PATH,args:['--no-sandbox']});
 try {
  const page = await browser.newPage(); const base=process.env.FIXTURE_URL;
  const errors=[], external=[], settingsResponses=[];
  page.on('pageerror', e=>errors.push(e.message));
  page.on('response', r=>{if(r.url().endsWith('/api/settings')) settingsResponses.push(r.status())});
  await page.addInitScript(token=>{
   localStorage.setItem('antifox_token',token);
   localStorage.setItem('antifox-lang','en-US');
   document.cookie='antifox_token='+encodeURIComponent(token)+'; path=/';
  },process.env.FIXTURE_TOKEN);
  await page.route('**/*',route=>{
   if(new URL(route.request().url()).origin!==base){external.push(route.request().url());return route.abort()}
   return route.continue();
  });
  await page.goto(base+'/system/settings/');
  await page.getByText('Web Search',{exact:true}).waitFor();
  const diagnostic=await page.evaluate(async ()=>{
   const h={Authorization:'Bearer '+localStorage.getItem('antifox_token')};
   const [a,b,c]=await Promise.all(['/api/settings','/api/rbac/me','/api/v1/security/intel/sources'].map(p=>fetch(p,{headers:h})));
   const source=await c.json(),me=await b.json();
   return {settings:a.status,rbac:b.status,sources:c.status,
    permissions:me.permissions?.filter(p=>p.startsWith('security:')),
    feed:source.sources?.map(s=>({name:s.name,unreadable:s.auth_token_unreadable}))};
  });
  if(diagnostic.settings!==200||diagnostic.rbac!==200||diagnostic.sources!==200||
     !diagnostic.permissions?.includes('security:write')||
     diagnostic.feed?.[0]?.unreadable!==(process.env.FIXTURE_PHASE==='recover'))
   throw Error('fixture API did not report recoverable credentials: '+JSON.stringify(diagnostic));
  await page.getByText('Optional intelligence sources',{exact:true}).waitFor();
  const feed=page.getByText('browser-recovery-feed · misp').locator('..');
  await feed.waitFor();
  const key=page.locator('#brave-key');
  if(process.env.FIXTURE_PHASE==='recover'){
   await feed.getByText(/Saved credential cannot be decrypted/).waitFor();
   if(await page.locator('#web-search').getAttribute('data-state')!=='unchecked')throw Error('selected provider enabled with wrong key');
   if((await page.locator('body').innerText()).includes('synthetic-foreign-'))throw Error('credential leaked to browser');
   await key.fill('synthetic-browser-replacement');
   await Promise.all([
    page.waitForResponse(r=>r.url().endsWith('/api/settings')&&r.request().method()==='PUT'&&r.status()===200),
    key.locator('..').getByRole('button',{name:'Save'}).click()
   ]);
   await page.getByText(/This provider's saved key cannot be decrypted/).waitFor({state:'hidden'});
   if(await page.locator('#web-search').getAttribute('data-state')!=='unchecked')throw Error('credential repair activated search');
   const replace=feed.locator('input[type=password]');
   await replace.fill('synthetic-feed-browser-replacement');
   await Promise.all([
    page.waitForResponse(r=>r.url().includes('/api/v1/security/intel/sources/')&&r.request().method()==='PUT'&&r.status()===200),
    feed.getByRole('button',{name:'Save'}).click()
   ]);
   await feed.getByText('Credential saved · Inactive: no puller configured').waitFor();
   if(await feed.getByText(/Saved credential cannot be decrypted/).count())throw Error('feed recovery warning remained');
   await Promise.all([
    page.waitForResponse(r=>r.url().endsWith('/api/settings')&&r.request().method()==='PUT'&&r.status()===200),
    page.locator('#web-search').click()
   ]);
   if(await page.locator('#web-search').getAttribute('data-state')!=='checked')throw Error('explicit enable failed');
  }else if(process.env.FIXTURE_PHASE==='failed-rebuild'){
   if(await page.locator('#web-search').getAttribute('data-state')!=='checked')throw Error('recovered search was disabled');
   await key.fill('synthetic-must-not-persist-browser');
   await Promise.all([
    page.waitForResponse(r=>r.url().endsWith('/api/settings')&&r.request().method()==='PUT'&&r.status()===500),
    key.locator('..').getByRole('button',{name:'Save'}).click()
   ]);
   if(await key.inputValue()!=='synthetic-must-not-persist-browser')throw Error('failed rebuild cleared form input');
   if(await page.locator('#web-search').getAttribute('data-state')!=='checked')throw Error('failed rebuild disabled search');
  }else{
   if(await page.locator('#web-search').getAttribute('data-state')!=='checked')throw Error('restored search was disabled');
   await key.fill('synthetic-after-failure-browser');
   await Promise.all([
    page.waitForResponse(r=>r.url().endsWith('/api/settings')&&r.request().method()==='PUT'&&r.status()===200),
    key.locator('..').getByRole('button',{name:'Save'}).click()
   ]);
   if(await key.inputValue()!=='')throw Error('successful retry left credential in input');
   if(await page.locator('#web-search').getAttribute('data-state')!=='checked')throw Error('successful retry changed switch');
  }
  if(errors.length||external.length)throw Error(JSON.stringify({errors,external}));
  console.log('PASS: '+process.env.FIXTURE_PHASE+' UI credential state; settings='+settingsResponses.join(','));
 } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exit(1)});`
	file := filepath.Join(t.TempDir(), "search-recovery.cjs")
	if err := os.WriteFile(file, []byte(script), 0600); err != nil {
		t.Fatal(err)
	}
	runBrowser := func(phase string) {
		t.Helper()
		cmd := exec.Command("node", file)
		cmd.Env = append(processenv.Inherited(os.Environ()),
			"FIXTURE_URL="+server.URL, "FIXTURE_TOKEN="+token, "FIXTURE_PHASE="+phase,
			"PLAYWRIGHT_PATH="+playwright, "TEST_CHROMIUM_PATH="+chrome)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("browser %s: %v: %s", phase, err, out)
		}
		t.Logf("%s", out)
	}
	runBrowser("recover")
	stored, _, err := restarted.pg.GetSetting(settingBraveKey)
	if err != nil || stored == foreignSearch || !strings.HasPrefix(stored, "enc:v1:") {
		t.Fatalf("browser repair was not sealed: %v", err)
	}
	if on, backend, brave, _, _, _ := restarted.WebSearch(); !on ||
		backend != "brave-free" || brave != "synthetic-browser-replacement" {
		t.Fatal("search was not explicitly recovered")
	}
	if feed, err := restarted.SourceAuthToken(source.ID); err != nil || feed != "synthetic-feed-browser-replacement" {
		t.Fatalf("feed credential did not recover: %v", err)
	}
	// This is the only preflight failure path of applyLLM: constructing an
	// invalid active provider. It must reject a subsequent UI rotation.
	s.cfgMu.Lock()
	s.llmOn = true
	s.llmCfg = agent.Config{Format: "invalid-provider"}
	s.cfgMu.Unlock()
	runBrowser("failed-rebuild")
	afterFailure, _, err := restarted.pg.GetSetting(settingBraveKey)
	if err != nil || afterFailure != stored {
		t.Fatalf("failed agent rebuild changed stored ciphertext: %v", err)
	}
	if on, backend, brave, _, _, _ := restarted.WebSearch(); !on ||
		backend != "brave-free" || brave != "synthetic-browser-replacement" {
		t.Fatal("failed rebuild changed selected search settings")
	}
	s.cfgMu.Lock()
	s.llmOn = false
	s.cfgMu.Unlock()
	runBrowser("retry-after-failure")
	if on, backend, brave, _, _, _ := restarted.WebSearch(); !on ||
		backend != "brave-free" || brave != "synthetic-after-failure-browser" {
		t.Fatal("search did not recover after agent configuration was repaired")
	}
	var enabled bool
	if err := restarted.pg.QueryRow(`SELECT enabled FROM sec_sources WHERE id=$1`, source.ID).Scan(&enabled); err != nil || enabled {
		t.Fatalf("fixture source was unexpectedly activated: %v", err)
	}
}
