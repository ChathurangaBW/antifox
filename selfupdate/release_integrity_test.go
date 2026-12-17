package selfupdate

import (
	"net/http"
	"net/url"
	"testing"
)

func TestAssetNameMatchesReleasePipeline(t *testing.T) {
	if got, want := AssetName("v2.1.37", "linux", "amd64"), "antifox-v2.1.37-linux-amd64.zip"; got != want {
		t.Fatalf("AssetName = %q, want %q", got, want)
	}
	if got := AssetName("v1", "darwin", "arm64"); got != "antifox-v1-darwin-arm64.zip" {
		t.Fatalf("AssetName darwin = %q", got)
	}
}

func TestFindAssetIsCaseInsensitive(t *testing.T) {
	release := &Release{Assets: []Asset{
		{Name: "antifox-v1-linux-amd64.zip", URL: "https://example.invalid/a"},
		{Name: "SHA256SUMS", URL: "https://example.invalid/sums"},
	}}
	if asset, ok := release.FindAsset("ANTIFOX-V1-LINUX-AMD64.ZIP"); !ok || asset.URL != "https://example.invalid/a" {
		t.Fatalf("case-insensitive lookup: %+v %v", asset, ok)
	}
	if _, ok := release.FindAsset("missing.zip"); ok {
		t.Fatal("missing asset reported present")
	}
}

func TestCheckURLRequiresHTTPSAndKnownHosts(t *testing.T) {
	parse := func(raw string) *url.URL {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if err := checkURL(parse("https://github.com/ChathurangaBW/antifox")); err != nil {
		t.Fatalf("GitHub HTTPS rejected: %v", err)
	}
	if err := checkURL(parse("https://GITHUB.COM/")); err != nil {
		t.Fatalf("host comparison must be case-insensitive: %v", err)
	}
	for _, rejected := range []string{
		"http://github.com/",
		"https://evil.example/",
		"https://github.com.evil.example/",
		"ftp://github.com/",
	} {
		if err := checkURL(parse(rejected)); err == nil {
			t.Errorf("accepted %q", rejected)
		}
	}
}

func TestParseSumsRejectsPoisonedLines(t *testing.T) {
	good := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  antifox-linux.zip"
	binary := "FEDCBA9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *antifox-darwin.zip"
	raw := good + "\n" + binary + "\n" +
		"not-a-digest  file.zip\n" +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef extra file.zip\n" +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n" +
		"\n"
	sums := parseSums(raw)
	if len(sums) != 2 {
		t.Fatalf("sums = %v", sums)
	}
	if sums["antifox-linux.zip"] != "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" {
		t.Fatalf("linux digest = %q", sums["antifox-linux.zip"])
	}
	if sums["antifox-darwin.zip"] != "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210" {
		t.Fatalf("binary-mode digest was not normalized: %q", sums["antifox-darwin.zip"])
	}
	if parseSums("") == nil {
		t.Fatal("empty manifest must return an empty map, not nil")
	}
}

func TestIsHexSHA256(t *testing.T) {
	valid := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if !isHexSHA256(valid) {
		t.Fatal("lowercase digest rejected")
	}
	if !isHexSHA256("ABCDEF0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789") {
		t.Fatal("mixed-case digest rejected")
	}
	for _, invalid := range []string{"", valid[:63], valid + "0", valid[:63] + "g", "zz" + valid[2:]} {
		if isHexSHA256(invalid) {
			t.Errorf("accepted %q", invalid)
		}
	}
}

func TestNewClientUsesExplicitProxyAndKeepsTLSVerification(t *testing.T) {
	t.Setenv("ANTIFOX_UPDATE_PROXY", "")
	t.Setenv("HTTPS_PROXY", "")
	direct := NewClient("")
	tr, ok := direct.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("direct client must not inherit an environment proxy: %+v", direct.Transport)
	}
	if direct.Timeout == 0 {
		t.Fatal("client must keep its overall timeout")
	}
	proxied := NewClient("http://127.0.0.1:3128")
	ptr, ok := proxied.Transport.(*http.Transport)
	if !ok || ptr.Proxy == nil {
		t.Fatal("explicit proxy was not installed")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://github.com/", nil)
	got, err := ptr.Proxy(req)
	if err != nil || got == nil || got.String() != "http://127.0.0.1:3128" {
		t.Fatalf("proxy URL = %v, %v", got, err)
	}
}
