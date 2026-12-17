package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFeedSchedulerIntervalIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want time.Duration
	}{
		{"", 0},
		{"   ", 0},
		{"not-a-duration", 0},
		{"10s", 0},
		{"29.999s", 0},
		{"30s", 30 * time.Second},
		{"5m", 5 * time.Minute},
		{" 2h ", 2 * time.Hour},
	} {
		t.Setenv("ANTIFOX_FEED_SCHEDULER_INTERVAL", tc.env)
		if got := feedSchedulerInterval(); got != tc.want {
			t.Errorf("interval(%q) = %v, want %v", tc.env, got, tc.want)
		}
	}
}

func TestValidateInterceptRuleReq(t *testing.T) {
	valid := interceptRuleReq{Name: "fixture", MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash", Action: "ask"}
	if err := validateInterceptRuleReq(valid); err != nil {
		t.Fatalf("valid rule rejected: %v", err)
	}
	for _, tc := range []struct {
		name    string
		change  func(*interceptRuleReq)
		wantErr bool
	}{
		{"valid regex", func(r *interceptRuleReq) { r.MatchType = "regex"; r.Pattern = `^rm\s+-rf` }, false},
		{"empty name", func(r *interceptRuleReq) { r.Name = "" }, true},
		{"bad match target", func(r *interceptRuleReq) { r.MatchTarget = "tool_output" }, true},
		{"bad match type", func(r *interceptRuleReq) { r.MatchType = "glob" }, true},
		{"empty pattern", func(r *interceptRuleReq) { r.Pattern = "" }, true},
		{"bad action", func(r *interceptRuleReq) { r.Action = "run" }, true},
		{"invalid regex", func(r *interceptRuleReq) { r.MatchType = "regex"; r.Pattern = "(" }, true},
	} {
		req := valid
		tc.change(&req)
		err := validateInterceptRuleReq(req)
		if tc.wantErr && err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("%s: rejected: %v", tc.name, err)
		}
	}
}

func TestClientIPPrecedence(t *testing.T) {
	make := func(remote string, headers map[string]string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}
	if got := clientIP(make("192.0.2.10:5555", nil)); got != "192.0.2.10" {
		t.Fatalf("remote addr: %q", got)
	}
	if got := clientIP(make("192.0.2.10:5555", map[string]string{"X-Real-IP": "198.51.100.4"})); got != "198.51.100.4" {
		t.Fatalf("real ip: %q", got)
	}
	if got := clientIP(make("192.0.2.10:5555", map[string]string{"X-Forwarded-For": " 203.0.113.5 , 10.0.0.1"})); got != "203.0.113.5" {
		t.Fatalf("first forwarded hop: %q", got)
	}
	if got := clientIP(make("192.0.2.10:5555", map[string]string{"X-Forwarded-For": "203.0.113.5", "X-Real-IP": "198.51.100.4"})); got != "203.0.113.5" {
		t.Fatalf("forwarded-for must win: %q", got)
	}
	if got := clientIP(make("bare-host", nil)); got != "bare-host" {
		t.Fatalf("host without a port: %q", got)
	}
}
