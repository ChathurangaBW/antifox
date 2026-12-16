package tool

import (
	"strings"
	"testing"
)

func envValue(env []string, key string) string {
	for _, kv := range env {
		if strings.HasPrefix(kv, key+"=") {
			return kv[len(key)+1:]
		}
	}
	return ""
}

func countKey(env []string, key string) int {
	n := 0
	for _, kv := range env {
		if strings.HasPrefix(kv, key+"=") {
			n++
		}
	}
	return n
}

// Ported from Norma's TestWithEnvNonInteractiveDefaults, plus the case that
// matters in this deployment: an operator-exported pager must not leak through.
func TestWithEnvNonInteractiveDefaults(t *testing.T) {
	t.Setenv("PAGER", "less")
	env := withEnv(nil)
	want := map[string]string{
		"PAGER": "cat", "GIT_PAGER": "cat", "SYSTEMD_PAGER": "cat",
		"DEBIAN_FRONTEND": "noninteractive",
	}
	for k, v := range want {
		if got := envValue(env, k); got != v {
			t.Fatalf("%s=%q, want %q", k, got, v)
		}
	}
	if n := countKey(env, "PAGER"); n != 1 {
		t.Fatalf("inherited PAGER not dropped: %d entries", n)
	}
	host := withEnv([]string{"PAGER=more", "HTTP_PROXY=http://127.0.0.1:8788"})
	if got := envValue(host, "PAGER"); got != "more" {
		t.Fatalf("host override lost: PAGER=%q", got)
	}
	if got := envValue(host, "HTTP_PROXY"); got != "http://127.0.0.1:8788" {
		t.Fatalf("host var lost: HTTP_PROXY=%q", got)
	}
	if got := envValue(host, "GIT_PAGER"); got != "cat" {
		t.Fatalf("default must still apply when the host is silent: GIT_PAGER=%q", got)
	}
	if n := countKey(host, "PAGER"); n != 1 {
		t.Fatalf("duplicate PAGER entries: %d", n)
	}
}

func TestWithEnvExcludesControllerCredentials(t *testing.T) {
	t.Setenv("ANTIFOX_PG_DSN", "synthetic-dsn")
	t.Setenv("OPENAI_API_KEY", "synthetic-key")
	t.Setenv("PGPASSWORD", "synthetic-password")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:3128")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("GOOGLE_CLOUD_PROJECT", "fixture-project")
	env := withEnv([]string{"ANTIFOX_PG_DSN=override", "PGPASSWORD=override",
		"HTTP_PROXY=http://127.0.0.1:8788", "CUSTOM_TOKEN=explicit-tool-token"})
	for _, key := range []string{"ANTIFOX_PG_DSN", "OPENAI_API_KEY", "PGPASSWORD"} {
		if countKey(env, key) != 0 {
			t.Errorf("%s leaked to tool environment", key)
		}
	}
	if envValue(env, "HTTP_PROXY") != "http://127.0.0.1:8788" ||
		envValue(env, "CUSTOM_TOKEN") != "explicit-tool-token" ||
		envValue(env, "AWS_REGION") != "eu-west-1" ||
		envValue(env, "GOOGLE_CLOUD_PROJECT") != "fixture-project" {
		t.Fatal("explicit tool settings were lost")
	}
}
