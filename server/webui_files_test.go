package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExternalWebUI(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		name = filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(name, target string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	write("first/index.html", "first frontend")
	write("first/tasks/detail/index.html", "layout preferences")
	write("first/_next/static/chunks/fixture.js", "fixture asset")
	write("first/api/tasks/index.html", "static API substitute")
	write("second/index.html", "second frontend")
	write("outside.txt", "private fixture")
	link("first/_next/static/private.txt", "../../../outside.txt")
	link("current", "first")
	link("next", "second")
	t.Setenv("ANTIFOX_UI_DIR", filepath.Join(dir, "current"))
	handler := (&Server{}).Handler()

	check := func(path, wantBody, wantCache string, wantStatus int) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != wantStatus || !strings.Contains(w.Body.String(), wantBody) ||
			w.Header().Get("Cache-Control") != wantCache {
			t.Fatalf("%s: status %d, cache %q, body %q", path, w.Code, w.Header().Get("Cache-Control"), w.Body.String())
		}
	}
	check("/", "first frontend", "no-cache", http.StatusOK)
	check("/tasks/detail", "layout preferences", "no-cache", http.StatusOK)
	check("/_next/static/chunks/fixture.js", "fixture asset", "public, max-age=31536000, immutable", http.StatusOK)
	check("/_next/static/private.txt", "404 page not found", "no-store", http.StatusNotFound)
	check("/api/tasks", "Not authorized", "", http.StatusUnauthorized)
	if err := os.Rename(filepath.Join(dir, "next"), filepath.Join(dir, "current")); err != nil {
		t.Fatal(err)
	}
	check("/", "second frontend", "no-cache", http.StatusOK)
	t.Log("external export switched without rebuilding or restarting; API routing and file confinement preserved")
}
