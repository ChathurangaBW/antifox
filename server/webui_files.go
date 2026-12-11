package server

import (
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// externalWebUI reads the operator-selected export on demand. The directory may
// be a symlink to a complete export; replacing that link activates a new export.
func externalWebUI() http.Handler {
	dir := os.Getenv("ANTIFOX_UI_DIR")
	if dir == "" {
		return nil
	}
	if !filepath.IsAbs(dir) {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "ANTIFOX_UI_DIR must be an absolute path", http.StatusServiceUnavailable)
		})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Pin one export for this request even if the operator switches the
		// configured link between resolving the page and opening its file.
		root, err := filepath.EvalSymlinks(dir)
		if err != nil {
			http.Error(w, "Frontend export unavailable", http.StatusServiceUnavailable)
			return
		}
		serveWebUI(webExportDir(root)).ServeHTTP(w, r)
	})
}

type webExportDir string

func (dir webExportDir) Open(name string) (fs.File, error) {
	if !fs.ValidPath(name) {
		return nil, fs.ErrInvalid
	}
	f, err := os.OpenInRoot(string(dir), filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fs.ErrNotExist
	}
	return f, nil
}

func serveWebUI(root fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p == "" {
			p = "index.html"
		}
		w.Header().Set("Cache-Control", webuiCacheControl(p))
		for _, name := range []string{p, p + "/index.html", p + ".html"} {
			info, err := fs.Stat(root, name)
			if err == nil && info.Mode().IsRegular() {
				http.ServeFileFS(w, r, root, name)
				return
			}
		}
		if strings.HasPrefix(p, "_next/") {
			w.Header().Set("Cache-Control", "no-store")
			http.NotFound(w, r)
			return
		}
		http.ServeFileFS(w, r, root, "index.html")
	})
}
