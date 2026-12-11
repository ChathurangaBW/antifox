package selfupdate

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"
)

func TestExtractBundledTools(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "pkg.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, content := range map[string]string{
		"antifox-v9-linux-arm64/antifox":                          "binary",
		"antifox-v9-linux-arm64/tools/nuclei":                     "nuclei-bin",
		"antifox-v9-linux-arm64/tools/VERSIONS.txt":               "nuclei=v3\n",
		"antifox-v9-linux-arm64/tools/licenses/nuclei-LICENSE.md": "license",
		"antifox-v9-linux-arm64/tools/../evil":                    "escape",
		"antifox-v9-linux-arm64/skills/x.md":                      "ignored",
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	dest := filepath.Join(t.TempDir(), "tools")
	if err := extractBundledTools(zipPath, dest); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"nuclei":                     "nuclei-bin",
		"VERSIONS.txt":               "nuclei=v3\n",
		"licenses/nuclei-LICENSE.md": "license",
	} {
		got, err := os.ReadFile(filepath.Join(dest, name))
		if err != nil || string(got) != want {
			t.Fatalf("%s: got %q err=%v want %q", name, got, err, want)
		}
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dest), "evil")); !os.IsNotExist(err) {
		t.Fatalf("path traversal entry was extracted, stat err=%v", err)
	}
}
