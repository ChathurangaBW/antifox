package tool

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// workspaceFiles retains the legacy filesystem behavior outside isolated
// worker runs. Inside one it uses an OS-rooted handle, so a worker-created
// symlink cannot make the controller open a file outside the engagement.
type workspaceFiles struct {
	root *os.Root
}

func openWorkspaceFiles(ctx context.Context, tc *ToolContext, path string) (workspaceFiles, string, error) {
	return openScopedFiles(ProcessIsolationFrom(ctx), resolvePath(tc, path))
}

func openScopedFiles(isolation *ProcessIsolation, path string) (workspaceFiles, string, error) {
	if isolation == nil {
		return workspaceFiles{}, path, nil
	}
	if isolation.workspace == "" {
		return workspaceFiles{}, "", errors.New("worker isolation has no workspace")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(isolation.workspace, path)
	}
	name, err := filepath.Rel(isolation.workspace, path)
	if err != nil || !filepath.IsLocal(name) {
		return workspaceFiles{}, "", errors.New("file path is outside the engagement workspace")
	}
	root, err := os.OpenRoot(isolation.workspace)
	return workspaceFiles{root}, name, err
}

func (f workspaceFiles) close() {
	if f.root != nil {
		_ = f.root.Close()
	}
}

func (f workspaceFiles) stat(name string) (fs.FileInfo, error) {
	if f.root != nil {
		return f.root.Stat(name)
	}
	return os.Stat(name)
}

func (f workspaceFiles) readFile(name string) ([]byte, error) {
	if f.root != nil {
		return f.root.ReadFile(name)
	}
	return os.ReadFile(name)
}

func (f workspaceFiles) writeFile(name string, data []byte, mode fs.FileMode) error {
	if f.root != nil {
		return f.root.WriteFile(name, data, mode)
	}
	return os.WriteFile(name, data, mode)
}

func (f workspaceFiles) mkdirAll(name string, mode fs.FileMode) error {
	if f.root != nil {
		return f.root.MkdirAll(name, mode)
	}
	return os.MkdirAll(name, mode)
}

func (f workspaceFiles) readDir(name string) ([]fs.DirEntry, error) {
	if f.root != nil {
		return fs.ReadDir(f.root.FS(), filepath.ToSlash(name))
	}
	return os.ReadDir(name)
}

func (f workspaceFiles) walkDir(name string, visit fs.WalkDirFunc) error {
	if f.root != nil {
		return fs.WalkDir(f.root.FS(), filepath.ToSlash(name), visit)
	}
	return filepath.WalkDir(name, visit)
}

func (f workspaceFiles) displayPath(name string) string {
	if f.root != nil {
		return filepath.Join(f.root.Name(), name)
	}
	return name
}
