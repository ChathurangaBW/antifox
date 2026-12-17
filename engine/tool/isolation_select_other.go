//go:build !linux

package tool

// BubblewrapUsable is false outside Linux: neither boundary is implemented.
func BubblewrapUsable() bool { return false }

// NewFilesystemIsolation fails closed on platforms without a boundary.
func NewFilesystemIsolation(workspace string) (*ProcessIsolation, error) {
	return NewProcessIsolation(workspace)
}
