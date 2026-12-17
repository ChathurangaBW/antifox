//go:build !linux

package tool

import "errors"

// Landlock is a Linux-only boundary; other platforms keep the existing
// fail-closed behavior.
func LandlockAvailable() bool { return false }

func ApplyLandlock(string) error {
	return errors.New("landlock isolation is only supported on Linux")
}

func RunLandlockChild([]string) int { return 2 }
