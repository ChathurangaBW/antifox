package server

import "testing"

func TestHostExecToolKind(t *testing.T) {
	for _, kind := range []string{"command", "script", "shell"} {
		if !hostExecToolKind(kind) {
			t.Fatalf("%q must be treated as host execution", kind)
		}
	}
	for _, kind := range []string{"", "http", "browser", "builtin", "COMMAND"} {
		if hostExecToolKind(kind) {
			t.Fatalf("%q must not be treated as host execution", kind)
		}
	}
}
