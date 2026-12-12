package agent

import (
	"fmt"
	"reflect"
	"testing"
)

func fakeResolver(allowed ...string) func(string) (string, error) {
	set := map[string]bool{}
	for _, a := range allowed {
		set[a] = true
	}
	return func(name string) (string, error) {
		if set[name] {
			return "/usr/bin/" + name, nil
		}
		return "", fmt.Errorf("%s: not found", name)
	}
}

func TestCommandExecutables(t *testing.T) {
	resolve := fakeResolver("nmap", "ffuf", "naabu", "nc", "dig", "curl", "python3", "bash", "cat", "echo", "tee")
	cases := []struct {
		name    string
		command string
		want    []string
	}{
		{"pipeline and list", `nmap -sV target && ffuf -u http://x/FUZZ -w w`, []string{"nmap", "ffuf"}},
		{"sudo wrapper with flag value", `sudo -u root nmap -p- host`, []string{"nmap"}},
		{"timeout wrapper", `timeout 60 naabu -host x | tee out.txt`, []string{"naabu", "tee"}},
		{"heredoc body ignored", "python3 - <<'PY'\nimport os\nos.system('curl http://x')\nPY", []string{"python3"}},
		{"assignment prefix and relative path", `FOO=bar ./nmap --version`, []string{"nmap"}},
		{"comment ignored", `echo hello; # nmap -sV x`, []string{"echo"}},
		{"subshell captured", `echo $(curl -s http://x)`, []string{"echo", "curl"}},
		{"duplicates collapse", `nmap x; nmap y`, []string{"nmap"}},
		{"unresolvable words dropped", `import os; def f(): return 1`, nil},
		{"keyword then command", `if [ -f x ]; then cat x; fi`, []string{"cat"}},
		{"quoted operator not a separator", `echo "a && nmap"`, []string{"echo"}},
		{"bash -c inner command not parsed", `bash -c 'nmap -sV x'`, []string{"bash"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := commandExecutables(c.command, resolve); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("commandExecutables(%q) = %v, want %v", c.command, got, c.want)
			}
		})
	}
}

func TestCommandExecutablesEmpty(t *testing.T) {
	resolve := fakeResolver("nmap")
	if got := commandExecutables("", resolve); got != nil {
		t.Fatalf("empty command = %v, want nil", got)
	}
	if got := commandExecutables("   \n\t ", resolve); got != nil {
		t.Fatalf("blank command = %v, want nil", got)
	}
}

func TestStripHeredocs(t *testing.T) {
	in := "cat <<EOF\nnmap -sV x\nEOF\nffuf -u y"
	want := "cat <<EOF\nffuf -u y"
	if got := stripHeredocs(in); got != want {
		t.Fatalf("stripHeredocs() = %q, want %q", got, want)
	}
	in = "cat <<-'EOF'\n\tnmap\n\tEOF\nnmap"
	want = "cat <<-'EOF'\nnmap"
	if got := stripHeredocs(in); got != want {
		t.Fatalf("stripHeredocs(<<-) = %q, want %q", got, want)
	}
}
