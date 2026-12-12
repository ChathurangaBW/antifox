package agent

import (
	"os/exec"
	"path/filepath"
	"strings"
)

// CommandExecutables returns the executable names a shell command invokes,
// keeping only names that resolve on PATH. It is deliberately conservative:
// heredoc bodies, comments and quoted arguments are not treated as commands,
// and anything that is not an executable (shell keywords, Python statements,
// assignments) is dropped by the PATH check. The result is deduplicated and
// order-preserving.
func CommandExecutables(command string) []string {
	return commandExecutables(command, exec.LookPath)
}

// commandExecutables is CommandExecutables with an injectable resolver so tests
// do not depend on the host's installed tools.
func commandExecutables(command string, resolve func(string) (string, error)) []string {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, segment := range shellSegments(stripHeredocs(command)) {
		name := segmentExecutable(segment)
		if name == "" || seen[name] {
			continue
		}
		if _, err := resolve(name); err != nil {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	return out
}

// shellKeywords are reserved words or builtins that can lead a shell segment
// but are not external executables.
var shellKeywords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true,
	"for": true, "while": true, "until": true, "do": true, "done": true,
	"case": true, "esac": true, "function": true, "select": true, "time": true,
	"in": true, "return": true, "exit": true, "export": true, "set": true,
	"unset": true, "source": true, "local": true, "declare": true, "readonly": true,
	"shift": true, "trap": true, "wait": true, "break": true, "continue": true,
	"{": true, "}": true, "(": true, ")": true, "((": true, "))": true,
	"[[": true, "]]": true, "[": true, "]": true, "!": true,
}

// wrappers run another command; their own name is not the tool being used.
// argFlags lists flags that consume the following token.
var wrappers = map[string]map[string]bool{
	"sudo":    {"-u": true, "-g": true, "-p": true, "-C": true, "-h": true, "-t": true},
	"env":     {"-u": true, "-C": true, "-S": true},
	"timeout": {"-s": true, "-k": true, "--signal": true, "--kill-after": true},
	"nohup":   {},
	"command": {},
	"exec":    {},
	"builtin": {},
	"nice":    {"-n": true},
	"ionice":  {"-c": true, "-n": true, "-t": true},
	"stdbuf":  {"-i": true, "-o": true, "-e": true},
	"xargs":   {"-I": true, "-n": true, "-P": true, "-d": true, "-s": true, "-L": true},
}

// segmentExecutable picks the command word of one simple command, unwrapping
// sudo/env/timeout-style prefixes and skipping variable assignments.
func segmentExecutable(segment string) string {
	words := splitShellWords(segment)
	for i := 0; i < len(words); {
		w := words[i]
		if w == "" || isAssignment(w) {
			i++
			continue
		}
		if shellKeywords[w] {
			i++
			continue
		}
		if flags, ok := wrappers[w]; ok {
			i++
			// timeout takes a duration before the command.
			if w == "timeout" && i < len(words) && !strings.HasPrefix(words[i], "-") {
				i++
			}
			for i < len(words) {
				if !strings.HasPrefix(words[i], "-") {
					break
				}
				flag := words[i]
				i++
				if flags[flag] && i < len(words) {
					i++
				}
			}
			continue
		}
		if strings.HasPrefix(w, "-") {
			// A stray flag (e.g. from a split subshell) is not a command.
			return ""
		}
		return filepath.Base(w)
	}
	return ""
}

// isAssignment reports whether w is a leading NAME=value environment assignment.
func isAssignment(w string) bool {
	eq := strings.IndexByte(w, '=')
	if eq <= 0 {
		return false
	}
	name := w[:eq]
	for i, r := range name {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (i > 0 && r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

// stripHeredocs removes heredoc bodies so embedded scripts are not parsed as
// shell commands. It handles <<WORD, <<'WORD', <<"WORD" and <<-WORD, one
// heredoc per line, which covers the usual `bash <<'EOF'` / `python3 <<EOF`
// forms.
func stripHeredocs(command string) string {
	lines := strings.Split(command, "\n")
	var out []string
	var terminator string
	stripTabs := false
	for _, line := range lines {
		if terminator != "" {
			check := line
			if stripTabs {
				check = strings.TrimLeft(check, "\t")
			}
			if strings.TrimSpace(check) == terminator {
				terminator = ""
			}
			continue // drop the body and the terminator line
		}
		out = append(out, line)
		word, tabs, ok := heredocStart(line)
		if ok {
			terminator, stripTabs = word, tabs
		}
	}
	return strings.Join(out, "\n")
}

// heredocStart detects a heredoc introducer in one line and returns its
// terminator word.
func heredocStart(line string) (word string, stripTabs bool, ok bool) {
	inSingle, inDouble := false, false
	for i := 0; i+1 < len(line); i++ {
		c := line[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case c == '#' && !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t'):
			return "", false, false // comment: ignore the rest of the line
		case c == '<' && line[i+1] == '<' && !inSingle && !inDouble:
			j := i + 2
			if j < len(line) && line[j] == '-' {
				stripTabs = true
				j++
			}
			for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
				j++
			}
			start := j
			if j < len(line) && (line[j] == '\'' || line[j] == '"') {
				quote := line[j]
				j++
				start = j
				for j < len(line) && line[j] != quote {
					j++
				}
			} else {
				for j < len(line) && !strings.ContainsRune(" \t'\"", rune(line[j])) {
					j++
				}
			}
			if j == start {
				return "", false, false
			}
			return line[start:j], stripTabs, true
		}
	}
	return "", false, false
}

// shellSegments splits a command into simple-command segments on the shell
// operators that start a new command, honouring quotes. Comments are removed.
func shellSegments(command string) []string {
	var segments []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segments = append(segments, s)
		}
		cur.Reset()
	}
	for i := 0; i < len(command); i++ {
		c := command[i]
		switch {
		case c == '\\' && !inSingle && i+1 < len(command):
			cur.WriteByte(c)
			i++
			cur.WriteByte(command[i])
		case c == '\'' && !inDouble:
			inSingle = !inSingle
			cur.WriteByte(c)
		case c == '"' && !inSingle:
			inDouble = !inDouble
			cur.WriteByte(c)
		case !inSingle && !inDouble && (c == ';' || c == '|' || c == '&' || c == '\n' || c == '(' || c == ')'):
			flush()
		case !inSingle && !inDouble && c == '#' && (i == 0 || command[i-1] == ' ' || command[i-1] == '\t'):
			// Comment: skip to end of line.
			for i < len(command) && command[i] != '\n' {
				i++
			}
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return segments
}

// splitShellWords splits one segment into words, honouring single/double quotes
// and backslash escapes. It is a lexical split, not a shell expansion.
func splitShellWords(segment string) []string {
	var words []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		switch {
		case c == '\\' && !inSingle && i+1 < len(segment):
			i++
			cur.WriteByte(segment[i])
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case (c == ' ' || c == '\t') && !inSingle && !inDouble:
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return words
}
