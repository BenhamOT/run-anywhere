package session

import (
	"os/exec"
	"strings"
	"testing"
)

func TestShellCommand(t *testing.T) {
	tests := []struct {
		name  string
		words []string
		want  string
	}{
		{
			// No command at all: what "restart this process by name" sends.
			name:  "empty",
			words: nil,
			want:  "",
		},
		{
			// Ordinary words stay bare, so transcripts and queue notices
			// read like the command the caller typed.
			name:  "plain words unquoted",
			words: []string{"pytest", "-q"},
			want:  "pytest -q",
		},
		{
			name:  "paths and flags are safe",
			words: []string{"python3", "-u", "/app/server.py", "--port=8080"},
			want:  "python3 -u /app/server.py --port=8080",
		},
		{
			// The reported bug: a script argument must survive as ONE word,
			// or the guest shell re-reads it as source and runs `bash -c
			// echo` with $0="one".
			name:  "shell script argument stays one word",
			words: []string{"bash", "-c", "echo one; echo two; echo three"},
			want:  `bash -c 'echo one; echo two; echo three'`,
		},
		{
			// The README's own example, which used to be a syntax error.
			name:  "parentheses are shell syntax",
			words: []string{"python3", "-c", "print(40+2)"},
			want:  `python3 -c 'print(40+2)'`,
		},
		{
			name:  "pipes and redirects do not leak",
			words: []string{"sh", "-c", "cat /etc/hostname | tr a-z A-Z > /tmp/x"},
			want:  `sh -c 'cat /etc/hostname | tr a-z A-Z > /tmp/x'`,
		},
		{
			// Expansion belongs to the guest shell only when asked for.
			name:  "dollar is quoted",
			words: []string{"echo", "$HOME"},
			want:  `echo '$HOME'`,
		},
		{
			name:  "backticks are quoted",
			words: []string{"echo", "`id`"},
			want:  "echo '`id`'",
		},
		{
			name:  "empty word survives as an argument",
			words: []string{"printf", "%s|", ""},
			want:  `printf '%s|' ''`,
		},
		{
			// The one case the quoting itself has to think about.
			name:  "single quote in a word",
			words: []string{"pytest", "-k", "it's or that's"},
			want:  `pytest -k 'it'\''s or that'\''s'`,
		},
		{
			name:  "quote-only word",
			words: []string{"echo", "'"},
			want:  `echo ''\'''`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ShellCommand(tt.words); got != tt.want {
				t.Errorf("ShellCommand(%q)\n got: %s\nwant: %s", tt.words, got, tt.want)
			}
		})
	}
}

// TestShellCommandRoundTrip is the assertion that actually matters: a real
// POSIX shell, handed the rendered line, must split it back into exactly the
// words we started with. A table test only proves we produce the string we
// expected to produce; this proves the string means what we think it means.
//
// It runs against the host's /bin/sh rather than a guest, because the
// property under test is the shell's, not the sandbox's.
func TestShellCommandRoundTrip(t *testing.T) {
	argvs := [][]string{
		{"pytest", "-q"},
		{"bash", "-c", "echo one; echo two; echo three"},
		{"python3", "-c", "print(40+2)"},
		{"echo", "$HOME", "`id`", "$(whoami)"},
		{"pytest", "-k", "it's or that's"},
		{"echo", "a b", "", "c\td", "*", "~", "\\", "\"quoted\""},
		{"echo", "semi;colon", "amp&&and", "pipe|pipe", "(paren)", "{brace}"},
		{"echo", "new\nline"},
	}

	for _, argv := range argvs {
		// Print each argument NUL-separated so the comparison cannot be
		// confused by whitespace inside an argument.
		line := ShellCommand(append([]string{"printf", `%s\0`}, argv...))
		out, err := exec.Command("/bin/sh", "-c", line).Output()
		if err != nil {
			t.Fatalf("argv %q rendered to %s: %v", argv, line, err)
		}
		got := strings.Split(string(out), "\x00")
		got = got[:len(got)-1] // trailing separator
		if len(got) != len(argv) {
			t.Fatalf("argv %q rendered to %s\n split into %d words %q, want %d",
				argv, line, len(got), got, len(argv))
		}
		for i := range argv {
			if got[i] != argv[i] {
				t.Errorf("argv %q rendered to %s\n word %d = %q, want %q",
					argv, line, i, got[i], argv[i])
			}
		}
	}
}

// TestShellCommandNoBareMetacharacters guards the invariant behind the
// unquoted fast path: a word is left bare only when the shell cannot read
// anything in it as syntax. If shellSafeWord ever grows a character that
// means something to sh, this fails.
func TestShellCommandNoBareMetacharacters(t *testing.T) {
	for _, meta := range []string{
		" ", "\t", "\n", ";", "&", "|", "<", ">", "(", ")", "$", "`", `\`,
		`"`, "'", "*", "?", "[", "]", "{", "}", "~", "#", "!", "\x00",
	} {
		word := "safe" + meta + "safe"
		got := ShellCommand([]string{word})
		if !strings.HasPrefix(got, "'") {
			t.Errorf("word %q containing metacharacter %q was left unquoted: %s", word, meta, got)
		}
	}
}
