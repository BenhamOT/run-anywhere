package session

import (
	"regexp"
	"strings"
)

// Turning a caller's argv into a command line for the guest.
//
// The session protocol carries a command as a single string, because a single
// string is what the guest ultimately runs. A CLI, though, hands us a real
// argv — everything after `--` — and an argv flattened with plain spaces is
// not the same command. `bash -c 'echo one; echo two'` joined that way
// becomes the line `bash -c echo one; echo two`, which the guest shell reads
// as `bash -c echo` with $0="one", followed by two unrelated commands. It
// does not fail; it quietly does something else, which is the worst thing a
// sandbox surface can do with the command it was asked to run.
//
// Quoting each word on the way in is what makes `--` mean here what it means
// in docker and kubectl: these are the words of one command, not a fragment
// of shell source. A caller who wants shell syntax asks for a shell the same
// way they would there — `exec <name> -- sh -c 'a | b'` — and now gets it,
// because the script survives as one word.

// shellSafeWord matches words that need no quoting at all.
//
// Leaving them bare is not an optimisation. The command line is echoed back
// in the daemon's transcript, in `sandbox list` notices and in the contended
// queue's "another command is running (started 4m ago: …)" message, and a
// human reading `'pytest' '-q'` there sees what looks like an escaping bug.
// The set is the conservative POSIX one: anything a shell could treat as
// syntax falls through to shQuote.
var shellSafeWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// ShellCommand renders argv as one POSIX sh command line, quoting each word
// so the guest's shell splits it back into exactly the words given.
//
// Returns "" for no words. That is a meaningful answer rather than a
// degenerate one: it is how the CLI says "no command supplied", which is what
// restarting a managed process by name relies on to reuse the command the
// session already recorded.
func ShellCommand(words []string) string {
	out := make([]string, len(words))
	for i, w := range words {
		if shellSafeWord.MatchString(w) {
			out[i] = w
			continue
		}
		out[i] = shQuote(w)
	}
	return strings.Join(out, " ")
}

// shQuote single-quotes s for POSIX sh. Single quotes suspend every form of
// shell interpretation, so the only case needing care is a single quote in
// the input, which ends the run and is re-opened around an escaped one.
//
// This is the escaping primitive behind both ShellCommand and the
// RunAnywhere-authored process scripts in process.go, where the values are
// already restricted to a safe alphabet by ValidateProcessName. Keep it the
// only place quoting is implemented: a second copy is how one of them ends up
// subtly weaker than the other.
func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
