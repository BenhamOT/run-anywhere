package main

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"runanywhere/internal/session"
)

// splitShellWords asks a real POSIX shell to split a command line, which is
// the only honest way to check the quoting: the string is meant to be pasted
// into a shell, so the shell decides what it means.
func splitShellWords(t *testing.T, line string) []string {
	t.Helper()
	out, err := exec.Command("/bin/sh", "-c", `printf '%s\0' `+line).Output()
	if err != nil {
		t.Fatalf("shell could not parse %s: %v", line, err)
	}
	words := strings.Split(string(out), "\x00")
	return words[:len(words)-1] // trailing separator
}

// parseStartCommand runs the printed StartCommand back through the very flag
// parsing `sandbox start` uses, and returns the spec it produces.
func parseStartCommand(t *testing.T, line string) session.Spec {
	t.Helper()
	words := splitShellWords(t, line)
	if len(words) < 3 || words[0] != "runanywhere" || words[1] != "sandbox" || words[2] != "start" {
		t.Fatalf("start command should invoke `runanywhere sandbox start`, got %q", words)
	}
	args := words[3:]

	// `--approved=` is consumed by cmdSandboxStart itself, not by specFlags,
	// so strip it the same way — and check it while we are here.
	var approved string
	kept := args[:0:0]
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--approved="); ok {
			approved = v
			continue
		}
		kept = append(kept, a)
	}

	fs := flag.NewFlagSet("sandbox start", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	sf := specFlags(fs)
	dir, err := parseWithDir(fs, kept, false)
	if err != nil {
		t.Fatalf("printed command does not parse: %s: %v", line, err)
	}
	spec, err := sf.build(dir)
	if err != nil {
		t.Fatalf("printed command does not build a spec: %s: %v", line, err)
	}
	if approved != "" && approved != spec.Digest() {
		t.Errorf("printed --approved=%s does not match the digest the printed flags produce (%s)\n  command: %s",
			approved, spec.Digest(), line)
	}
	return spec
}

// TestStartCommandRoundTrip is the guard against approval-legibility drift:
// the command a human is handed must boot the session they were just shown.
//
// It asserts on Render() and Digest() rather than on struct equality,
// because those are the two things the human and the daemon actually act on
// — the summary that was approved, and the digest that pins it. A spec that
// renders and digests identically IS the approved session, however its
// unexported defaults happen to be spelled.
func TestStartCommandRoundTrip(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "my repo") // a space, on purpose
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}

	specs := map[string]session.Spec{
		"zero grant": {
			Name: "scratch",
		},
		"runtime only": {
			Name:    "scratch",
			Runtime: "python3",
		},
		// The reported bug: a non-grant knob the summary describes.
		"idle disabled": {
			Name:         "work",
			ForwardPorts: []int{8080},
			IdleSeconds:  -1,
		},
		"idle custom": {
			Name:        "work",
			IdleSeconds: 2700,
		},
		"max age": {
			Name:          "work",
			MaxAgeSeconds: 7200,
		},
		// SetEnv is not a grant and not in ZeroGrant, but it IS in the
		// digest — dropping it made the printed command refuse itself.
		"setenv with a grant": {
			Name:         "work",
			ForwardPorts: []int{8080},
			SetEnv:       map[string]string{"UV_PROJECT_ENVIRONMENT": "$HOME/venv", "B": "2", "A": "1"},
		},
		"setenv alone is still zero-grant": {
			Name:   "work",
			SetEnv: map[string]string{"FOO": "bar"},
		},
		"setenv value needing quotes": {
			Name:   "work",
			SetEnv: map[string]string{"GREETING": "hello world", "ODD": "a;b|c"},
		},
		"repo dir containing a space": {
			Name:    "work",
			RepoDir: repo,
		},
		"every grant at once": {
			Name:            "work",
			RepoDir:         repo,
			Runtime:         "python3",
			Packages:        []string{"requests", "numpy"},
			AllowHosts:      []string{"api.anthropic.com", "example.com"},
			AllowRegistries: true,
			Capabilities:    []string{"llm-anthropic"},
			Persist:         true,
			ForwardPorts:    []int{8000, 8080},
			SecretNames:     []string{"ANTHROPIC_API_KEY"},
			SetEnv:          map[string]string{"MODE": "test"},
			IdleSeconds:     -1,
			MaxAgeSeconds:   3600,
		},
	}

	for name, spec := range specs {
		t.Run(name, func(t *testing.T) {
			if err := spec.Validate(); err != nil {
				t.Fatalf("test spec is invalid: %v", err)
			}
			pf := makeSessionPreflight(spec)
			got := parseStartCommand(t, pf.StartCommand)

			if got.Render() != spec.Render() {
				t.Errorf("the printed command boots a session the summary did not describe.\n"+
					"command: %s\n--- approved ---\n%s\n--- booted ---\n%s",
					pf.StartCommand, spec.Render(), got.Render())
			}
			if got.Digest() != spec.Digest() {
				t.Errorf("digest drift: approved %s, printed command builds %s\ncommand: %s",
					spec.Digest(), got.Digest(), pf.StartCommand)
			}
			if got.ZeroGrant() != spec.ZeroGrant() {
				t.Errorf("zero-grant drift: approved %v, printed command builds %v",
					spec.ZeroGrant(), got.ZeroGrant())
			}
		})
	}
}

// TestStartCommandCarriesDigestWhenGranting pins the two halves of the
// approval contract that the round-trip alone would not catch: a granting
// policy must hand over a digest, and a zero-grant one must not pretend to
// need approval it cannot be asked for.
func TestStartCommandCarriesDigestWhenGranting(t *testing.T) {
	granting := session.Spec{Name: "work", ForwardPorts: []int{8080}}
	if err := granting.Validate(); err != nil {
		t.Fatal(err)
	}
	cmd := makeSessionPreflight(granting).StartCommand
	if !strings.Contains(cmd, "--approved="+granting.Digest()) {
		t.Errorf("granting policy printed no matching --approved: %s", cmd)
	}

	zero := session.Spec{Name: "scratch", Runtime: "python3"}
	if err := zero.Validate(); err != nil {
		t.Fatal(err)
	}
	if cmd := makeSessionPreflight(zero).StartCommand; strings.Contains(cmd, "--approved") {
		t.Errorf("zero-grant policy should need no digest: %s", cmd)
	}
}

// TestStartCommandStableAcrossRuns catches the map-ordering trap: two
// preflights of the same spec must print the same line, or a human comparing
// them sees a policy change that did not happen.
func TestStartCommandStableAcrossRuns(t *testing.T) {
	spec := session.Spec{
		Name:   "work",
		SetEnv: map[string]string{"A": "1", "B": "2", "C": "3", "D": "4", "E": "5"},
	}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	first := makeSessionPreflight(spec).StartCommand
	for i := 0; i < 50; i++ {
		if got := makeSessionPreflight(spec).StartCommand; got != first {
			t.Fatalf("start command is not stable across runs:\n %s\n %s", first, got)
		}
	}
}

// parseUpdateCommand runs a printed UpdateCommand back through the very flag
// parsing `sandbox update` uses, applies it to the policy it was computed
// against, and returns the resulting spec plus the digest it carried.
func parseUpdateCommand(t *testing.T, line string, base session.Spec) (session.Spec, string) {
	t.Helper()
	words := splitShellWords(t, line)
	if len(words) < 4 || words[0] != "runanywhere" || words[1] != "sandbox" || words[2] != "update" {
		t.Fatalf("update command should invoke `runanywhere sandbox update <name>`, got %q", words)
	}
	if words[3] != base.Name {
		t.Errorf("update command names session %q, want %q", words[3], base.Name)
	}
	args := words[4:]

	// --approved= and --repo are consumed by cmdSandboxUpdate itself rather
	// than by the policy flags, exactly as the real command does.
	var approved, repo string
	repoTyped := false
	kept := args[:0:0]
	for i := 0; i < len(args); i++ {
		switch {
		case strings.HasPrefix(args[i], "--approved="):
			approved = strings.TrimPrefix(args[i], "--approved=")
		case args[i] == "--repo":
			repoTyped = true
			if i+1 < len(args) {
				i++
				repo = args[i]
			}
		case strings.HasPrefix(args[i], "--repo="):
			repoTyped, repo = true, strings.TrimPrefix(args[i], "--repo=")
		default:
			kept = append(kept, args[i])
		}
	}

	fs := flag.NewFlagSet("sandbox update", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	sf := specFlags(fs)
	if err := fs.Parse(kept); err != nil {
		t.Fatalf("printed command does not parse: %s: %v", line, err)
	}
	if fs.NArg() != 0 {
		t.Fatalf("printed command left positional arguments %q: %s", fs.Args(), line)
	}
	got, err := sf.apply(base)
	if err != nil {
		t.Fatalf("printed command does not build a spec: %s: %v", line, err)
	}
	if repoTyped {
		got.RepoDir = repo
		if err := got.Validate(); err != nil {
			t.Fatalf("printed command's --repo does not validate: %v", err)
		}
	}
	return got, approved
}

// TestUpdateCommandRoundTrip is the start-command round trip's counterpart for
// edits, and it guards one more thing than that one does: an update's flags are
// a DELTA, so a field the printed command forgets is not merely absent — it
// silently keeps the old value, and the summary said it changed.
//
// It asserts on Render() and Digest() for the same reason
// TestStartCommandRoundTrip does, plus UpdateDigest, which is what the command
// carries and what `update` checks.
func TestUpdateCommandRoundTrip(t *testing.T) {
	repo := filepath.Join(t.TempDir(), "my repo") // a space, on purpose
	if err := os.Mkdir(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}

	wide := session.Spec{
		Name:            "work",
		RepoDir:         repo,
		Runtime:         "python3",
		Packages:        []string{"requests", "numpy"},
		AllowHosts:      []string{"api.anthropic.com", "example.com"},
		AllowRegistries: true,
		Capabilities:    []string{"llm-anthropic"},
		Persist:         true,
		ForwardPorts:    []int{8000, 8080},
		SecretNames:     []string{"ANTHROPIC_API_KEY"},
		SetEnv:          map[string]string{"MODE": "test"},
		IdleSeconds:     -1,
		MaxAgeSeconds:   3600,
	}
	narrow := session.Spec{Name: "work", Runtime: "python3"}

	cases := map[string]struct{ from, to session.Spec }{
		"add one host": {
			from: session.Spec{Name: "work", AllowHosts: []string{"example.com"}},
			to:   session.Spec{Name: "work", AllowHosts: []string{"example.com", "api.github.com"}},
		},
		"drop the only host": {
			from: session.Spec{Name: "work", AllowHosts: []string{"example.com"}},
			to:   session.Spec{Name: "work"},
		},
		// The delta trap: a list that empties has to be CLEARED explicitly,
		// because an omitted flag keeps what the box has.
		"drop every package": {
			from: session.Spec{Name: "work", Runtime: "python3", Packages: []string{"requests"}, AllowRegistries: true},
			to:   session.Spec{Name: "work", Runtime: "python3", AllowRegistries: true},
		},
		"drop every forwarded port": {
			from: session.Spec{Name: "work", ForwardPorts: []int{8000, 8080}},
			to:   session.Spec{Name: "work"},
		},
		"drop every secret": {
			from: session.Spec{Name: "work", SecretNames: []string{"A", "B"}},
			to:   session.Spec{Name: "work"},
		},
		"drop every capability": {
			from: session.Spec{Name: "work", Capabilities: []string{"llm-anthropic"}},
			to:   session.Spec{Name: "work"},
		},
		"drop set_env": {
			from: session.Spec{Name: "work", ForwardPorts: []int{8080}, SetEnv: map[string]string{"A": "1"}},
			to:   session.Spec{Name: "work", ForwardPorts: []int{8080}},
		},
		"turn registries off": {
			from: session.Spec{Name: "work", Runtime: "python3", AllowRegistries: true},
			to:   session.Spec{Name: "work", Runtime: "python3"},
		},
		"turn persistence on": {
			from: session.Spec{Name: "work", ForwardPorts: []int{8080}},
			to:   session.Spec{Name: "work", ForwardPorts: []int{8080}, Persist: true},
		},
		"change the mounted repo": {
			from: session.Spec{Name: "work", RepoDir: repo},
			to:   session.Spec{Name: "work", RepoDir: other},
		},
		"drop the mounted repo": {
			from: session.Spec{Name: "work", RepoDir: repo},
			to:   session.Spec{Name: "work"},
		},
		"non-grant knobs the summary describes": {
			from: session.Spec{Name: "work", ForwardPorts: []int{8080}},
			to:   session.Spec{Name: "work", ForwardPorts: []int{8080}, IdleSeconds: -1, MaxAgeSeconds: 7200},
		},
		"everything at once, widening":  {from: narrow, to: wide},
		"everything at once, narrowing": {from: wide, to: narrow},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			from, to := tc.from, tc.to
			if err := from.Validate(); err != nil {
				t.Fatalf("test spec (from) is invalid: %v", err)
			}
			if err := to.Validate(); err != nil {
				t.Fatalf("test spec (to) is invalid: %v", err)
			}
			up := makeSessionUpdate(from, to, nil)
			if len(up.Changes) == 0 {
				t.Fatal("test case changes nothing")
			}
			got, approved := parseUpdateCommand(t, up.UpdateCommand, from)

			if got.Render() != to.Render() {
				t.Errorf("the printed command produces a policy the summary did not describe.\n"+
					"command: %s\n--- approved ---\n%s\n--- produced ---\n%s",
					up.UpdateCommand, to.Render(), got.Render())
			}
			if got.Digest() != to.Digest() {
				t.Errorf("digest drift: approved %s, printed command builds %s\ncommand: %s",
					to.Digest(), got.Digest(), up.UpdateCommand)
			}
			if approved != up.Digest {
				t.Errorf("printed --approved=%s, want the update digest %s", approved, up.Digest)
			}
			if d := got.UpdateDigest(from); d != approved {
				t.Errorf("printed --approved=%s does not match the transition the printed flags produce (%s)\n  command: %s",
					approved, d, up.UpdateCommand)
			}
		})
	}
}

// TestUpdateDigestPinsTheBoxAndItsStartingPolicy: an approval to move one box
// from one policy to another must not be usable anywhere else. The policy
// digest alone cannot express that, which is why the transition has its own.
func TestUpdateDigestPinsTheBoxAndItsStartingPolicy(t *testing.T) {
	from := session.Spec{Name: "work", AllowHosts: []string{"example.com"}}
	to := session.Spec{Name: "work", AllowHosts: []string{"example.com", "api.github.com"}}
	for _, s := range []*session.Spec{&from, &to} {
		if err := s.Validate(); err != nil {
			t.Fatal(err)
		}
	}
	base := to.UpdateDigest(from)

	// Same destination policy, different box.
	otherBox := to
	otherBox.Name = "other"
	otherFrom := from
	otherFrom.Name = "other"
	if err := otherBox.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := otherBox.UpdateDigest(otherFrom); got == base {
		t.Error("the same transition on a different box produced the same digest — an approval for one box would move another")
	}

	// Same destination policy, different starting point.
	widerFrom := session.Spec{Name: "work", AllowHosts: []string{"example.com", "evil.example"}}
	if err := widerFrom.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := to.UpdateDigest(widerFrom); got == base {
		t.Error("the same destination from a different starting policy produced the same digest — an approval would apply to a box that has since moved")
	}
}

// An update that changes nothing must not print a command that restarts a box
// for no reason.
func TestUpdateWithNoChangesIsEmpty(t *testing.T) {
	spec := session.Spec{Name: "work", AllowHosts: []string{"Example.COM"}, ForwardPorts: []int{8080}}
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	// Re-spelled, not re-scoped: Validate canonicalises, so this is the same
	// policy and the diff has to agree.
	respelled := session.Spec{Name: "work", AllowHosts: []string{"example.com"}, ForwardPorts: []int{8080}}
	if err := respelled.Validate(); err != nil {
		t.Fatal(err)
	}
	if up := makeSessionUpdate(spec, respelled, nil); len(up.Changes) != 0 {
		t.Errorf("re-spelling a host read as a policy change: %+v", up.Changes)
	}
}

// A restart by name must reach the daemon saying nothing about autostart, so
// the recorded setting survives. The flag package cannot express that on its
// own — an untyped --autostart and an explicit --autostart=false are the same
// false — which is why the CLI asks which flags were actually set.
func TestAutostartFlagIsOnlyAnOpinionWhenTyped(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want *bool // nil = say nothing and keep what was recorded
	}{
		{"not typed at all", []string{"work", "web"}, nil},
		{"turned on", []string{"work", "web", "--autostart"}, boolp(true)},
		{"turned on explicitly", []string{"work", "web", "--autostart=true"}, boolp(true)},
		{"turned off on purpose", []string{"work", "web", "--autostart=false"}, boolp(false)},
		{"another flag typed, not this one", []string{"work", "web", "--ready-port", "8000"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			autostart := fs.Bool("autostart", false, "")
			fs.Int("ready-port", 0, "")
			if err := fs.Parse(argsAfterPositionals(tc.args, 2)); err != nil {
				t.Fatal(err)
			}
			got := explicitBool(fs, "autostart", autostart)
			switch {
			case got == nil && tc.want == nil:
			case got == nil || tc.want == nil:
				t.Fatalf("explicitBool = %v, want %v", fmtBoolp(got), fmtBoolp(tc.want))
			case *got != *tc.want:
				t.Fatalf("explicitBool = %v, want %v", *got, *tc.want)
			}
		})
	}
}

func boolp(v bool) *bool { return &v }

func fmtBoolp(v *bool) string {
	if v == nil {
		return "nil (no opinion)"
	}
	return strconv.FormatBool(*v)
}
