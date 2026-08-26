package uiserver

// Tests for the proposal layer: fence extraction, the strict decoding, and
// the validation gates that keep an agent proposal from carrying anything
// the preview and edit ceremonies would not accept.

import (
	"strings"
	"testing"

	"runanywhere/internal/session"
)

func TestExtractFencedBlock(t *testing.T) {
	cases := []struct {
		name string
		in   string
		tag  string
		want string
		ok   bool
	}{
		{
			name: "plain",
			in:   "report text\n```ra-spec\n{\"a\":1}\n```\nafter",
			tag:  "ra-spec",
			want: `{"a":1}`,
			ok:   true,
		},
		{
			name: "longer tag does not match",
			in:   "```ra-spec-extra\n{}\n```",
			tag:  "ra-spec",
			ok:   false,
		},
		{
			name: "longer tag first, real tag later",
			in:   "```ra-spec-extra\nnoise\n```\n```ra-spec\n{\"b\":2}\n```",
			tag:  "ra-spec",
			want: `{"b":2}`,
			ok:   true,
		},
		{
			name: "unclosed fence",
			in:   "```ra-spec\n{\"a\":1}",
			tag:  "ra-spec",
			ok:   false,
		},
		{
			name: "no fence",
			in:   "just a report",
			tag:  "ra-spec",
			ok:   false,
		},
	}
	for _, tc := range cases {
		got, ok := extractFencedBlock(tc.in, tc.tag)
		if ok != tc.ok || got != tc.want {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", tc.name, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseSpecDraft(t *testing.T) {
	text := "Here is the draft.\n```ra-spec\n" +
		`{"explanation":"needs the API and requests","spec":{"name":"api-probe","runtime":"python3","packages":["requests"],"allow_hosts":["API.Example.Com"]}}` +
		"\n```\n"
	draft, err := parseSpecDraft(text)
	if err != nil {
		t.Fatalf("parseSpecDraft: %v", err)
	}
	if draft.Kind != "spec_draft" || draft.Explanation != "needs the API and requests" {
		t.Fatalf("draft = %+v", draft)
	}
	if draft.Spec.Name != "api-probe" || draft.Spec.Runtime != "python3" {
		t.Fatalf("spec = %+v", draft.Spec)
	}
	// Validation canonicalises the hosts the way the digest will pin them.
	if len(draft.Spec.AllowHosts) != 1 || draft.Spec.AllowHosts[0] != "api.example.com" {
		t.Fatalf("hosts not canonicalised: %v", draft.Spec.AllowHosts)
	}
	if len(draft.Warnings) != 0 {
		t.Fatalf("warnings = %v", draft.Warnings)
	}
}

// TestParseSpecDraftProcess: a drafted process rides the draft when the
// create step could accept it as-is; a broken one is dropped with its
// reason, and a process port the draft does not forward gets the warning
// the human cannot be expected to derive.
func TestParseSpecDraftProcess(t *testing.T) {
	wrap := func(body string) string { return "Draft.\n```ra-spec\n" + body + "\n```\n" }

	draft, err := parseSpecDraft(wrap(
		`{"explanation":"a server","spec":{"name":"web","runtime":"python3","forward_ports":[8000]},` +
			`"process":{"name":"server","command":"python3 -m http.server 8000","ready_port":8000}}`))
	if err != nil {
		t.Fatalf("parseSpecDraft: %v", err)
	}
	if draft.Process == nil || draft.Process.Name != "server" || draft.Process.ReadyPort != 8000 {
		t.Fatalf("process = %+v", draft.Process)
	}
	if len(draft.Warnings) != 0 {
		t.Fatalf("warnings = %v", draft.Warnings)
	}

	// The port the process listens on is not forwarded: the process is
	// kept, and the warning names the gap.
	draft, err = parseSpecDraft(wrap(
		`{"explanation":"a server","spec":{"name":"web","runtime":"python3"},` +
			`"process":{"name":"server","command":"python3 -m http.server 8000","ready_port":8000}}`))
	if err != nil {
		t.Fatalf("parseSpecDraft: %v", err)
	}
	if draft.Process == nil {
		t.Fatal("the process must survive an unforwarded port")
	}
	found := false
	for _, w := range draft.Warnings {
		if strings.Contains(w, "does not forward") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %v, want the unforwarded-port warning", draft.Warnings)
	}

	// A process the create step would refuse is dropped, with its reason.
	for _, tc := range []struct {
		what string
		body string
	}{
		{"no command", `{"spec":{"name":"web"},"process":{"name":"server","command":"  "}}`},
		{"bad name", `{"spec":{"name":"web"},"process":{"name":"Has Space","command":"x"}}`},
		{"bad port", `{"spec":{"name":"web"},"process":{"name":"server","command":"x","ready_port":70000}}`},
	} {
		draft, err := parseSpecDraft(wrap(tc.body))
		if err != nil {
			t.Fatalf("%s: parseSpecDraft: %v", tc.what, err)
		}
		if draft.Process != nil {
			t.Fatalf("%s: the process must be dropped, got %+v", tc.what, draft.Process)
		}
		found := false
		for _, w := range draft.Warnings {
			if strings.Contains(w, "process was dropped") {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: warnings = %v, want the drop stated", tc.what, draft.Warnings)
		}
	}
}

func TestParseSpecDraftRefusals(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"no fence", "a report with no block", "no ```ra-spec block"},
		{"unknown field", "```ra-spec\n{\"spec\":{\"grant_everything\":true}}\n```", "unknown field"},
		{"two values", "```ra-spec\n{\"spec\":{}} {\"spec\":{}}\n```", "more than one JSON value"},
		{"not json", "```ra-spec\nhello\n```", "invalid character"},
	}
	for _, tc := range cases {
		_, err := parseSpecDraft(tc.text)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want containing %q", tc.name, err, tc.want)
		}
	}
}

func TestParseSpecDraftWarnsAndDrops(t *testing.T) {
	text := "```ra-spec\n" +
		`{"spec":{"name":"NOT VALID","runtime":"cobol","allow_hosts":["ok.example.com"]}}` +
		"\n```"
	draft, err := parseSpecDraft(text)
	if err != nil {
		t.Fatalf("parseSpecDraft: %v", err)
	}
	if draft.Spec.Name != "" || draft.Spec.Runtime != "" {
		t.Fatalf("invalid name/runtime were kept: %+v", draft.Spec)
	}
	if len(draft.Warnings) != 2 {
		t.Fatalf("warnings = %v", draft.Warnings)
	}
	// The valid remainder survives for the form.
	if len(draft.Spec.AllowHosts) != 1 || draft.Spec.AllowHosts[0] != "ok.example.com" {
		t.Fatalf("hosts = %v", draft.Spec.AllowHosts)
	}
}

func TestParseSpecDraftWildcardWarned(t *testing.T) {
	text := "```ra-spec\n{\"spec\":{\"allow_hosts\":[\"*.example.com\"]}}\n```"
	draft, err := parseSpecDraft(text)
	if err != nil {
		t.Fatalf("parseSpecDraft: %v", err)
	}
	// The wildcard stays in the draft for the human to see and fix; the
	// warning says the preview will refuse it.
	if len(draft.Warnings) == 0 || !strings.Contains(draft.Warnings[0], "preview") {
		t.Fatalf("warnings = %v", draft.Warnings)
	}
}

func validatedSpec(t *testing.T, spec session.Spec) session.Spec {
	t.Helper()
	if err := spec.Validate(); err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestParsePolicyChangeRequest(t *testing.T) {
	current := validatedSpec(t, session.Spec{
		Name:       "work",
		Runtime:    "python3",
		AllowHosts: []string{"api.example.com"},
	})
	text := "The policy blocks db.example.com.\n```ra-policy-request\n" +
		`{"reason":"the worker dials the database","add_hosts":["DB.Example.Com","api.example.com"],"add_forward_ports":[8000]}` +
		"\n```"
	req, err := parsePolicyChangeRequest(text, current)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if req.Kind != "policy_request" || req.Reason != "the worker dials the database" {
		t.Fatalf("req = %+v", req)
	}
	// Merged folds the additions into the current policy, canonicalised
	// and deduplicated.
	if got := strings.Join(req.Merged.AllowHosts, ","); got != "api.example.com,db.example.com" {
		t.Fatalf("merged hosts = %q", got)
	}
	if len(req.Merged.ForwardPorts) != 1 || req.Merged.ForwardPorts[0] != 8000 {
		t.Fatalf("merged ports = %v", req.Merged.ForwardPorts)
	}
	// Nothing else moved.
	if req.Merged.Name != "work" || req.Merged.Runtime != "python3" || req.Merged.AllowRegistries {
		t.Fatalf("merged = %+v", req.Merged)
	}
}

func TestParsePolicyChangeRequestNoBlockIsNil(t *testing.T) {
	req, err := parsePolicyChangeRequest("all done, nothing missing", session.Spec{Name: "work"})
	if req != nil || err != nil {
		t.Fatalf("got (%+v, %v), want (nil, nil)", req, err)
	}
}

func TestParsePolicyChangeRequestRefusals(t *testing.T) {
	current := validatedSpec(t, session.Spec{Name: "work", Runtime: "python3", AllowRegistries: true})
	cases := []struct {
		name string
		body string
		want string
	}{
		{"wildcard host", `{"reason":"r","add_hosts":["*.example.com"]}`, "wildcard"},
		{"bad package name", `{"reason":"r","add_packages":["requests; rm -rf /"]}`, "package"},
		{"port out of range", `{"reason":"r","add_forward_ports":[99999]}`, "out of range"},
		{"bad secret name", `{"reason":"r","add_secret_names":["not a name"]}`, "secret name"},
		{"unknown field", `{"reason":"r","drop_hosts":["a.example.com"]}`, "unknown field"},
		{"adds nothing", `{"reason":"r","add_registries":true}`, "adds nothing"},
	}
	for _, tc := range cases {
		text := "```ra-policy-request\n" + tc.body + "\n```"
		_, err := parsePolicyChangeRequest(text, current)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want containing %q", tc.name, err, tc.want)
		}
	}
}

func TestParsePolicyChangeRequestListCap(t *testing.T) {
	hosts := make([]string, proposalMaxList+1)
	for i := range hosts {
		hosts[i] = "h" + strings.Repeat("x", 3) + "." + "example.com"
	}
	body := `{"reason":"r","add_hosts":["` + strings.Join(hosts, `","`) + `"]}`
	_, err := parsePolicyChangeRequest("```ra-policy-request\n"+body+"\n```", session.Spec{Name: "work"})
	if err == nil || !strings.Contains(err.Error(), "more than a human can review") {
		t.Fatalf("err = %v", err)
	}
}
