package uiserver

// Temporary live check (not committed): proves the real Claude CLI resumes
// a -p conversation via --resume when the run reuses the first turn's
// working directory. Run with RA_LIVE_CLAUDE=1.

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLiveClaudeResume(t *testing.T) {
	if os.Getenv("RA_LIVE_CLAUDE") == "" {
		t.Skip("set RA_LIVE_CLAUDE=1 to run against the real claude CLI")
	}
	c := newClaudeCLI(t.TempDir())
	if err := c.Available(); err != nil {
		t.Skip(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	// Turn 1: plant a nonce. Compose-shaped invocation (no tools).
	final, err := c.invoke(ctx, claudeInvocation{
		prompt: "Remember the codeword ZEBRA-9214. Reply with exactly: stored.",
		mcp:    false,
		dir:    mustDir(t, c),
		disallowedTools: assistDisallowedTools,
	}, func(l string) { t.Log("turn1:", l) })
	if err != nil {
		t.Fatalf("turn 1: %v", err)
	}
	if final.SessionID == "" {
		t.Fatal("no session_id on the result event — resume cannot work")
	}
	t.Log("turn 1 session:", final.SessionID)

	// Turn 2: resume and ask for the nonce back.
	dir := c.conversations[testConvID(c, t)].dir
	final2, err := c.invoke(ctx, claudeInvocation{
		prompt:          "What is the codeword? Reply with the codeword only.",
		mcp:             false,
		resume:          final.SessionID,
		dir:             dir,
		disallowedTools: assistDisallowedTools,
	}, func(l string) { t.Log("turn2:", l) })
	if err != nil {
		t.Fatalf("turn 2 (resume): %v", err)
	}
	if !strings.Contains(final2.Result, "ZEBRA-9214") {
		t.Fatalf("the resumed run does not remember: %q", final2.Result)
	}
	t.Log("resume works; turn 2 session:", final2.SessionID)
}

// helpers so the test can drive invoke directly while reusing the runner's
// registration bookkeeping shape.
func mustDir(t *testing.T, c *claudeCLI) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ra-live-conv-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	c.convMu.Lock()
	c.conversations["live"] = assistConversation{dir: dir, session: "live", started: time.Now()}
	c.convMu.Unlock()
	return dir
}

func testConvID(c *claudeCLI, t *testing.T) string {
	t.Helper()
	return "live"
}
