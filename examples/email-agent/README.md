# Example: an email agent in a box

This is the flagship demonstration of RunAnywhere's **capability-scoped agent
environments**: an agent that drafts email replies, running *inside* a local
VM that can reach the Gmail and Anthropic APIs — and **nothing else** on your
machine or network.

- `agent.py` reads a few unread Gmail messages, drafts a reply to each with the
  Anthropic API, and saves them as Gmail **drafts** (it never sends).
- RunAnywhere provides the box and confines it. The `email-gmail` and
  `llm-anthropic` capabilities each expand into a scoped egress allowlist plus
  the secret name the connector reads — folded into the approval summary and
  the digest, enforced by the deny-by-default firewall.

RunAnywhere makes **no LLM call** and never handles your raw credentials: the
agent (this script) does the reasoning inside the box, and you seed the
keychain yourself.

## Prerequisites

- A built `runanywhere` binary (`./scripts/build.sh`) on macOS.
- An **Anthropic API key**.
- A **Google OAuth access token** with the `gmail.modify` scope. For a quick
  test, the [OAuth 2.0 Playground](https://developers.google.com/oauthplayground/)
  can mint a short-lived access token (select the Gmail API v1
  `https://www.googleapis.com/auth/gmail.modify` scope). This token expires in
  ~1 hour — fine for a demo. Production would use a refresh-token flow; the
  keychain stores single-line values only, so paste the access token, not a
  credentials JSON blob.

## Run it

All commands are run from the repo root. The session mounts this example
directory at `/app`, so `agent.py` is already inside the box.

**1. Seed the keychain** (values are read from stdin — never argv/history).
Scope them to this checkout with `--repo`:

```bash
printf %s "$ANTHROPIC_API_KEY" | runanywhere secret set --repo ./examples/email-agent ANTHROPIC_API_KEY
printf %s "$GMAIL_OAUTH_TOKEN" | runanywhere secret set --repo ./examples/email-agent GMAIL_OAUTH_TOKEN
```

**2. Preflight — see exactly what the box will be allowed to do:**

```bash
runanywhere sandbox preflight ./examples/email-agent --name email-agent --runtime python3 --capability email-gmail --capability llm-anthropic --idle 0
```

The summary spells out both capabilities (read Gmail, draft replies, **never
sends**; call the Anthropic API), the exact egress allowlist the firewall will
enforce, and the two secrets. `--idle 0` disables the idle timeout so the box
stays up between runs. Read it, then copy the printed `sandbox start …` command
— it carries the approval digest.

**3. Approve and boot** (paste the command preflight printed):

```bash
runanywhere sandbox start ./examples/email-agent --name email-agent --runtime python3 --capability email-gmail --capability llm-anthropic --idle 0 --approved=sha256:…
```

**4. Run the agent inside the box:**

```bash
runanywhere sandbox exec email-agent -- python3 /app/agent.py
```

**5. Review the drafts in Gmail**, then stop the box:

```bash
runanywhere sandbox stop email-agent
```

## What this proves — and what it doesn't

**Proves:** the agent runs confined. Try reaching anything off the allowlist
and the firewall denies it:

```bash
runanywhere sandbox exec email-agent -- 'curl -sS --max-time 5 https://example.com; echo exit=$?'
```

**Doesn't yet (see the pivot plan's "foundations"):**
- **Egress is pinned by IP at boot.** Gmail/Anthropic sit behind rotating CDN
  IPs; a long-lived box can see a pinned IP go stale and start getting
  connection errors. Restart the session if `agent.py` reports a network error.
- **"Never sends" is kept by the connector, not enforced by the firewall.**
  `agent.py` calls only the drafts endpoint; RunAnywhere does not yet block the
  Gmail *send* endpoint at the egress layer. Scope-level enforcement is on the
  roadmap.
- **Persistence.** `--idle 0` keeps the box alive while your terminal session
  lasts, but a clean `stop` (or a crash) discards it. Durable, re-attachable
  environments are foundational work, not part of this slice.

## Driving it from an MCP client instead

The same flow works over MCP: `preflight` → show the human the summary → get
approval → `sandbox_start` with `repo_dir` pointing at this directory (or use a
repo-less session and `sandbox_write_file` to place `agent.py`) plus
`capabilities: ["email-gmail", "llm-anthropic"]` and `approved` → `sandbox_exec`
to run it.
