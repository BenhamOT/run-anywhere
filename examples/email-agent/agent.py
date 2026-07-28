#!/usr/bin/env python3
"""A minimal email agent that runs *inside* a RunAnywhere box.

It reads a few unread Gmail messages, drafts a reply to each with the
Anthropic API, and saves those replies as Gmail **drafts** — it never sends.
It is the "bring-your-own-agent" half of the capability slice: RunAnywhere
provides the isolated VM and confines egress to the Gmail + Anthropic APIs
(via the `email-gmail` and `llm-anthropic` capabilities); this script is the
agent the operator drops into that box.

Design notes:
  * Standard library only (urllib) — so the session needs no package grant,
    and the deny-by-default firewall stays scoped to just the two APIs.
  * Credentials come from the environment, injected by RunAnywhere from the
    keychain (never on disk, never in argv): GMAIL_OAUTH_TOKEN (a Google
    OAuth access token) and ANTHROPIC_API_KEY.
  * This is a runnable template, not a production connector. A real
    deployment would use a refresh-token flow rather than a pasted access
    token, and richer message parsing. See README.md.
"""

import base64
import json
import os
import sys
import urllib.error
import urllib.request

GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me"
ANTHROPIC_API = "https://api.anthropic.com/v1/messages"
MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5")
MAX_MESSAGES = int(os.environ.get("MAX_MESSAGES", "3"))


def require_env(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(
            f"missing {name}: RunAnywhere injects it from the keychain — "
            f"store it with `runanywhere secret set --repo . {name}` and grant "
            f"the capability that reads it."
        )
    return value


def http_json(url, token_header, method="GET", body=None, extra_headers=None):
    headers = {"Accept": "application/json"}
    headers.update(token_header)
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode())


def gmail(path, bearer, method="GET", body=None):
    return http_json(
        GMAIL_API + path,
        {"Authorization": f"Bearer {bearer}"},
        method=method,
        body=body,
    )


def header(payload, name):
    for h in payload.get("headers", []):
        if h.get("name", "").lower() == name.lower():
            return h.get("value", "")
    return ""


def plain_body(payload):
    """Best-effort plaintext extraction from a Gmail message payload."""
    if payload.get("mimeType") == "text/plain":
        data = payload.get("body", {}).get("data", "")
        if data:
            return base64.urlsafe_b64decode(data).decode("utf-8", "replace")
    for part in payload.get("parts", []):
        text = plain_body(part)
        if text:
            return text
    return ""


def draft_reply(anthropic_key, sender, subject, body):
    prompt = (
        "You are drafting a reply to the email below. Write a concise, polite "
        "reply in the sender's language. Output only the reply body — no "
        "subject line, no preamble.\n\n"
        f"From: {sender}\nSubject: {subject}\n\n{body[:4000]}"
    )
    resp = http_json(
        ANTHROPIC_API,
        {"x-api-key": anthropic_key},
        method="POST",
        body={
            "model": MODEL,
            "max_tokens": 600,
            "messages": [{"role": "user", "content": prompt}],
        },
        extra_headers={"anthropic-version": "2023-06-01"},
    )
    parts = [b.get("text", "") for b in resp.get("content", []) if b.get("type") == "text"]
    return "".join(parts).strip()


def save_draft(bearer, thread_id, to_addr, subject, reply_text):
    reply_subject = subject if subject.lower().startswith("re:") else f"Re: {subject}"
    mime = (
        f"To: {to_addr}\r\n"
        f"Subject: {reply_subject}\r\n"
        "Content-Type: text/plain; charset=UTF-8\r\n"
        "\r\n"
        f"{reply_text}\r\n"
    )
    raw = base64.urlsafe_b64encode(mime.encode("utf-8")).decode()
    # POST .../drafts creates a draft. There is deliberately no call to
    # .../send anywhere in this script — the agent cannot send mail.
    return gmail(
        "/drafts",
        bearer,
        method="POST",
        body={"message": {"threadId": thread_id, "raw": raw}},
    )


def main():
    bearer = require_env("GMAIL_OAUTH_TOKEN")
    anthropic_key = require_env("ANTHROPIC_API_KEY")

    listing = gmail(f"/messages?q=is:unread&maxResults={MAX_MESSAGES}", bearer)
    messages = listing.get("messages", [])
    if not messages:
        print("No unread messages — nothing to draft.")
        return

    print(f"Drafting replies for {len(messages)} unread message(s)…\n")
    for ref in messages:
        msg = gmail(f"/messages/{ref['id']}?format=full", bearer)
        payload = msg.get("payload", {})
        sender = header(payload, "From")
        subject = header(payload, "Subject") or "(no subject)"
        body = plain_body(payload) or msg.get("snippet", "")

        print(f"• {subject}  —  from {sender}")
        reply = draft_reply(anthropic_key, sender, subject, body)
        if not reply:
            print("  (model returned no draft; skipping)")
            continue
        save_draft(bearer, msg.get("threadId", ref.get("threadId", "")), sender, subject, reply)
        print(f"  ✓ saved a draft reply ({len(reply)} chars) — review it in Gmail before sending\n")


if __name__ == "__main__":
    try:
        main()
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", "replace")[:500]
        sys.exit(f"API error {e.code}: {detail}")
    except urllib.error.URLError as e:
        sys.exit(
            f"network error: {e.reason}. If this is 'connection refused'/'no route', "
            "the host may be outside the session's capability allowlist, or a rotating "
            "CDN IP was pinned at boot — restart the session (see README)."
        )
