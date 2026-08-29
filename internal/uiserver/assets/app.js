// RunAnywhere UI. Hand-written vanilla JS, no build step: the binary is the
// trust artifact and this file is what a reviewer reads.
//
// Rules this file lives by (tests enforce the first two):
//   - innerHTML is banned. Repo paths, env values, Render() output, process
//     command lines and log tails are all attacker-influenced; the DOM is
//     built with createElement + textContent only.
//   - The token never goes in a URL. It travels only in the
//     X-RunAnywhere-Token header — SSE included, which is consumed with
//     fetch + a reader rather than EventSource precisely because
//     EventSource cannot set headers.
//   - The policy summary is rendered VERBATIM in a <pre>. The structured
//     panels beside it are layout, never a second source of truth.
"use strict";
(() => {
  // --- token bootstrap -------------------------------------------------
  let token = sessionStorage.getItem("ra-token") || "";
  const blob = document.getElementById("ra-bootstrap");
  if (blob) {
    try {
      const data = JSON.parse(blob.textContent);
      if (data && data.token) {
        token = data.token;
        sessionStorage.setItem("ra-token", token);
      }
    } catch (_) { /* served from "/": empty blob */ }
    blob.remove();
  }
  if (location.pathname !== "/") {
    history.replaceState(null, "", "/" + location.hash);
  }

  const api = (path, options) => {
    const opts = options || {};
    const headers = Object.assign({}, opts.headers, {
      "X-RunAnywhere-Token": token,
    });
    return fetch(path, Object.assign({}, opts, { headers }));
  };
  // The guard's CSRF gate wants POST + exact Content-Type + the token
  // header + Origin; the browser adds Origin to every same-origin POST on
  // its own (it is a forbidden header — scripts cannot set it).
  const apiPost = (path, body) =>
    api(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });

  // --- DOM helpers (createElement + textContent only) -------------------
  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const clear = (node) => {
    while (node.firstChild) node.removeChild(node.firstChild);
  };
  const button = (label, className, onClick) => {
    const b = el("button", className, label);
    b.addEventListener("click", onClick);
    return b;
  };

  const header = document.getElementById("ra-header");
  const main = document.getElementById("ra-main");

  // --- state ------------------------------------------------------------
  const state = {
    meta: null,
    sessions: null, // null until first load; [] is a real empty machine
    streamOk: false,
    lastUpdate: 0,
    detail: null, // {name, policy, logs, logLines, probe, probeErr, row}
    edit: null, // {name, view, draft, preview, error} — the M4 edit flow
    create: null, // {view, mode, draft, plan, error} — the M8/M9 new-sandbox flow
    job: null, // {id, sessionName, verb, note, error, hint, done, result}
    // policyRequest is an assist run's policy-change request: DATA until
    // the human approves it through the edit ceremony, dismissable without
    // a trace. {session, request} or null.
    policyRequest: null,
    // assistConvos maps a session name to the id of its open assist
    // conversation, so a follow-up message reaches a Claude that remembers
    // the exchange. Kept outside state.detail, which loadDetail rebuilds.
    assistConvos: {},
    modal: null, // {name, row} for the destroy confirmation
    approvals: null, // {approvals, nonce} — the M5 queue
    approvalsKey: "",
    seenPending: new Set(), // ids this window saw pending, for the foreign-record flag
  };

  const rowFor = (name) =>
    (state.sessions || []).find((r) => r.state.spec.name === name) || null;

  // --- words ------------------------------------------------------------
  const STOP_WORDS = {
    requested: "you stopped it",
    idle: "idle timeout",
    "max-age": "lifetime cap",
    update: "an update stopped it and did not finish",
    terminated: "terminated",
  };
  const stopWords = (reason) => STOP_WORDS[reason] || reason;

  // Uptime is computed here from state.booted rather than shipped as a
  // string: a server-rendered "up 3m12s" would change every second and
  // defeat the stream's broadcast-only-on-change contract.
  const uptimeOf = (row) => {
    if (!["running", "starting", "paused"].includes(row.live)) return "";
    const since = Date.parse(row.state.booted && !row.state.booted.startsWith("0001-")
      ? row.state.booted
      : row.state.created);
    if (isNaN(since)) return "";
    let s = Math.max(0, Math.floor((Date.now() - since) / 1000));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    s = s % 60;
    return h > 0 ? h + "h" + m + "m" : m > 0 ? m + "m" + s + "s" : s + "s";
  };

  const bytesHuman = (n) => {
    if (!n) return "";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
      n /= 1024;
      i++;
    }
    return (i === 0 ? n : n.toFixed(1)) + " " + units[i];
  };

  const chip = (live) => el("span", "chip chip-" + live, live);

  // Grant pills: the most important fact about a box, so the zero-grant
  // case is a single word rather than an absence of pills.
  const grantPills = (row) => {
    const wrap = el("span", "pills");
    if (row.zero_grant) {
      wrap.appendChild(el("span", "pill pill-zero", "zero-grant"));
      return wrap;
    }
    const spec = row.state.spec;
    const hosts = (spec.allow_hosts || []).length;
    if (hosts) wrap.appendChild(el("span", "pill", "net " + hosts));
    if (spec.allow_registries) wrap.appendChild(el("span", "pill", "registries"));
    const secrets = (spec.secret_names || []).length;
    if (secrets) wrap.appendChild(el("span", "pill", "secrets " + secrets));
    const pkgs = (spec.packages || []).length;
    if (pkgs) wrap.appendChild(el("span", "pill", "pkgs " + pkgs));
    const caps = (spec.capabilities || []).length;
    if (caps) wrap.appendChild(el("span", "pill", "caps " + caps));
    const ports = (spec.forward_ports || []).length;
    if (ports) wrap.appendChild(el("span", "pill", "ports " + ports));
    if (spec.repo_dir) wrap.appendChild(el("span", "pill", "repo"));
    if (spec.persist) wrap.appendChild(el("span", "pill pill-persist", "persist"));
    return wrap;
  };

  // forwardLink renders a forwarded port as a clickable localhost link —
  // but only when the value looks exactly like one. The address comes from
  // session state on disk; anything odd renders as text, never as a link.
  const forwardLink = (guest, host) => {
    if (/^127\.0\.0\.1:\d+$/.test(host)) {
      const a = el("a", "forward", guest + " → " + host);
      a.href = "http://" + host + "/";
      a.target = "_blank";
      a.rel = "noreferrer noopener";
      return a;
    }
    return el("span", "forward", guest + " → " + host);
  };

  // --- header -----------------------------------------------------------
  const renderHeader = () => {
    clear(header);
    header.appendChild(el("span", "title", "RunAnywhere"));
    if (state.meta) {
      header.appendChild(el("span", "meta", "v" + state.meta.version));
      header.appendChild(el("span", "meta", "session root: " + state.meta.root));
    }
    const dot = el("span", "dot " + (state.streamOk ? "dot-ok" : "dot-warn"));
    dot.title = state.streamOk
      ? "live updates connected"
      : "live updates disconnected — retrying";
    const status = el("span", "meta stream");
    status.appendChild(dot);
    const ago = state.lastUpdate
      ? Math.max(0, Math.round((Date.now() - state.lastUpdate) / 1000)) + "s ago"
      : "waiting";
    status.appendChild(
      document.createTextNode(" reading state from disk · updated " + ago)
    );
    header.appendChild(status);
  };

  // --- approvals pane (M5) --------------------------------------------------
  // The window the agent does not compose. Rendering rules, all deliberate:
  // never HTML or markdown, no link auto-detection (a clickable link in an
  // approval dialog is a phishing surface handed to the agent); the UI
  // supplies every label and the record supplies only values, so
  // label-shaped text lands visibly inside a value cell; truncation is UI
  // chrome (a "+N more" chip), never an ellipsis a crafted value could
  // forge; Approve stays disabled until the summary has been scrolled to
  // its end; Deny is default-focused; Enter never approves; no countdown
  // sits next to Approve — time pressure is the oldest social-engineering
  // lever, and expiry is denial by omission, which is the safe direction.
  const APPROVAL_VALUE_CAP = 160;

  const cappedValue = (parent, text) => {
    const t = String(text);
    if (t.length <= APPROVAL_VALUE_CAP) {
      parent.appendChild(el("span", "ap-value", t));
      return;
    }
    parent.appendChild(el("span", "ap-value", t.slice(0, APPROVAL_VALUE_CAP)));
    parent.appendChild(el("span", "chip chip-more", "+" + (t.length - APPROVAL_VALUE_CAP) + " more"));
  };

  const approvalRow = (parent, label, value) => {
    const row = el("div", "ap-row");
    row.appendChild(el("span", "ap-label", label));
    const v = el("span", "ap-cell");
    cappedValue(v, value);
    parent.appendChild(row);
    row.appendChild(v);
    return row;
  };

  const renderApprovals = () => {
    const data = state.approvals;
    if (!data) return null;
    const pending = data.approvals.filter((a) => a.status === "pending");
    if (!pending.length) return null;

    const section = el("section", "panel approvals");
    section.appendChild(el("h3", "", "Approval requests — an agent is asking"));
    for (const rec of pending) {
      section.appendChild(approvalCard(rec));
    }
    return section;
  };

  const approvalCard = (rec) => {
    const card = el("div", "ap-card");
    let spec = {};
    try { spec = JSON.parse(rec.spec) || {}; } catch (_) { /* render what we can */ }

    approvalRow(card, "session", spec.name || "");
    if (spec.repo_dir) approvalRow(card, "repo dir", spec.repo_dir);
    const hosts = spec.allow_hosts || [];
    if (hosts.length) {
      const row = approvalRow(card, "hosts", hosts.join(", "));
      // Punycode labels get a badge and the raw form shown labeled as
      // decoded — a homograph in an approval summary attacks the one
      // human gate this product has.
      if (hosts.some((h) => h.split(".").some((l) => l.startsWith("xn--")))) {
        row.appendChild(el("span", "chip chip-warn", "punycode hostname — check it"));
      }
    }
    if (spec.allow_registries) approvalRow(card, "registries", "yes — package installs all session");
    if ((spec.packages || []).length) approvalRow(card, "packages", spec.packages.join(", "));
    if ((spec.capabilities || []).length) approvalRow(card, "capabilities", spec.capabilities.join(", "));
    if ((spec.secret_names || []).length) approvalRow(card, "secrets", spec.secret_names.join(", "));
    if ((spec.forward_ports || []).length) approvalRow(card, "ports", spec.forward_ports.join(", "));
    if (spec.persist) approvalRow(card, "persist", "yes — the disk outlives the session");
    // Provenance is what the asking process SAYS about itself; label it
    // that way, and never dress it in an icon or friendly badge.
    approvalRow(
      card,
      "raised by (self-reported)",
      (rec.requester.client || "?") + " pid " + (rec.requester.pid || "?") + (rec.requester.cwd ? " in " + rec.requester.cwd : "")
    );
    if (!state.seenPending.has(rec.id)) {
      // First sighting: remember it, so a record that later appears
      // already-approved without ever having been pending HERE is visibly
      // foreign.
      state.seenPending.add(rec.id);
    }

    card.appendChild(el("p", "caption", "The exact summary the start will enforce — read it to the end:"));
    const pre = el("pre", "ap-summary", rec.summary);
    card.appendChild(pre);

    const reason = el("input", "confirm-input");
    reason.type = "text";
    reason.placeholder = "reason for denying (sent back to the agent)";
    const bar = el("div", "actions");
    // The nonce is read at CLICK time from the latest poll — the server
    // rotates it on every list fetch, so a render-time capture goes stale
    // under the page's own polling.
    const deny = button("Deny", "btn", () => decide(rec.id, "deny", reason.value));
    const approve = button("Approve", "btn btn-danger", () => decide(rec.id, "approve", ""));
    // Approve unlocks only once the whole summary has been seen.
    // Deliberately annoying, correct for something seen a few times a day.
    const unlockIfRead = () => {
      if (pre.scrollHeight - pre.scrollTop - pre.clientHeight < 4) {
        approve.disabled = false;
        approve.title = "";
      }
    };
    approve.disabled = true;
    approve.title = "scroll the summary to the end first";
    pre.addEventListener("scroll", unlockIfRead);
    setTimeout(unlockIfRead, 0); // short summaries need no scroll
    bar.appendChild(deny);
    bar.appendChild(approve);
    card.appendChild(reason);
    card.appendChild(bar);
    setTimeout(() => deny.focus(), 0);
    return card;
  };

  const decide = (id, decision, denyReason) => {
    apiPost("/api/approvals/" + encodeURIComponent(id) + "/decision", {
      decision,
      deny_reason: denyReason,
      nonce: state.approvals ? state.approvals.nonce : "",
    })
      .then(() => loadApprovals())
      .catch(() => loadApprovals());
  };

  const loadApprovals = () =>
    api("/api/approvals")
      .then((r) => (r.ok ? r.json() : null))
      .then((data) => {
        if (!data) return;
        const pendingIDs = data.approvals
          .filter((a) => a.status === "pending")
          .map((a) => a.id)
          .join(",");
        const changed = pendingIDs !== state.approvalsKey || !state.approvals;
        state.approvals = data;
        state.approvalsKey = pendingIDs;
        // Re-render only when the pending set changes, so the pane's
        // scroll positions and focus are not reset every poll.
        if (changed && !state.detail && !state.edit && !state.modal) render();
      })
      .catch(() => {});

  // --- list view ----------------------------------------------------------
  // newSandboxBar is the composer's entry point. It sits above the list on
  // every state of it, empty or not.
  const newSandboxBar = () => {
    const bar = el("div", "actions list-actions");
    const a = el("a", "btn btn-link", "New sandbox");
    a.href = "#/new";
    bar.appendChild(a);
    return bar;
  };

  const renderList = () => {
    clear(main);
    const approvals = renderApprovals();
    if (approvals) main.appendChild(approvals);
    if (state.sessions === null) {
      main.appendChild(el("p", "notice", "Loading…"));
      return;
    }
    main.appendChild(newSandboxBar());
    if (state.sessions.length === 0) {
      const empty = el("div", "empty");
      empty.appendChild(el("p", "notice", "No sandboxes on this machine."));
      empty.appendChild(
        el(
          "p",
          "notice",
          "Compose one above — you declare the policy, read the summary it will enforce, and approve it. The same thing from a terminal:"
        )
      );
      empty.appendChild(el("pre", "", "runanywhere sandbox start <dir>"));
      main.appendChild(empty);
      return;
    }
    const list = el("div", "session-list");
    for (const row of state.sessions) {
      list.appendChild(sessionRowEl(row));
    }
    main.appendChild(list);
  };

  const sessionRowEl = (row) => {
    const spec = row.state.spec;
    const div = el("div", "session-row");
    const top = el("div", "row-top");
    const link = el("a", "name", spec.name);
    link.href = "#/s/" + encodeURIComponent(spec.name);
    top.appendChild(link);
    top.appendChild(chip(row.live));
    if (spec.persist) {
      const size = row.disk_bytes ? " · " + bytesHuman(row.disk_bytes) : "";
      top.appendChild(el("span", "kind", "persistent" + size));
    } else {
      top.appendChild(el("span", "kind", "ephemeral"));
    }
    top.appendChild(grantPills(row));
    div.appendChild(top);

    const mid = el("div", "row-mid");
    mid.appendChild(
      el("span", "mounted", spec.repo_dir ? spec.repo_dir : "scratch workspace")
    );
    const up = uptimeOf(row);
    if (up) {
      const span = el("span", "uptime", "up " + up);
      // The ticker updates this text in place: rebuilding the row every
      // second would replace the name link mid-click and swallow it.
      span.dataset.name = spec.name;
      mid.appendChild(span);
    }
    for (const [guest, host] of Object.entries(row.state.forwards || {})) {
      mid.appendChild(forwardLink(guest, host));
    }
    const procs = (row.state.processes || []).length;
    if (procs) {
      mid.appendChild(el("span", "procs", procs + " process(es) (recorded)"));
    }
    if ((row.live === "stopped" || row.live === "dead") && row.state.stop_reason) {
      mid.appendChild(el("span", "whyoff", "off: " + stopWords(row.state.stop_reason)));
    }
    div.appendChild(mid);
    return div;
  };

  // --- detail view ---------------------------------------------------------
  const loadDetail = (name) => {
    state.detail = { name, policy: null, logs: null, logLines: 200, probe: null, probeErr: null };
    render();
    api("/api/sessions/" + encodeURIComponent(name) + "/policy")
      .then((r) => (r.ok ? r.json() : r.json().then((e) => Promise.reject(e))))
      .then((policy) => {
        if (state.detail && state.detail.name === name) {
          state.detail.policy = policy;
          render();
        }
      })
      .catch((e) => {
        if (state.detail && state.detail.name === name) {
          state.detail.policyErr = e && e.error ? e.error : String(e);
          render();
        }
      });
    loadLogs(name, 200);
  };

  const loadLogs = (name, lines) => {
    api("/api/sessions/" + encodeURIComponent(name) + "/logs?n=" + lines)
      .then((r) => (r.ok ? r.json() : null))
      .then((view) => {
        if (view && state.detail && state.detail.name === name) {
          state.detail.logs = view.log;
          state.detail.logLines = lines;
          render();
        }
      });
  };

  const probe = (name) => {
    state.detail.probe = "pending";
    state.detail.probeErr = null;
    render();
    apiPost("/api/sessions/" + encodeURIComponent(name) + "/probe")
      .then((r) => r.json().then((body) => ({ ok: r.ok, body })))
      .then(({ ok, body }) => {
        if (!state.detail || state.detail.name !== name) return;
        if (ok) {
          state.detail.probe = body;
        } else {
          state.detail.probe = null;
          state.detail.probeErr = body.error + (body.hint ? " — " + body.hint : "");
        }
        render();
      })
      .catch((e) => {
        if (state.detail && state.detail.name === name) {
          state.detail.probe = null;
          state.detail.probeErr = String(e);
          render();
        }
      });
  };

  // --- lifecycle actions ------------------------------------------------
  const runVerb = (name, verb, body) =>
    runJob(name, verb, "/api/sessions/" + encodeURIComponent(name) + "/" + verb, body);

  // runJob POSTs to a job-starting route and attaches the banner to the
  // job. verb is display text only; the path carries the route.
  const runJob = (name, verb, path, body) => {
    apiPost(path, body)
      .then((r) => r.json().then((data) => ({ status: r.status, data })))
      .then(({ status, data }) => {
        if (status === 202 || status === 409) {
          // 409 means a job is already running; attach to it.
          state.job = { id: data.job_id, sessionName: name, verb, note: "", done: false };
          render();
          pollJob(data.job_id);
        } else {
          state.job = {
            sessionName: name,
            verb,
            done: true,
            error: (data && data.error) || "request failed",
            hint: data && data.hint,
          };
          render();
        }
      })
      .catch((e) => {
        state.job = { sessionName: name, verb, done: true, error: String(e) };
        render();
      });
  };

  const pollJob = (id) => {
    const tick = () => {
      if (!state.job || state.job.id !== id) return;
      api("/api/jobs/" + encodeURIComponent(id))
        .then((r) => (r.ok ? r.json() : null))
        .then((job) => {
          if (!job || !state.job || state.job.id !== id) return;
          state.job.note = job.note || "";
          state.job.done = job.done;
          state.job.error = job.error || "";
          state.job.hint = job.hint || "";
          state.job.transcript = job.transcript || [];
          state.job.transcriptTruncated = !!job.transcript_truncated;
          state.job.result = job.result || null;
          render();
          if (!job.done) {
            setTimeout(tick, 500);
          } else {
            // The disk state changed; the SSE snapshot catches the list up,
            // and the detail's policy/logs are refreshed here.
            const verb = state.job.verb || "";
            // A finished compose hands its draft to the form. The draft is
            // Claude's proposal and nothing more: the human reviews every
            // field, and the preview/approve ceremony is unchanged.
            if (verb === "compose") {
              const res = job.result;
              if (!job.error && state.create && res && res.kind === "spec_draft") {
                const c = state.create;
                c.draft = res.spec || {};
                c.draftName = (res.spec && res.spec.name) || c.draftName ||
                  (c.view && c.view.suggested_name) || "";
                c.explanation = res.explanation || "";
                c.warnings = res.warnings || [];
                // The drafted first process prefills the form's process
                // fields — the human edits it like any other field, and the
                // create step starts it after the approved policy boots.
                if (res.process) {
                  c.proc = {
                    name: res.process.name || "",
                    command: res.process.command || "",
                    port: res.process.ready_port ? String(res.process.ready_port) : "",
                  };
                }
                state.job = null;
                // Fewer clicks, same ceremony: a clean draft goes straight
                // to the review step — the verbatim summary, the scroll
                // gate, and the recomputed digest are all unchanged, and
                // "Back to the form" keeps every field one click away. A
                // draft with warnings needs the human IN the form first.
                if (!(c.warnings || []).length) {
                  previewDraft(c);
                } else {
                  c.mode = "form";
                  render();
                }
                return;
              }
              // A failed compose keeps its banner (error + transcript) on
              // the describe screen for the user to read and dismiss.
            }
            // An assist run's outcome: the conversation id a reply should
            // continue, and possibly a policy-change request — data the
            // human approves or rejects; nothing has been applied.
            if (verb === "assist" && job.result && job.result.kind === "assist") {
              const assistSession = state.job.sessionName;
              if (job.result.conversation) {
                state.assistConvos[assistSession] = job.result.conversation;
              }
              if (job.result.request && job.result.request.kind === "policy_request") {
                state.policyRequest = { session: assistSession, request: job.result.request };
              }
            }
            // An applied update supersedes whatever request prefilled it.
            if (verb === "update" && !job.error && state.policyRequest &&
                state.policyRequest.session === state.job.sessionName) {
              state.policyRequest = null;
            }
            // A finished create has a box to open — the composer's screen
            // has nothing left to say once its session exists.
            if (verb === "create" && !job.error) {
              state.create = null;
              location.hash = "#/s/" + encodeURIComponent(state.job.sessionName);
            }
            if (state.detail) {
              const detailName = state.detail.name;
              loadDetail(detailName);
              // A finished process verb probes for the live states — still
              // riding the explicit click that started the job.
              if (!state.job.error && verb.startsWith("process")) probe(detailName);
            }
            // An assist job's transcript ends with Claude's report — it
            // stays on screen until the user dismisses it.
            if (!job.error && state.job.verb !== "assist") setTimeout(() => {
              if (state.job && state.job.id === id) {
                state.job = null;
                render();
              }
            }, 4000);
          }
        });
    };
    setTimeout(tick, 400);
  };

  // Buttons carry what they do to the disk, and a disabled button carries
  // the reason it does not apply — that difference is the thing users get
  // wrong about persistent vs ephemeral boxes.
  const lifecycleButtons = (row) => {
    const name = row.state.spec.name;
    const persist = row.state.spec.persist;
    const live = row.live;
    const bar = el("div", "actions");
    const add = (label, className, enabled, reason, onClick) => {
      const b = button(label, className, onClick);
      if (!enabled) {
        b.disabled = true;
        b.title = reason;
      }
      bar.appendChild(b);
    };

    add(
      "Check live status",
      "btn",
      live === "running" || live === "paused",
      "the box is not running — there is nothing to ask",
      () => probe(name)
    );
    add(
      "Pause",
      "btn",
      live === "running",
      live === "paused" ? "already paused" : "only a running box can pause",
      () => runVerb(name, "pause")
    );
    add(
      "Resume",
      "btn",
      live === "paused" || (live === "stopped" && persist),
      persist
        ? "already running"
        : "an ephemeral session keeps no disk to resume",
      () => runVerb(name, "resume")
    );
    add(
      persist ? "Stop — parks it, disk kept" : "Stop — removes this session",
      "btn",
      live === "running" || live === "paused" || live === "starting" || live === "dead",
      live === "stopped" ? "already stopped" : "nothing to stop",
      () => runVerb(name, "stop")
    );
    const size = row.disk_bytes ? " (" + bytesHuman(row.disk_bytes) + ")" : "";
    add(
      persist ? "Destroy — deletes the disk" + size : "Destroy — deletes everything",
      "btn btn-danger",
      true,
      "",
      () => {
        state.modal = { name, row };
        render();
      }
    );
    return bar;
  };

  const renderJobBanner = (name) => {
    if (!state.job || state.job.sessionName !== name) return null;
    const j = state.job;
    const div = el("div", "job " + (j.error ? "job-error" : j.done ? "job-done" : "job-running"));
    const dismiss = () => div.appendChild(button("dismiss", "btn btn-small", () => {
      state.job = null;
      render();
    }));
    if (!j.done) {
      div.appendChild(el("span", "job-verb", j.verb + "…"));
      if (j.note) div.appendChild(el("span", "job-note", j.note));
    } else if (j.error) {
      div.appendChild(el("span", "job-verb", j.verb + " failed"));
      div.appendChild(el("pre", "job-err-text", j.error));
      if (j.hint) div.appendChild(el("span", "job-note", j.hint));
      dismiss();
    } else {
      div.appendChild(el("span", "job-verb", j.verb + " done"));
      if ((j.transcript || []).length) dismiss();
    }
    // The live transcript (the assist verb streams Claude's work). Rendered
    // as textContent in a <pre>, exactly like every other untrusted string.
    // A boot or process job folds it to its newest line — the line that
    // says what it is doing now — with the full log one click away; an
    // assist or compose run, or any failure, shows the whole thing, because
    // there the transcript IS the outcome.
    if ((j.transcript || []).length) {
      const expanded =
        j.showTranscript !== undefined
          ? j.showTranscript
          : j.verb === "assist" || j.verb === "compose" || !!j.error;
      if (!expanded) {
        div.appendChild(el("span", "job-note job-last-line", j.transcript[j.transcript.length - 1]));
      }
      const full = el("div", "job-transcript-wrap");
      if (j.transcriptTruncated) {
        full.appendChild(el("p", "caption", "…earlier transcript lines dropped…"));
      }
      const pre = el("pre", "job-transcript", j.transcript.join("\n\n"));
      full.appendChild(pre);
      full.hidden = !expanded;
      const toggle = button(expanded ? "Hide the full log" : "Show the full log", "btn btn-small", () => {
        // Remember the choice on the job, so the next poll's rebuild
        // keeps it; flip the DOM locally so the click answers at once.
        j.showTranscript = full.hidden;
        full.hidden = !full.hidden;
        toggle.textContent = full.hidden ? "Show the full log" : "Hide the full log";
      });
      div.appendChild(toggle);
      div.appendChild(full);
      // Keep the newest line in view while the job runs.
      setTimeout(() => { pre.scrollTop = pre.scrollHeight; }, 0);
    }
    return div;
  };

  const panel = (title) => {
    const p = el("section", "panel");
    p.appendChild(el("h3", "", title));
    return p;
  };

  const kv = (parent, key, value) => {
    const row = el("div", "kv");
    row.appendChild(el("span", "k", key));
    if (typeof value === "string") {
      row.appendChild(el("span", "v", value));
    } else {
      const v = el("span", "v");
      v.appendChild(value);
      row.appendChild(v);
    }
    parent.appendChild(row);
  };

  const copyButton = (text) =>
    button("copy", "btn btn-small", (ev) => {
      navigator.clipboard.writeText(text).then(() => {
        ev.target.textContent = "copied";
        setTimeout(() => (ev.target.textContent = "copy"), 1500);
      });
    });

  // disclose hides detail behind a toggle button. Presentation only: the
  // content is built either way, verbatim, and one click shows it. It is
  // never used on an approval ceremony — a summary that must be read to
  // the end (the approval pane, the edit review, the create review) is
  // always fully on screen, because a summary nobody could see is a
  // summary nobody approved.
  const disclose = (showLabel, content, open) => {
    const wrap = el("div", "disclose");
    content.hidden = !open;
    const b = button(open ? "Hide — " + showLabel : showLabel, "btn btn-small btn-disclose", () => {
      content.hidden = !content.hidden;
      b.textContent = content.hidden ? showLabel : "Hide — " + showLabel;
    });
    wrap.appendChild(b);
    wrap.appendChild(content);
    return wrap;
  };

  const renderDetail = () => {
    clear(main);
    const d = state.detail;
    const row = rowFor(d.name);

    const back = el("a", "back", "← all sandboxes");
    back.href = "#/";
    main.appendChild(back);

    if (!row) {
      main.appendChild(el("p", "notice", state.sessions === null ? "Loading…" : "No session named \"" + d.name + "\" — it may have been removed."));
      return;
    }
    const spec = row.state.spec;

    const head = el("div", "detail-head");
    head.appendChild(el("h2", "", spec.name));
    head.appendChild(chip(row.live));
    if ((row.live === "stopped" || row.live === "dead") && row.state.stop_reason) {
      head.appendChild(el("span", "whyoff", "off: " + stopWords(row.state.stop_reason)));
    }
    main.appendChild(head);

    const banner = renderJobBanner(d.name);
    if (banner) main.appendChild(banner);

    // A pending policy-change request from an assist run sits above the
    // fold: it is the one thing on this page waiting on the human.
    if (state.policyRequest && state.policyRequest.session === d.name) {
      main.appendChild(policyRequestCard(d.name, state.policyRequest.request));
    }

    const actions = lifecycleButtons(row);
    const editBtn = button("Edit policy", "btn", () => {
      location.hash = "#/s/" + encodeURIComponent(d.name) + "/edit";
    });
    actions.insertBefore(editBtn, actions.firstChild);
    main.appendChild(actions);

    const cols = el("div", "detail-cols");
    main.appendChild(cols);

    // The policy panel is the headline: the exact bytes the human approved.
    const polPanel = panel("Approved policy");
    if (d.policyErr) {
      polPanel.appendChild(el("p", "notice error", d.policyErr));
    } else if (!d.policy) {
      polPanel.appendChild(el("p", "notice", "Loading…"));
    } else {
      const digestRow = el("div", "kv");
      digestRow.appendChild(el("span", "k", "digest"));
      const dv = el("span", "v mono", d.policy.digest);
      digestRow.appendChild(dv);
      digestRow.appendChild(copyButton(d.policy.digest));
      polPanel.appendChild(digestRow);
      // A zero time serializes as year 1, not as an absent field — the
      // same guard uptimeOf applies to state.booted.
      if (row.state.updated && !row.state.updated.startsWith("0001-")) {
        kv(polPanel, "re-approved", new Date(row.state.updated).toLocaleString());
      }
      // The exact bytes sit one click away, verbatim — the Breakdown panel
      // beside this one is layout, never a second source of truth, and the
      // approval already happened, so this page may fold the summary.
      const summaryDetail = el("div", "");
      summaryDetail.appendChild(
        el("p", "caption", "as approved, verbatim — this is the summary the digest pins")
      );
      summaryDetail.appendChild(el("pre", "policy-pre", d.policy.summary));
      polPanel.appendChild(disclose("Show the approved summary", summaryDetail, false));
      const clone = el("div", "clone");
      clone.appendChild(el("p", "caption", "Clone this policy — boots a NEW session and still needs the approval step:"));
      const cmdRow = el("div", "cmd-row");
      cmdRow.appendChild(el("pre", "clone-pre", d.policy.clone_command));
      cmdRow.appendChild(copyButton(d.policy.clone_command));
      clone.appendChild(cmdRow);
      polPanel.appendChild(disclose("Show the clone command", clone, false));
    }
    cols.appendChild(polPanel);

    const right = el("div", "detail-right");
    cols.appendChild(right);

    if (d.policy) {
      right.appendChild(breakdownPanel(row, d.policy));
    }
    right.appendChild(assistPanel(row, d));
    right.appendChild(processesPanel(row, d));
    right.appendChild(logPanel(d));
  };

  // The policy-request card: Claude hit the approved policy's edge during
  // an assist run and asked for more. The card is rendered exactly like an
  // approval record — the UI supplies the labels, the request supplies only
  // values, no links, no markdown — and its one affordance is the existing
  // edit ceremony, prefilled. Reject discards data; nothing was applied.
  const policyRequestCard = (name, req) => {
    const card = el("section", "panel request-card");
    card.appendChild(el("h3", "", "Claude requests a policy change"));
    if (req.reason) approvalRow(card, "reason (Claude's words)", req.reason);
    const hosts = req.add_hosts || [];
    if (hosts.length) {
      const rowEl = approvalRow(card, "add hosts", hosts.join(", "));
      if (hosts.some((h) => h.split(".").some((l) => l.startsWith("xn--")))) {
        rowEl.appendChild(el("span", "chip chip-warn", "punycode hostname — check it"));
      }
    }
    if ((req.add_packages || []).length) approvalRow(card, "add packages", req.add_packages.join(", "));
    if (req.add_registries) approvalRow(card, "add registries", "yes — package installs all session");
    if ((req.add_forward_ports || []).length) approvalRow(card, "add ports", req.add_forward_ports.join(", "));
    if ((req.add_secret_names || []).length) approvalRow(card, "add secrets", req.add_secret_names.join(", "));
    card.appendChild(
      el(
        "p",
        "caption",
        "Nothing has changed yet. Review opens the policy editor prefilled with this request — the same diff, verbatim summary, and read-to-the-end approval apply, and approving restarts the box."
      )
    );
    const bar = el("div", "actions");
    const reject = button("Reject", "btn", () => {
      state.policyRequest = null;
      render();
    });
    bar.appendChild(reject);
    bar.appendChild(
      button("Review in the policy editor", "btn", () => {
        location.hash = "#/s/" + encodeURIComponent(name) + "/edit";
      })
    );
    card.appendChild(bar);
    return card;
  };

  // The assist pane: describe a process, and the operator's own Claude Code
  // CLI sets it up through the runanywhere MCP tools — under this box's
  // approved policy, which nothing on that path can widen. The server holds
  // no model key; no CLI on PATH means the pane says so and does nothing.
  const assistPanel = (row, d) => {
    const p = panel("Ask Claude to start a process");
    const assist = (state.meta && state.meta.assist) || { available: false };
    if (!assist.available) {
      p.appendChild(el("p", "notice", assist.reason || "The Claude Code CLI is not on PATH."));
      return p;
    }
    const sessionName = row.state.spec.name;
    // An open conversation makes this pane a back-and-forth: the next
    // message resumes a Claude that remembers what it did and why. The id
    // came from the last assist job's record; the server refuses one that
    // has expired or belongs to another box.
    const convo = state.assistConvos[sessionName] || "";
    p.appendChild(
      el(
        "p",
        "caption",
        (convo
          ? "This continues the conversation above — Claude remembers what it did in this box. "
          : "Describe the process. ") +
          "Your Claude Code CLI does the work through the MCP tools, under this box's approved policy — this pane cannot widen it. When the policy blocks the work, Claude can request a change, which you approve or reject."
      )
    );
    const area = el("textarea", "assist-input");
    area.rows = 3;
    area.placeholder = convo
      ? "e.g. the server answers 404 on / — check its log and fix the start command"
      : "e.g. start the dev server in /app on port 3000 and check that it answers";
    // render() rebuilds this panel on every SSE tick and job poll; the
    // draft lives in state so a rebuild never eats what was typed.
    area.value = d.assistDraft || "";
    area.addEventListener("input", () => { d.assistDraft = area.value; });
    p.appendChild(area);
    const err = el("p", "notice error");
    p.appendChild(err);
    const bar = el("div", "actions");
    const busy = state.job && state.job.sessionName === sessionName && !state.job.done;
    const send = (conversation) => {
      const text = area.value.trim();
      if (!text) {
        err.textContent = "describe the process first";
        return;
      }
      err.textContent = "";
      d.assistDraft = "";
      runVerb(sessionName, "assist", { instructions: text, conversation });
    };
    const go = button(convo ? "Reply to Claude" : "Send to Claude", "btn", () => send(convo));
    if (row.live !== "running") {
      go.disabled = true;
      go.title = "the box is not running — Claude can only work in a running session";
    } else if (busy) {
      go.disabled = true;
      go.title = "a job is already running for this session";
    }
    bar.appendChild(go);
    if (convo) {
      bar.appendChild(
        button("New conversation", "btn btn-small", () => {
          delete state.assistConvos[sessionName];
          render();
        })
      );
    }
    p.appendChild(bar);
    return p;
  };

  const breakdownPanel = (row, policy) => {
    const p = panel("Breakdown");
    const spec = row.state.spec;

    // Network: each effective host annotated with what contributed it.
    const contributed = {};
    for (const cap of policy.capabilities || []) {
      for (const h of cap.hosts || []) contributed[h] = "capability " + cap.name;
    }
    for (const h of policy.registry_hosts || []) {
      if (spec.allow_registries) contributed[h] = contributed[h] || "registry grant";
    }
    const hosts = policy.effective_hosts || [];
    if (hosts.length) {
      const listEl = el("ul", "hosts");
      for (const h of hosts) {
        const li = el("li", "", h);
        if (contributed[h]) li.appendChild(el("span", "annot", " — via " + contributed[h]));
        listEl.appendChild(li);
      }
      if (spec.allow_registries && (policy.registry_hosts || []).length) {
        for (const h of policy.registry_hosts) {
          if (!hosts.includes(h)) {
            const li = el("li", "", h);
            li.appendChild(el("span", "annot", " — via registry grant"));
            listEl.appendChild(li);
          }
        }
      }
      const wrap = el("div", "kv-block");
      wrap.appendChild(el("span", "k", "network"));
      wrap.appendChild(listEl);
      p.appendChild(wrap);
    } else if (spec.allow_registries && (policy.registry_hosts || []).length) {
      const listEl = el("ul", "hosts");
      for (const h of policy.registry_hosts) {
        const li = el("li", "", h);
        li.appendChild(el("span", "annot", " — via registry grant"));
        listEl.appendChild(li);
      }
      const wrap = el("div", "kv-block");
      wrap.appendChild(el("span", "k", "network"));
      wrap.appendChild(listEl);
      p.appendChild(wrap);
    } else {
      kv(p, "network", "none — all egress denied");
    }

    const secretNames = policy.effective_secret_names || [];
    if (secretNames.length) {
      const wrap = el("div", "kv-block");
      wrap.appendChild(el("span", "k", "secrets"));
      const listEl = el("ul", "");
      for (const s of secretNames) listEl.appendChild(el("li", "", s));
      wrap.appendChild(listEl);
      wrap.appendChild(el("p", "caption", "values are never shown and never on disk"));
      p.appendChild(wrap);
    }

    for (const cap of policy.capabilities || []) {
      const wrap = el("div", "kv-block");
      wrap.appendChild(el("span", "k", "capability"));
      const body = el("div", "");
      body.appendChild(el("div", "", cap.name + (cap.summary ? " — " + cap.summary : "")));
      if ((cap.scopes || []).length) body.appendChild(el("div", "caption", "scopes: " + cap.scopes.join("; ")));
      if ((cap.secret_names || []).length) body.appendChild(el("div", "caption", "needs secret: " + cap.secret_names.join(", ")));
      wrap.appendChild(body);
      p.appendChild(wrap);
    }

    if ((policy.packages || []).length) {
      kv(p, "packages", policy.packages.join(", ") + (policy.package_manager ? " (" + policy.package_manager + ")" : ""));
    }
    if (policy.runtime && policy.runtime !== "none") kv(p, "runtime", policy.runtime);
    // Forwarded ports, with the LIVE host address when the box is up: the
    // host side comes from state.forwards (it can differ from the guest
    // port when the port was busy on this machine at boot), and only the
    // ports listed here are reachable from this machine at all.
    if ((policy.forward_ports || []).length) {
      const forwards = row.state.forwards || {};
      const wrap = el("div", "kv-block");
      wrap.appendChild(el("span", "k", "ports"));
      const listEl = el("ul", "hosts");
      for (const guest of policy.forward_ports) {
        const li = el("li", "");
        const host = forwards[String(guest)];
        if (host) {
          li.appendChild(forwardLink(String(guest), host));
        } else {
          li.appendChild(el("span", "", guest + " → localhost (forwarded when the box runs)"));
        }
        listEl.appendChild(li);
      }
      wrap.appendChild(listEl);
      p.appendChild(wrap);
    }
    for (const [k, v] of Object.entries(policy.set_env || {})) {
      kv(p, "env", k + "=" + v);
    }
    if (policy.persist) {
      const size = row.disk_bytes ? bytesHuman(row.disk_bytes) + " — " : "";
      kv(p, "storage", size + "disk kept between runs; only `sandbox destroy` deletes it");
    }
    const idle = policy.idle_seconds;
    kv(p, "idle", idle < 0 ? "no timeout" : (idle === 0 ? "30m (default)" : idle + "s") + " with nothing running");
    if (policy.max_age_seconds > 0) kv(p, "lifetime", policy.max_age_seconds + "s hard cap");
    return p;
  };

  const processesPanel = (row, d) => {
    const p = panel("Processes");
    const sessionName = row.state.spec.name;
    const running = row.live === "running";
    const base = "/api/sessions/" + encodeURIComponent(sessionName) + "/processes";
    const notRunning = "the box is not running — resume it first";
    const recorded = row.state.processes || [];

    if (!recorded.length) {
      p.appendChild(el("p", "notice", "No managed processes recorded."));
    } else {
      p.appendChild(
        el("p", "caption", 'recorded in state.json — not asked of the box')
      );
      const canProbe = row.live === "running" || row.live === "paused";
      if (canProbe) {
        p.appendChild(button("Check live status", "btn btn-small", () => probe(sessionName)));
      }
      if (d.probeErr) p.appendChild(el("p", "notice error", d.probeErr));

      const live = {};
      let probed = false;
      if (d.probe && d.probe !== "pending") {
        probed = true;
        for (const ps of d.probe.processes || []) live[ps.name] = ps.state;
      }
      const listEl = el("div", "proc-list");
      for (const proc of recorded) {
        const rowEl = el("div", "proc " + (probed ? "" : "proc-recorded"));
        rowEl.appendChild(el("span", "proc-name", proc.name));
        if (probed) {
          const st = live[proc.name] || "unknown";
          const c = el("span", "chip chip-proc-" + st, st);
          if (st === "unknown" && row.live === "paused") {
            c.title = "the box is paused, so nothing inside it is running or gone";
            rowEl.appendChild(c);
            rowEl.appendChild(el("span", "caption", "paused — suspended, neither running nor gone"));
          } else {
            rowEl.appendChild(c);
          }
        }
        rowEl.appendChild(el("span", "proc-cmd", proc.command));
        if (proc.autostart) rowEl.appendChild(el("span", "pill", "autostart"));
        // Reachability, stated per process: a ready port that the approved
        // policy forwards gets its localhost link; one it does not forward
        // gets the reason Chrome cannot connect.
        if (proc.ready_port) {
          const host = (row.state.forwards || {})[String(proc.ready_port)];
          if (host) {
            rowEl.appendChild(forwardLink(String(proc.ready_port), host));
          } else if (!(row.state.spec.forward_ports || []).includes(proc.ready_port)) {
            rowEl.appendChild(
              el("span", "caption proc-unreachable",
                "port " + proc.ready_port + " is not forwarded — reachable only inside the box; Edit policy adds it")
            );
          }
        }
        // The per-process switches. Start restores the recorded command
        // (name-only, the on/off-switch shape); the daemon refuses what
        // does not apply ("already running") and the banner shows it.
        const acts = el("span", "proc-actions");
        const small = (label, onClick) => {
          const b = button(label, "btn btn-small", onClick);
          if (!running) {
            b.disabled = true;
            b.title = notRunning;
          }
          acts.appendChild(b);
        };
        const procPath = base + "/" + encodeURIComponent(proc.name);
        small("start", () => runJob(sessionName, "process start", base, { process: proc.name }));
        small("restart", () => runJob(sessionName, "process restart", procPath + "/restart"));
        small("stop", () => runJob(sessionName, "process stop", procPath + "/stop"));
        rowEl.appendChild(acts);
        listEl.appendChild(rowEl);
      }
      if (d.probe === "pending") p.appendChild(el("p", "notice", "asking the box…"));
      p.appendChild(listEl);
    }

    // Start a new process — the manual half of the assist pane. It runs
    // under the approved policy like any exec; there is no autostart here
    // (arming it needs the CLI's --confirm-autostart, a deliberate ask).
    p.appendChild(el("p", "caption", "Start a new process — a guest shell command, run in /app under the approved policy:"));
    const draft = d.procDraft || (d.procDraft = { name: "", command: "", port: "" });
    const form = el("div", "proc-form");
    const input = (key, className, placeholder) => {
      const i = el("input", "proc-input " + className);
      i.type = "text";
      i.placeholder = placeholder;
      i.value = draft[key];
      i.addEventListener("input", () => { draft[key] = i.value; });
      form.appendChild(i);
      return i;
    };
    const nameIn = input("name", "proc-in-name", "name (e.g. web)");
    const cmdIn = input("command", "proc-in-cmd", "command (e.g. python3 -m http.server 8000)");
    const portIn = input("port", "proc-in-port", "ready port (optional)");
    p.appendChild(form);
    // Say up front when the typed port is one this machine will not be able
    // to reach — before the start, not after the failed curl.
    const portNote = el("p", "caption proc-unreachable");
    const updatePortNote = () => {
      const n = parseInt(portIn.value.trim(), 10);
      portNote.textContent =
        !isNaN(n) && n > 0 && !(row.state.spec.forward_ports || []).includes(n)
          ? "port " + n + " is not in the approved forwarded ports — the process can run, but this machine cannot reach it. Edit policy adds the port (and restarts the box)."
          : "";
    };
    portIn.addEventListener("input", updatePortNote);
    updatePortNote();
    p.appendChild(portNote);
    const err = el("p", "notice error");
    p.appendChild(err);
    const bar = el("div", "actions");
    const go = button("Start process", "btn", () => {
      const name = nameIn.value.trim();
      const command = cmdIn.value.trim();
      const portText = portIn.value.trim();
      if (!name) {
        err.textContent = "give the process a name";
        return;
      }
      let port = 0;
      if (portText !== "") {
        port = parseInt(portText, 10);
        if (isNaN(port) || port < 1 || port > 65535) {
          err.textContent = "ready port must be a port number";
          return;
        }
      }
      err.textContent = "";
      d.procDraft = { name: "", command: "", port: "" };
      runJob(sessionName, "process start", base, {
        process: name,
        command: command,
        ready_port: port,
      });
    });
    if (!running) {
      go.disabled = true;
      go.title = notRunning;
    }
    bar.appendChild(go);
    p.appendChild(bar);
    return p;
  };

  const logPanel = (d) => {
    const p = panel("Session log");
    if (d.logs === null) {
      p.appendChild(el("p", "notice", "Loading…"));
      return p;
    }
    if (!d.logs) {
      p.appendChild(el("p", "notice", "No log yet."));
      return p;
    }
    const pre = el("pre", "log-pre", d.logs);
    p.appendChild(pre);
    if (d.logLines < 1000) {
      p.appendChild(button("load more", "btn btn-small", () => loadLogs(d.name, 1000)));
    }
    return p;
  };

  // --- destroy modal -------------------------------------------------------
  // The typed-name confirmation is enforced server-side; this dialog is the
  // human half of the same gate, and it names everything the destroy takes.
  const renderModal = () => {
    const m = state.modal;
    if (!m) return null;
    const row = rowFor(m.name) || m.row;
    const spec = row.state.spec;
    const overlay = el("div", "overlay");
    const box = el("div", "modal");
    box.appendChild(el("h3", "", "Destroy " + spec.name));
    const facts = el("ul", "");
    if (spec.persist) {
      facts.appendChild(
        el("li", "", "deletes its disk" + (row.disk_bytes ? " (" + bytesHuman(row.disk_bytes) + ")" : "") +
          (state.meta ? " at " + state.meta.root + "/" + spec.name + "/vm" : ""))
      );
    }
    facts.appendChild(el("li", "", spec.repo_dir
      ? "the mounted repo dir is NOT touched: " + spec.repo_dir
      : "deletes its scratch workspace"));
    const procs = (row.state.processes || []).length;
    if (procs) facts.appendChild(el("li", "", "its " + procs + " recorded process(es) go with it"));
    facts.appendChild(el("li", "", "nothing undoes this"));
    box.appendChild(facts);

    box.appendChild(el("p", "caption", "Type the session name to confirm:"));
    const input = el("input", "confirm-input");
    input.type = "text";
    input.placeholder = spec.name;
    box.appendChild(input);

    const err = el("p", "notice error");
    box.appendChild(err);

    const bar = el("div", "actions");
    bar.appendChild(button("Cancel", "btn", () => {
      state.modal = null;
      render();
    }));
    const go = button("Destroy", "btn btn-danger", () => {
      // The server re-checks both fields; this copy exists only so a typo
      // fails here instead of after a round trip.
      api("/api/sessions/" + encodeURIComponent(spec.name) + "/policy")
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error("could not read the policy digest"))))
        .then((policy) => {
          state.modal = null;
          render();
          runVerb(spec.name, "destroy", {
            confirm_name: input.value,
            digest: policy.digest,
          });
        })
        .catch((e) => {
          err.textContent = String(e.message || e);
        });
    });
    bar.appendChild(go);
    box.appendChild(bar);
    overlay.appendChild(box);
    setTimeout(() => input.focus(), 0);
    return overlay;
  };

  // --- policy editing (M4): edit → preview → apply ------------------------
  // The form holds the FULL destination policy; what it submits is what the
  // human sees, so omission cannot silently revoke anything. The server
  // recomputes every digest — nothing the form sends is trusted.
  const loadEdit = (name) => {
    state.edit = { name, view: null, preview: null, error: null };
    render();
    api("/api/sessions/" + encodeURIComponent(name) + "/edit")
      .then((r) => r.json().then((body) => ({ ok: r.ok, body })))
      .then(({ ok, body }) => {
        if (!state.edit || state.edit.name !== name) return;
        if (!ok) {
          state.edit.error = body.error || "could not load the policy";
        } else {
          state.edit.view = body;
        }
        render();
      })
      .catch((e) => {
        if (state.edit && state.edit.name === name) {
          state.edit.error = String(e);
          render();
        }
      });
  };

  const splitList = (text) =>
    text
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

  // buildDraftSpec reads the form back into a spec object. Empty
  // collections are OMITTED, never sent as [] — the digest is JSON, where
  // [] and null differ (the server normalizes too; this keeps the payload
  // honest).
  const buildDraftSpec = (form, name) => {
    const spec = { name };
    const repo = form.repo.value.trim();
    if (repo) spec.repo_dir = repo;
    if (form.runtime.value) spec.runtime = form.runtime.value;
    const pkgs = splitList(form.packages.value);
    if (pkgs.length) spec.packages = pkgs;
    const hosts = splitList(form.hosts.value);
    if (hosts.length) spec.allow_hosts = hosts;
    spec.allow_registries = form.registries.checked;
    const caps = Array.from(form.querySelectorAll("input[data-cap]:checked")).map(
      (c) => c.dataset.cap
    );
    if (caps.length) spec.capabilities = caps;
    if (form.persist.checked) spec.persist = true;
    const ports = splitList(form.ports.value).map(Number);
    if (ports.length) spec.forward_ports = ports;
    const secrets = splitList(form.secrets.value);
    if (secrets.length) spec.secret_names = secrets;
    const env = {};
    for (const line of form.setenv.value.split("\n")) {
      const t = line.trim();
      if (!t) continue;
      const i = t.indexOf("=");
      if (i <= 0) throw new Error('env lines are K=V, got "' + t + '"');
      env[t.slice(0, i)] = t.slice(i + 1);
    }
    if (Object.keys(env).length) spec.set_env = env;
    const idle = form.idle.value.trim();
    if (idle !== "") spec.idle_seconds = parseInt(idle, 10);
    const maxAge = form.maxage.value.trim();
    if (maxAge !== "") spec.max_age_seconds = parseInt(maxAge, 10);
    return spec;
  };

  const field = (form, label, name, value, hint) => {
    const wrap = el("label", "field");
    wrap.appendChild(el("span", "field-label", label));
    const input = el("input");
    input.type = "text";
    input.name = name;
    input.value = value;
    wrap.appendChild(input);
    if (hint) wrap.appendChild(el("span", "caption", hint));
    form.appendChild(wrap);
  };

  // specFormFields builds the policy form itself — every field of a spec,
  // in one place, because the editor (M4) and the composer (M8) must offer
  // the same grants in the same words. A grant that appears in one and not
  // the other is a grant a human meets in two different framings.
  // vocab supplies what this binary can provision; lock disables the
  // persist control with its reason (an update may not drop persistence).
  const specFormFields = (form, spec, vocab, lock) => {
    field(form, "repo dir", "repo", spec.repo_dir || "", "host directory mounted read-write at /app; empty = private scratch workspace");
    const rtWrap = el("label", "field");
    rtWrap.appendChild(el("span", "field-label", "runtime"));
    const rtSel = el("select");
    rtSel.name = "runtime";
    for (const rt of [""].concat(vocab.runtimes || [])) {
      const opt = el("option", "", rt === "" ? "(none)" : rt);
      opt.value = rt;
      if ((spec.runtime || "") === rt) opt.selected = true;
      rtSel.appendChild(opt);
    }
    rtWrap.appendChild(rtSel);
    form.appendChild(rtWrap);

    field(form, "packages", "packages", (spec.packages || []).join(", "), "comma-separated; installed at boot; part of the approval digest");
    field(form, "allowed hosts", "hosts", (spec.allow_hosts || []).join(", "), "egress allowlist; wildcards are refused — list exact hostnames");

    const regWrap = el("label", "field field-check");
    const regBox = el("input");
    regBox.type = "checkbox";
    regBox.name = "registries";
    regBox.checked = !!spec.allow_registries;
    regWrap.appendChild(regBox);
    regWrap.appendChild(el("span", "", "registries — the runtime's package registries stay reachable all session"));
    form.appendChild(regWrap);

    if ((vocab.capabilities || []).length) {
      const capWrap = el("div", "field");
      capWrap.appendChild(el("span", "field-label", "capabilities"));
      for (const cap of vocab.capabilities) {
        const lab = el("label", "field-check");
        const box = el("input");
        box.type = "checkbox";
        box.dataset.cap = cap;
        box.checked = (spec.capabilities || []).includes(cap);
        lab.appendChild(box);
        lab.appendChild(el("span", "", cap));
        capWrap.appendChild(lab);
      }
      form.appendChild(capWrap);
    }

    const perWrap = el("label", "field field-check");
    const perBox = el("input");
    perBox.type = "checkbox";
    perBox.name = "persist";
    perBox.checked = !!spec.persist;
    if (lock && lock.persistLocked) {
      perBox.disabled = true;
      perWrap.title = lock.persistReason;
    }
    perWrap.appendChild(perBox);
    perWrap.appendChild(
      el("span", "", "persist — keep the disk when it stops" + (lock && lock.persistLocked ? " (cannot be taken away: " + lock.persistReason + ")" : ""))
    );
    form.appendChild(perWrap);

    field(form, "forwarded ports", "ports", (spec.forward_ports || []).join(", "), "guest ports forwarded to localhost");
    field(form, "secrets", "secrets", (spec.secret_names || []).join(", "), "names only; values come from the keychain/environment at boot");

    const envWrap = el("label", "field");
    envWrap.appendChild(el("span", "field-label", "env (K=V per line)"));
    const envArea = el("textarea");
    envArea.name = "setenv";
    envArea.rows = 3;
    envArea.value = Object.entries(spec.set_env || {})
      .map(([k, v]) => k + "=" + v)
      .join("\n");
    envWrap.appendChild(envArea);
    form.appendChild(envWrap);

    field(form, "idle seconds", "idle", String(spec.idle_seconds || 0), "0 = default 30m; negative = no timeout");
    field(form, "max age seconds", "maxage", String(spec.max_age_seconds || 0), "0 = no lifetime cap");
  };

  // A wildcard host is refused by the server (the firewall cannot enforce
  // one), so it is caught here too — a round trip to be told what the
  // caption already said is friction, not safety.
  const wildcardIn = (hosts) => (hosts || []).find((h) => h.includes("*")) || "";

  const renderEdit = () => {
    const e = state.edit;
    // A pending policy-change request prefills this form with its merged
    // spec — Claude's proposal folded into the current policy, computed
    // and validated server-side. It changes only what the form STARTS
    // from; the diff, the verbatim summary, and the typed-name approval
    // below are what decide anything.
    const pr =
      state.policyRequest && state.policyRequest.session === e.name
        ? state.policyRequest.request
        : null;
    // A stream reconnect or SSE tick calls render(); rebuilding the form
    // then would wipe whatever the user has typed into it. The form is
    // rebuilt only when the edit flow itself changes shape.
    const key =
      (e.view ? "form" : "loading") +
      (e.preview ? ":review" : "") +
      (e.error ? ":error" : "") +
      (pr ? ":request" : "");
    if (e.renderedKey === key) return;
    e.renderedKey = key;
    clear(main);
    const back = el("a", "back", "← back to " + e.name);
    back.href = "#/s/" + encodeURIComponent(e.name);
    main.appendChild(back);
    main.appendChild(el("h2", "", "Edit policy — " + e.name));

    if (e.error) {
      main.appendChild(el("p", "notice error", e.error));
      return;
    }
    if (!e.view) {
      main.appendChild(el("p", "notice", "Loading…"));
      return;
    }
    if (e.preview) {
      renderReview();
      return;
    }
    const view = e.view;
    let spec = view.spec;
    if (pr && pr.merged) {
      spec = pr.merged;
      main.appendChild(
        el(
          "p",
          "notice request-note",
          "Prefilled with Claude's policy-change request" +
            (pr.reason ? " — " + pr.reason : "") +
            ". Review every field; nothing applies until you approve the diff."
        )
      );
    }
    main.appendChild(
      el(
        "p",
        "caption",
        "An edit is re-approved and restarts the box under the new policy. Only what the review step shows is what happens."
      )
    );

    const form = el("form", "edit-form");
    form.addEventListener("submit", (ev) => ev.preventDefault());

    specFormFields(form, spec, view, {
      persistLocked: view.persist_locked,
      persistReason: view.persist_reason,
    });

    const err = el("p", "notice error");
    form.appendChild(err);

    const bar = el("div", "actions");
    bar.appendChild(
      button("Preview changes", "btn", () => {
        let draft;
        try {
          draft = buildDraftSpec(form, view.spec.name);
        } catch (ex) {
          err.textContent = String(ex.message || ex);
          return;
        }
        const wild = wildcardIn(draft.allow_hosts);
        if (wild) {
          err.textContent = 'wildcard host "' + wild + '" — the firewall cannot enforce one; list exact hostnames';
          return;
        }
        apiPost("/api/sessions/" + encodeURIComponent(e.name) + "/preview", { spec: draft })
          .then((r) => r.json().then((body) => ({ ok: r.ok, body })))
          .then(({ ok, body }) => {
            if (!ok) {
              err.textContent = body.error + (body.hint ? " — " + body.hint : "");
              return;
            }
            e.preview = body;
            e.draft = draft;
            render();
          })
          .catch((ex) => (err.textContent = String(ex)));
      })
    );
    main.appendChild(form);
    main.appendChild(bar);
  };

  // The review step: the diff with widening rows called out, the verbatim
  // update summary (the carried-forward section is part of it and never
  // collapsed — it is the half a human cannot work out for themselves),
  // and an Approve button that unlocks only once the summary has been
  // scrolled to its end — the same gate the approval pane and the create
  // review use. The transition digest pins the box and the change, so no
  // typed name is asked for here; destroy keeps its typed name because no
  // digest can protect a delete.
  const renderReview = () => {
    const e = state.edit;
    const p = e.preview;
    main.appendChild(el("h3", "", "Review the change"));

    if (!p.changes || p.changes.length === 0) {
      main.appendChild(el("p", "notice", "The box already has this policy — nothing to update."));
      main.appendChild(button("Back", "btn", () => {
        e.preview = null;
        render();
      }));
      return;
    }
    const widening = p.changes.filter((c) => c.widens).length;
    main.appendChild(
      el(
        "p",
        widening ? "review-count review-widens" : "review-count",
        p.changes.length + " change(s)" + (widening ? ", " + widening + " grant(s) new reach" : " — nothing grants new reach")
      )
    );
    const table = el("div", "diff");
    for (const c of p.changes) {
      const rowEl = el("div", "diff-row" + (c.widens ? " diff-widens" : ""));
      rowEl.appendChild(el("span", "diff-field", c.field));
      rowEl.appendChild(el("span", "diff-before", c.before || "—"));
      rowEl.appendChild(el("span", "diff-arrow", "→"));
      rowEl.appendChild(el("span", "diff-after", c.after || "—"));
      if (c.widens) rowEl.appendChild(el("span", "pill pill-widens", "widens"));
      table.appendChild(rowEl);
    }
    main.appendChild(table);

    main.appendChild(el("p", "caption", "The full summary, verbatim — including what the box carries across the restart. Read it to the end:"));
    const pre = el("pre", "policy-pre ap-summary", p.summary);
    main.appendChild(pre);

    const term = el("div", "");
    const cmdRow = el("div", "cmd-row");
    cmdRow.appendChild(el("pre", "clone-pre", p.update_command));
    cmdRow.appendChild(copyButton(p.update_command));
    term.appendChild(cmdRow);
    main.appendChild(disclose("Show the terminal command", term, false));

    main.appendChild(el("p", "caption", "Applying restarts the box under this policy."));
    const err = el("p", "notice error");
    main.appendChild(err);

    const bar = el("div", "actions");
    bar.appendChild(
      button("Back to the form", "btn", () => {
        e.preview = null;
        render();
      })
    );
    const approve = button("Approve and restart", "btn btn-danger", () => {
        apiPost("/api/sessions/" + encodeURIComponent(e.name) + "/update", {
          spec: e.draft,
          update_digest: p.update_digest,
        })
          .then((r) => r.json().then((body) => ({ status: r.status, body })))
          .then(({ status, body }) => {
            if (status === 202 || status === 409) {
              state.edit = null;
              state.job = { id: body.job_id, sessionName: e.name, verb: "update", note: "", done: false };
              location.hash = "#/s/" + encodeURIComponent(e.name);
              pollJob(body.job_id);
            } else {
              err.textContent = body.error + (body.hint ? " — " + body.hint : "");
            }
          })
          .catch((ex) => (err.textContent = String(ex)));
      });
    // The same unlock the approval pane and the create review use: a
    // summary nobody scrolled is a summary nobody approved.
    const unlockIfRead = () => {
      if (pre.scrollHeight - pre.scrollTop - pre.clientHeight < 4) {
        approve.disabled = false;
        approve.title = "";
      }
    };
    approve.disabled = true;
    approve.title = "scroll the summary to the end first";
    pre.addEventListener("scroll", unlockIfRead);
    setTimeout(unlockIfRead, 0); // short summaries need no scroll
    bar.appendChild(approve);
    main.appendChild(bar);
  };

  // --- new sandbox (M8): compose → review → create ------------------------
  // The window composes a policy here, which it may do for one reason: the
  // human is the composer. The ceremony is what makes that legitimate, and
  // it is the editor's — the summary is shown VERBATIM as the server
  // rendered it, and the create step sends back the digest the review
  // displayed, which the server recomputes from the spec it will boot and
  // refuses on a mismatch. Nothing typed here is trusted by the server.
  const loadCreate = () => {
    state.create = { view: null, plan: null, draft: null, error: null };
    render();
    api("/api/new")
      .then((r) => r.json().then((body) => ({ ok: r.ok, body })))
      .then(({ ok, body }) => {
        if (!state.create) return;
        if (!ok) {
          state.create.error = body.error || "could not load the form";
        } else {
          state.create.view = body;
        }
        render();
      })
      .catch((e) => {
        if (state.create) {
          state.create.error = String(e);
          render();
        }
      });
  };

  // previewDraft sends a compose draft to the preview route and opens the
  // review step directly — the click the form's "Preview the policy"
  // button would have cost. Nothing else changes: the review shows the
  // server-rendered summary verbatim behind the same scroll gate, and the
  // create step still echoes a digest the server recomputes. A draft the
  // preview refuses falls back to the form with the refusal shown.
  const previewDraft = (c) => {
    const draft = Object.assign({}, c.draft);
    draft.name = (c.draftName || "").trim();
    c.procSend = null;
    if (c.proc && c.proc.name && c.proc.command) {
      const port = parseInt(c.proc.port, 10);
      c.procSend = {
        name: c.proc.name,
        command: c.proc.command,
        ready_port: isNaN(port) || port < 1 ? 0 : port,
      };
    }
    apiPost("/api/new/preview", { spec: draft })
      .then((r) => r.json().then((body) => ({ ok: r.ok, body })))
      .then(({ ok, body }) => {
        if (!state.create) return;
        if (!ok) {
          c.warnings = (c.warnings || []).concat([
            "the draft did not pass the preview: " + body.error + (body.hint ? " — " + body.hint : ""),
          ]);
          c.mode = "form";
          render();
          return;
        }
        c.draft = draft;
        c.plan = body;
        c.mode = "form"; // where "Back to the form" lands
        render();
      })
      .catch((ex) => {
        if (!state.create) return;
        c.warnings = (c.warnings || []).concat(["the preview failed: " + String(ex)]);
        c.mode = "form";
        render();
      });
  };

  const renderCreate = () => {
    const c = state.create;
    const job =
      state.job && (state.job.verb === "create" || state.job.verb === "compose")
        ? state.job
        : null;
    const assistOK = !!(state.meta && state.meta.assist && state.meta.assist.available);
    // Describe-first: the agent-led path is the primary one when the CLI
    // is on PATH, and the manual form is one click away — both end at the
    // same preview/approve ceremony.
    if (!c.mode) c.mode = assistOK ? "describe" : "form";
    // The form is rebuilt only when the flow changes shape; an SSE tick
    // must not wipe what the user has typed. While the create job runs
    // there is no input on screen, so its ticking transcript may rebuild.
    const key =
      (c.view ? "form" : "loading") +
      ":" + c.mode +
      (c.explanation ? ":drafted" : "") +
      ":" + (c.warnings || []).length +
      (c.plan ? ":review" : "") +
      (c.error ? ":error" : "") +
      (job ? ":job:" + job.verb + ":" + job.done + ":" + (job.note || "") + ":" + (job.transcript || []).length : "");
    if (c.renderedKey === key) return;
    c.renderedKey = key;
    clear(main);
    const back = el("a", "back", "← back to all sandboxes");
    back.href = "#/";
    main.appendChild(back);
    main.appendChild(el("h2", "", "New sandbox"));

    if (job) {
      const banner = renderJobBanner(job.sessionName);
      if (banner) main.appendChild(banner);
      if (!job.done) {
        main.appendChild(
          el(
            "p",
            "caption",
            job.verb === "compose"
              ? "Claude is drafting the policy from your description. The draft fills the form for your review — nothing starts from it."
              : "Booting " + job.sessionName + ". The box opens by itself when it is ready; leaving this page does not stop it."
          )
        );
        return;
      }
    }
    if (c.error) {
      main.appendChild(el("p", "notice error", c.error));
      return;
    }
    if (!c.view) {
      main.appendChild(el("p", "notice", "Loading…"));
      return;
    }
    if (c.plan) {
      renderCreateReview();
      return;
    }
    if (c.mode === "describe") {
      renderDescribe(c);
      return;
    }
    const view = c.view;
    main.appendChild(
      el(
        "p",
        "caption",
        "Everything this box will ever be able to touch is declared here and fixed for the life of the boot. The next step shows the summary you approve."
      )
    );
    if (c.explanation || (c.warnings || []).length) {
      const note = el("div", "draft-note");
      note.appendChild(
        el(
          "p",
          "notice",
          "Claude drafted this policy from your description — it has not seen your files. Review every field; nothing starts until you approve the summary on the next step."
        )
      );
      if (c.explanation) note.appendChild(el("pre", "draft-explanation", c.explanation));
      for (const wtext of c.warnings || []) {
        note.appendChild(el("p", "notice error", wtext));
      }
      main.appendChild(note);
    }
    if (view.require_gui) {
      main.appendChild(
        el(
          "p",
          "caption",
          "This machine requires GUI approval for anything above zero-grant — approving here is that approval, and it is recorded."
        )
      );
    }

    const form = el("form", "edit-form");
    form.addEventListener("submit", (ev) => ev.preventDefault());
    field(form, "name", "name", c.draftName || view.suggested_name || "", "lowercase letters, digits and hyphens; names the box everywhere");
    specFormFields(form, c.draft || {}, view, null);

    // The first process — the thing the box exists to run, started in the
    // same create job once the box is up. It is not a grant (it runs under
    // the approved policy above, exactly as the Processes panel would run
    // it), so it sits on the form and never in the summary or the digest.
    const proc = c.proc || (c.proc = { name: "", command: "", port: "" });
    form.appendChild(el("span", "field-label", "first process (optional) — started after the boot, under the policy above"));
    field(form, "process name", "procname", proc.name, "lowercase letters, digits and hyphens");
    field(form, "process command", "proccmd", proc.command, "guest shell command, run in /app");
    field(form, "process ready port", "procport", proc.port, "the port it listens on — put it in the forwarded ports above if this machine must reach it");

    const err = el("p", "notice error");
    form.appendChild(err);

    const bar = el("div", "actions");
    if (assistOK) {
      bar.appendChild(
        button("Describe it instead", "btn", () => {
          c.mode = "describe";
          render();
        })
      );
    }
    bar.appendChild(
      button("Preview the policy", "btn", () => {
        let draft;
        try {
          // elements.namedItem, not form.name: "name" is a property of
          // HTMLFormElement itself, so form.name is the form's own name
          // attribute and never the field the user typed into.
          const nameInput = form.elements.namedItem("name");
          draft = buildDraftSpec(form, (nameInput ? nameInput.value : "").trim());
        } catch (ex) {
          err.textContent = String(ex.message || ex);
          return;
        }
        const wild = wildcardIn(draft.allow_hosts);
        if (wild) {
          err.textContent = 'wildcard host "' + wild + '" — the firewall cannot enforce one; list exact hostnames';
          return;
        }
        // The first process, read back like every spec field. Empty means
        // none; a half-filled one is refused here, before the summary.
        const pn = form.elements.namedItem("procname").value.trim();
        const pc = form.elements.namedItem("proccmd").value.trim();
        const pp = form.elements.namedItem("procport").value.trim();
        c.proc = { name: pn, command: pc, port: pp };
        c.procSend = null;
        if (pn || pc || pp) {
          if (!pn || !pc) {
            err.textContent = "the first process needs both a name and a command — clear both fields to start without one";
            return;
          }
          let port = 0;
          if (pp !== "") {
            port = parseInt(pp, 10);
            if (isNaN(port) || port < 1 || port > 65535) {
              err.textContent = "the process ready port must be a port number";
              return;
            }
          }
          c.procSend = { name: pn, command: pc, ready_port: port };
        }
        apiPost("/api/new/preview", { spec: draft })
          .then((r) => r.json().then((body) => ({ ok: r.ok, body })))
          .then(({ ok, body }) => {
            if (!ok) {
              err.textContent = body.error + (body.hint ? " — " + body.hint : "");
              return;
            }
            c.plan = body;
            c.draft = draft;
            c.draftName = draft.name;
            render();
          })
          .catch((ex) => (err.textContent = String(ex)));
      })
    );
    main.appendChild(form);
    main.appendChild(bar);
  };

  // The describe pane — the agent-led way in (M9). The operator says what
  // the sandbox is for; their own Claude Code CLI drafts the policy with
  // no tools and no sight of the machine. The draft only prefills the
  // manual form: Claude composes, the human approves, and the ceremony
  // between them is the unchanged preview/create pair.
  const renderDescribe = (c) => {
    main.appendChild(
      el(
        "p",
        "caption",
        "Say what the sandbox is for — including the process it should run, if any. Claude drafts the process first and derives a least-privilege policy from what it needs (its packages, its hosts, its port among the forwarded ports) — it has no tools and has not seen your files. A clean draft goes straight to the summary you approve; every field stays one click away behind “Back to the form”, and nothing boots before your approval. The process starts in the same go, right after the boot."
      )
    );
    const area = el("textarea", "assist-input describe-input");
    area.rows = 4;
    area.placeholder =
      "e.g. a python box that runs a dev server on port 8000 which I can open from this machine, needs the requests package, and can call api.example.com";
    area.value = c.describeDraft || "";
    area.addEventListener("input", () => {
      c.describeDraft = area.value;
    });
    main.appendChild(area);
    const err = el("p", "notice error");
    main.appendChild(err);
    const bar = el("div", "actions");
    const go = button("Draft the policy with Claude", "btn", () => {
      const text = area.value.trim();
      if (!text) {
        err.textContent = "describe the sandbox first";
        return;
      }
      err.textContent = "";
      runJob("(new)", "compose", "/api/new/assist", { description: text });
    });
    if (state.job && state.job.verb === "compose" && !state.job.done) {
      go.disabled = true;
      go.title = "a draft is already running";
    }
    bar.appendChild(go);
    bar.appendChild(
      button("Configure manually instead", "btn", () => {
        c.mode = "form";
        render();
      })
    );
    main.appendChild(bar);
  };

  // The review step: the exact summary this start will enforce, the
  // terminal command that boots the same policy, and a Create button that
  // unlocks only once the summary has been read to its end.
  const renderCreateReview = () => {
    const c = state.create;
    const p = c.plan;
    main.appendChild(el("h3", "", "Approve this policy"));
    if (p.zero_grant) {
      main.appendChild(
        el("p", "notice", "Zero-grant — no network, no secrets, no host directory, no persistence. There is nothing here to grant away.")
      );
    } else {
      main.appendChild(
        el("p", "review-count review-widens", "This policy grants the box reach it would not otherwise have — read every line.")
      );
    }
    if (c.explanation) {
      const why = el("div", "draft-note");
      why.appendChild(
        el("p", "caption", "Claude drafted this policy from your description — it has not seen your files. Its explanation:")
      );
      why.appendChild(el("pre", "draft-explanation", c.explanation));
      main.appendChild(disclose("Show why Claude chose this policy", why, false));
    }
    main.appendChild(el("p", "caption", "The exact summary this session will enforce:"));
    const pre = el("pre", "policy-pre ap-summary", p.summary);
    main.appendChild(pre);

    // The first process, stated next to the summary and never inside it: it
    // is not a grant — it runs under the policy above, exactly as a process
    // started from the box's page would.
    if (c.procSend) {
      const note = el("div", "draft-note");
      note.appendChild(el("p", "caption", "After the boot, this box starts one process (not a grant — it runs under the policy above):"));
      note.appendChild(el("pre", "clone-pre", c.procSend.name + ": $ " + c.procSend.command));
      if (
        c.procSend.ready_port > 0 &&
        !((c.draft && c.draft.forward_ports) || []).includes(c.procSend.ready_port)
      ) {
        note.appendChild(
          el("p", "notice error",
            "the process listens on port " + c.procSend.ready_port +
            ", but this policy does not forward that port — the process will run, and this machine will not reach it. Go back and add the port to the forwarded ports if you need it.")
        );
      }
      main.appendChild(note);
    }

    const term = el("div", "");
    term.appendChild(el("p", "caption", "The same policy from a terminal:"));
    const cmdRow = el("div", "cmd-row");
    cmdRow.appendChild(el("pre", "clone-pre", p.start_command));
    cmdRow.appendChild(copyButton(p.start_command));
    term.appendChild(cmdRow);
    main.appendChild(disclose("Show the terminal command", term, false));

    const err = el("p", "notice error");
    main.appendChild(err);

    const bar = el("div", "actions");
    bar.appendChild(
      button("Back to the form", "btn", () => {
        c.plan = null;
        render();
      })
    );
    const create = button("Approve and create", "btn btn-danger", () => {
      create.disabled = true;
      const body = { spec: c.draft, digest: p.digest };
      if (c.procSend) body.process = c.procSend;
      apiPost("/api/new/create", body)
        .then((r) => r.json().then((body) => ({ status: r.status, body })))
        .then(({ status, body }) => {
          if (status === 202 || status === 409) {
            state.job = { id: body.job_id, sessionName: c.draft.name, verb: "create", note: "", done: false };
            render();
            pollJob(body.job_id);
          } else {
            create.disabled = false;
            err.textContent = body.error + (body.hint ? " — " + body.hint : "");
          }
        })
        .catch((ex) => {
          create.disabled = false;
          err.textContent = String(ex);
        });
    });
    // The same unlock the approval pane uses, for the same reason: a
    // summary nobody scrolled is a summary nobody approved. A zero-grant
    // policy has nothing to read, so it needs no gate.
    if (!p.zero_grant) {
      const unlockIfRead = () => {
        if (pre.scrollHeight - pre.scrollTop - pre.clientHeight < 4) {
          create.disabled = false;
          create.title = "";
        }
      };
      create.disabled = true;
      create.title = "scroll the summary to the end first";
      pre.addEventListener("scroll", unlockIfRead);
      setTimeout(unlockIfRead, 0); // short summaries need no scroll
    }
    bar.appendChild(create);
    main.appendChild(bar);
  };

  // --- routing + render ------------------------------------------------
  const route = () => {
    const h = location.hash || "#/";
    const editMatch = h.match(/^#\/s\/(.+)\/edit$/);
    const m = h.match(/^#\/s\/([^/]+)$/);
    if (h === "#/new") {
      state.detail = null;
      state.edit = null;
      if (!state.create) loadCreate();
    } else if (editMatch) {
      const name = decodeURIComponent(editMatch[1]);
      state.detail = null;
      state.create = null;
      if (!state.edit || state.edit.name !== name) loadEdit(name);
    } else if (m) {
      const name = decodeURIComponent(m[1]);
      state.edit = null;
      state.create = null;
      if (!state.detail || state.detail.name !== name) loadDetail(name);
    } else {
      state.detail = null;
      state.edit = null;
      state.create = null;
    }
    render();
  };
  window.addEventListener("hashchange", route);

  const render = () => {
    renderHeader();
    if (state.create) {
      renderCreate();
    } else if (state.edit) {
      renderEdit();
    } else if (state.detail) {
      renderDetail();
    } else {
      renderList();
    }
    const existing = document.querySelector(".overlay");
    if (existing) existing.remove();
    const modal = renderModal();
    if (modal) document.body.appendChild(modal);
  };

  // --- SSE: fetch + reader, never EventSource -----------------------------
  // A ~30-line line splitter is the whole cost of keeping the token out of
  // the stream URL.
  const consumeStream = () => {
    api("/api/events")
      .then((res) => {
        if (res.status === 404) {
          // The token no longer matches a live server (it restarted).
          // Retrying cannot help; a fresh single-use link is the way in.
          state.streamOk = false;
          renderHeader();
          throw { fatal: true };
        }
        if (!res.ok || !res.body) throw new Error("stream: HTTP " + res.status);
        state.streamOk = true;
        render();
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        let buf = "";
        const pump = () =>
          reader.read().then(({ done, value }) => {
            if (done) throw new Error("stream ended");
            buf += decoder.decode(value, { stream: true });
            let idx;
            while ((idx = buf.indexOf("\n\n")) >= 0) {
              const frame = buf.slice(0, idx);
              buf = buf.slice(idx + 2);
              for (const line of frame.split("\n")) {
                if (line.startsWith("data: ")) handleEvent(line.slice(6));
                // lines starting ":" are heartbeats; nothing to do
              }
            }
            return pump();
          });
        return pump();
      })
      .catch((err) => {
        state.streamOk = false;
        render();
        if (!(err && err.fatal)) setTimeout(consumeStream, 2000);
      });
  };

  const handleEvent = (payload) => {
    try {
      const data = JSON.parse(payload);
      if (data && Array.isArray(data.sessions)) {
        state.sessions = data.sessions;
        state.lastUpdate = Date.now();
        render();
      }
    } catch (_) { /* malformed frame: skip */ }
  };

  // Fallback + initial fill: one plain GET, so the page is useful even if
  // the stream cannot start.
  const loadSessions = () =>
    api("/api/sessions")
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status))))
      .then((view) => {
        state.sessions = view.sessions || [];
        state.lastUpdate = Date.now();
        render();
      });

  // --- boot ---------------------------------------------------------------
  render();
  if (!token) {
    clear(main);
    main.appendChild(
      el(
        "p",
        "notice error",
        "No access token in this tab. Start the UI with `runanywhere ui` and open the printed single-use link."
      )
    );
    return;
  }
  api("/api/meta")
    .then((r) => (r.ok ? r.json() : Promise.reject(new Error("HTTP " + r.status))))
    .then((meta) => {
      state.meta = meta;
      render();
      return loadSessions();
    })
    .then(() => {
      route();
      consumeStream();
      loadApprovals();
      setInterval(loadApprovals, 3000);
      // The "updated Ns ago" line and the list's uptimes tick locally even
      // when nothing changes on disk. Text nodes are updated IN PLACE —
      // rebuilding the DOM on a timer would replace elements between a
      // user's mousedown and mouseup and swallow their clicks.
      setInterval(() => {
        renderHeader();
        document.querySelectorAll(".uptime").forEach((span) => {
          const row = rowFor(span.dataset.name);
          if (row) {
            const up = uptimeOf(row);
            if (up) span.textContent = "up " + up;
          }
        });
      }, 1000);
    })
    .catch((e) => {
      clear(main);
      main.appendChild(el("p", "notice error", "Could not reach the server: " + (e.message || e)));
    });
})();
