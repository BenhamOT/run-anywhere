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
    job: null, // {id, sessionName, verb, note, error, hint, done}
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
  const renderList = () => {
    clear(main);
    const approvals = renderApprovals();
    if (approvals) main.appendChild(approvals);
    if (state.sessions === null) {
      main.appendChild(el("p", "notice", "Loading…"));
      return;
    }
    if (state.sessions.length === 0) {
      const empty = el("div", "empty");
      empty.appendChild(el("p", "notice", "No sandboxes on this machine."));
      empty.appendChild(
        el(
          "p",
          "notice",
          "Start one from a terminal or an agent — this page can see and control boxes, but it cannot create them:"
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
  const runVerb = (name, verb, body) => {
    apiPost("/api/sessions/" + encodeURIComponent(name) + "/" + verb, body)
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
          render();
          if (!job.done) {
            setTimeout(tick, 500);
          } else {
            // The disk state changed; the SSE snapshot catches the list up,
            // and the detail's policy/logs are refreshed here.
            if (state.detail) loadDetail(state.detail.name);
            if (!job.error) setTimeout(() => {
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
    if (!j.done) {
      div.appendChild(el("span", "job-verb", j.verb + "…"));
      if (j.note) div.appendChild(el("span", "job-note", j.note));
    } else if (j.error) {
      div.appendChild(el("span", "job-verb", j.verb + " failed"));
      div.appendChild(el("pre", "job-err-text", j.error));
      if (j.hint) div.appendChild(el("span", "job-note", j.hint));
      div.appendChild(button("dismiss", "btn btn-small", () => {
        state.job = null;
        render();
      }));
    } else {
      div.appendChild(el("span", "job-verb", j.verb + " done"));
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
      polPanel.appendChild(
        el("p", "caption", "as approved, verbatim — this is the summary the digest pins")
      );
      polPanel.appendChild(el("pre", "policy-pre", d.policy.summary));
      const digestRow = el("div", "kv");
      digestRow.appendChild(el("span", "k", "digest"));
      const dv = el("span", "v mono", d.policy.digest);
      digestRow.appendChild(dv);
      digestRow.appendChild(copyButton(d.policy.digest));
      polPanel.appendChild(digestRow);
      if (row.state.updated) {
        kv(polPanel, "re-approved", new Date(row.state.updated).toLocaleString());
      }
      const clone = el("div", "clone");
      clone.appendChild(el("p", "caption", "Clone this policy — boots a NEW session and still needs the approval step:"));
      const cmdRow = el("div", "cmd-row");
      cmdRow.appendChild(el("pre", "clone-pre", d.policy.clone_command));
      cmdRow.appendChild(copyButton(d.policy.clone_command));
      clone.appendChild(cmdRow);
      polPanel.appendChild(clone);
    }
    cols.appendChild(polPanel);

    const right = el("div", "detail-right");
    cols.appendChild(right);

    if (d.policy) {
      right.appendChild(breakdownPanel(row, d.policy));
    }
    right.appendChild(processesPanel(row, d));
    right.appendChild(logPanel(d));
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
    if ((policy.forward_ports || []).length) kv(p, "ports", policy.forward_ports.join(", ") + " → localhost");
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
    const recorded = row.state.processes || [];
    if (!recorded.length) {
      p.appendChild(el("p", "notice", "No managed processes recorded."));
      return p;
    }
    p.appendChild(
      el("p", "caption", 'recorded in state.json — not asked of the box')
    );
    const canProbe = row.live === "running" || row.live === "paused";
    if (canProbe) {
      p.appendChild(button("Check live status", "btn btn-small", () => probe(row.state.spec.name)));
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
      listEl.appendChild(rowEl);
    }
    if (d.probe === "pending") p.appendChild(el("p", "notice", "asking the box…"));
    p.appendChild(listEl);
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
  const buildDraftSpec = (form, view) => {
    const spec = { name: view.spec.name };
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

  const renderEdit = () => {
    const e = state.edit;
    // A stream reconnect or SSE tick calls render(); rebuilding the form
    // then would wipe whatever the user has typed into it. The form is
    // rebuilt only when the edit flow itself changes shape.
    const key =
      (e.view ? "form" : "loading") +
      (e.preview ? ":review" : "") +
      (e.error ? ":error" : "");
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
    const spec = view.spec;
    main.appendChild(
      el(
        "p",
        "caption",
        "An edit is re-approved and restarts the box under the new policy. Only what the review step shows is what happens."
      )
    );

    const form = el("form", "edit-form");
    form.addEventListener("submit", (ev) => ev.preventDefault());

    field(form, "repo dir", "repo", spec.repo_dir || "", "host directory mounted read-write at /app; empty = private scratch workspace");
    // runtime select
    const rtWrap = el("label", "field");
    rtWrap.appendChild(el("span", "field-label", "runtime"));
    const rtSel = el("select");
    rtSel.name = "runtime";
    for (const rt of [""].concat(view.runtimes)) {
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

    if (view.capabilities.length) {
      const capWrap = el("div", "field");
      capWrap.appendChild(el("span", "field-label", "capabilities"));
      for (const cap of view.capabilities) {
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
    if (view.persist_locked) {
      perBox.disabled = true;
      perWrap.title = view.persist_reason;
    }
    perWrap.appendChild(perBox);
    perWrap.appendChild(
      el("span", "", "persist — keep the disk when it stops" + (view.persist_locked ? " (cannot be taken away: " + view.persist_reason + ")" : ""))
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

    const err = el("p", "notice error");
    form.appendChild(err);

    const bar = el("div", "actions");
    bar.appendChild(
      button("Preview changes", "btn", () => {
        let draft;
        try {
          draft = buildDraftSpec(form, view);
        } catch (ex) {
          err.textContent = String(ex.message || ex);
          return;
        }
        for (const h of draft.allow_hosts || []) {
          if (h.includes("*")) {
            err.textContent = 'wildcard host "' + h + '" — the firewall cannot enforce one; list exact hostnames';
            return;
          }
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
  // and the typed-name confirmation.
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

    main.appendChild(el("p", "caption", "The full summary, verbatim — including what the box carries across the restart:"));
    main.appendChild(el("pre", "policy-pre", p.summary));

    const cmdRow = el("div", "cmd-row");
    cmdRow.appendChild(el("pre", "clone-pre", p.update_command));
    cmdRow.appendChild(copyButton(p.update_command));
    main.appendChild(cmdRow);

    main.appendChild(el("p", "caption", "Applying restarts the box under this policy. Type the session name to confirm:"));
    const input = el("input", "confirm-input");
    input.type = "text";
    input.placeholder = e.name;
    main.appendChild(input);
    const err = el("p", "notice error");
    main.appendChild(err);

    const bar = el("div", "actions");
    bar.appendChild(
      button("Back to the form", "btn", () => {
        e.preview = null;
        render();
      })
    );
    bar.appendChild(
      button("Approve and restart", "btn btn-danger", () => {
        apiPost("/api/sessions/" + encodeURIComponent(e.name) + "/update", {
          spec: e.draft,
          update_digest: p.update_digest,
          confirm_name: input.value,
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
      })
    );
    main.appendChild(bar);
  };

  // --- routing + render ------------------------------------------------
  const route = () => {
    const h = location.hash || "#/";
    const editMatch = h.match(/^#\/s\/(.+)\/edit$/);
    const m = h.match(/^#\/s\/([^/]+)$/);
    if (editMatch) {
      const name = decodeURIComponent(editMatch[1]);
      state.detail = null;
      if (!state.edit || state.edit.name !== name) loadEdit(name);
    } else if (m) {
      const name = decodeURIComponent(m[1]);
      state.edit = null;
      if (!state.detail || state.detail.name !== name) loadDetail(name);
    } else {
      state.detail = null;
      state.edit = null;
    }
    render();
  };
  window.addEventListener("hashchange", route);

  const render = () => {
    renderHeader();
    if (state.edit) {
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
