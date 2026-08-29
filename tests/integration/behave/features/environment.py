"""Behave environment: one UI server for the whole run.

before_all builds the harness state:
  - a temporary session root, exported as RUNANYWHERE_SESSION_ROOT, so
    the run never sees the operator's real sandboxes;
  - one `runanywhere ui` subprocess, its port parsed from the printed
    URL, its bearer token read from <root>/.ui-token;
  - context.state, a dict that survives scenario boundaries (behave
    resets plain context attributes after each scenario).

after_all destroys what the run created, stops the UI server, and
removes the temporary root.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

URL_RE = re.compile(r"http://(127\.0\.0\.1:\d+)/o/[0-9a-f]+")


def _find_binary():
    explicit = os.environ.get("RUNANYWHERE_BIN")
    if explicit:
        return explicit
    # The repository root's build output, when the tests run in-tree.
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.abspath(os.path.join(here, "..", "..", "..", ".."))
    candidate = os.path.join(repo, "runanywhere")
    if os.access(candidate, os.X_OK):
        return candidate
    found = shutil.which("runanywhere")
    if found:
        return found
    raise RuntimeError(
        "no runanywhere binary: set RUNANYWHERE_BIN, or build one with ./scripts/build.sh"
    )


def _drain(pipe, sink):
    for line in pipe:
        sink.append(line)


def before_all(context):
    state = {}
    context.state = state
    state["bin"] = _find_binary()
    # Keep the root short: session sockets live under it, and a unix
    # socket path has a hard length limit.
    state["root"] = tempfile.mkdtemp(prefix="ra-it-")
    state["env"] = dict(os.environ, RUNANYWHERE_SESSION_ROOT=state["root"])
    state["created"] = []  # session names to destroy in after_all
    state["timeout"] = int(os.environ.get("RA_IT_TIMEOUT", "900"))

    ui = subprocess.Popen(
        [state["bin"], "ui"],
        env=state["env"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    state["ui"] = ui

    # The server prints one single-use URL; its host:port is the API base.
    base = None
    deadline = time.time() + 15
    lines = []
    while time.time() < deadline and base is None:
        line = ui.stdout.readline()
        if not line:
            break
        lines.append(line)
        m = URL_RE.search(line)
        if m:
            base = "http://" + m.group(1)
    if base is None:
        ui.terminate()
        raise RuntimeError("the UI server printed no URL:\n" + "".join(lines))
    state["base"] = base
    # Keep draining stdout so the server never blocks on a full pipe.
    t = threading.Thread(target=_drain, args=(ui.stdout, lines), daemon=True)
    t.start()

    # The bearer token: a 0600 file under the root, written at startup.
    # The harness runs as the same uid, which is the documented boundary.
    token_path = os.path.join(state["root"], ".ui-token")
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            with open(token_path) as f:
                state["token"] = f.read().strip()
                break
        except FileNotFoundError:
            time.sleep(0.1)
    else:
        ui.terminate()
        raise RuntimeError("no token file at " + token_path)


def after_all(context):
    state = getattr(context, "state", None)
    if not state:
        return
    # Destroy what the run created, through the same gate a human passes:
    # the typed name plus the current digest.
    try:
        from steps.sandbox_steps import api, wait_job  # noqa: PLC0415

        for name in list(state.get("created", [])):
            status, policy = api(context, "GET", "/api/sessions/%s/policy" % name)
            if status != 200:
                continue
            status, body = api(
                context,
                "POST",
                "/api/sessions/%s/destroy" % name,
                {"confirm_name": name, "digest": policy["digest"]},
            )
            if status in (202, 409) and body.get("job_id"):
                wait_job(context, body["job_id"], 300)
    except Exception as exc:  # cleanup is best-effort, but say so
        print("cleanup: %s" % exc, file=sys.stderr)
    ui = state.get("ui")
    if ui:
        ui.terminate()
        try:
            ui.wait(timeout=10)
        except subprocess.TimeoutExpired:
            ui.kill()
    shutil.rmtree(state["root"], ignore_errors=True)
