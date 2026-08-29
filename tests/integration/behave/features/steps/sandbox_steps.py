"""Step implementations. Standard library only, on top of Behave.

Every step drives a real surface: the UI server's HTTP API behind its
own CSRF gate (token header, exact Content-Type, exact Origin), or the
CLI for `sandbox process edit`, the one verb the UI does not expose.
"""

import json
import shlex
import subprocess
import time
import urllib.error
import urllib.request

from behave import given, then, when  # pylint: disable=no-name-in-module


def api(context, method, path, body=None):
    """One request against the UI server. Returns (status, decoded-JSON)."""
    state = context.state
    data = None
    headers = {
        "X-RunAnywhere-Token": state["token"],
        # The guard checks Origin on every POST — exact match.
        "Origin": state["base"],
    }
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        state["base"] + path, data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as err:
        raw = err.read()
        try:
            return err.code, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return err.code, {}


def wait_job(context, job_id, timeout):
    """Poll a job until it finishes; return the final job record."""
    deadline = time.time() + timeout
    while True:
        status, job = api(context, "GET", "/api/jobs/%s" % job_id)
        assert status == 200, "job %s: HTTP %d" % (job_id, status)
        if job.get("done"):
            return job
        assert time.time() < deadline, "job %s still running after %ds (note: %s)" % (
            job_id,
            timeout,
            job.get("note", ""),
        )
        time.sleep(1)


def session_view(context, name):
    status, body = api(context, "GET", "/api/sessions/%s" % name)
    assert status == 200, "GET session %s: HTTP %d — %s" % (name, status, body)
    return body


@given('a draft policy named "{name}" with runtime "{runtime}" and forwarded port {port:d}')
def step_draft(context, name, runtime, port):
    context.state["draft"] = {
        "name": name,
        "runtime": runtime,
        "forward_ports": [port],
    }
    context.state["process"] = None


@given('the draft has a process "{proc}" that runs "{command}" with ready port {port:d}')
def step_draft_process(context, proc, command, port):
    context.state["process"] = {"name": proc, "command": command, "ready_port": port}


@when("I preview the draft and create the sandbox with the digest the preview showed")
def step_create(context):
    state = context.state
    status, plan = api(context, "POST", "/api/new/preview", {"spec": state["draft"]})
    assert status == 200, "preview: HTTP %d — %s" % (status, plan)
    body = {"spec": state["draft"], "digest": plan["digest"]}
    if state.get("process"):
        body["process"] = state["process"]
    status, acc = api(context, "POST", "/api/new/create", body)
    assert status == 202, "create: HTTP %d — %s" % (status, acc)
    state["created"].append(state["draft"]["name"])
    state["job"] = acc["job_id"]


@then("the create job succeeds")
def step_create_done(context):
    job = wait_job(context, context.state["job"], context.state["timeout"])
    assert not job.get("error"), "create failed: %s\n%s" % (
        job.get("error"),
        "\n".join(job.get("transcript", [])),
    )


@then('the session "{name}" records the process "{proc}"')
def step_process_recorded(context, name, proc):
    view = session_view(context, name)
    names = [p["name"] for p in view["state"].get("processes") or []]
    assert proc in names, "processes on %s: %s" % (name, names)


@then('the session "{name}" records the command "{command}" for process "{proc}"')
def step_process_command(context, name, command, proc):
    view = session_view(context, name)
    for p in view["state"].get("processes") or []:
        if p["name"] == proc:
            assert p["command"] == command, "recorded command: %s" % p["command"]
            return
    raise AssertionError("no process %s on %s" % (proc, name))


@then('guest port {port:d} of "{name}" answers HTTP from this machine')
def step_port_answers(context, port, name):
    view = session_view(context, name)
    forwards = view["state"].get("forwards") or {}
    host = forwards.get(str(port))
    assert host, "guest port %d is not forwarded (forwards: %s)" % (port, forwards)
    deadline = time.time() + 60
    last = None
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://%s/" % host, timeout=5) as resp:
                assert resp.status < 500
                return
        except Exception as exc:  # noqa: BLE001 — retry until the deadline
            last = exc
            time.sleep(1)
    raise AssertionError("nothing answered on http://%s/ — last error: %s" % (host, last))


@when('I edit the process "{proc}" on "{name}" to run "{command}"')
def step_edit_process(context, proc, name, command):
    state = context.state
    argv = [state["bin"], "sandbox", "process", "edit", name, proc, "--"] + shlex.split(command)
    done = subprocess.run(
        argv, env=state["env"], capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, "process edit failed:\n%s\n%s" % (done.stdout, done.stderr)


@when('I restart the process "{proc}" on "{name}" through the UI')
def step_restart(context, proc, name):
    status, acc = api(
        context, "POST", "/api/sessions/%s/processes/%s/restart" % (name, proc), {}
    )
    assert status == 202, "restart: HTTP %d — %s" % (status, acc)
    context.state["job"] = acc["job_id"]


@then("the process restart job succeeds")
def step_restart_done(context):
    job = wait_job(context, context.state["job"], 300)
    assert not job.get("error"), "restart failed: %s" % job.get("error")


@when('I destroy the session "{name}" through the UI')
def step_destroy(context, name):
    status, policy = api(context, "GET", "/api/sessions/%s/policy" % name)
    assert status == 200, "policy: HTTP %d" % status
    status, acc = api(
        context,
        "POST",
        "/api/sessions/%s/destroy" % name,
        {"confirm_name": name, "digest": policy["digest"]},
    )
    assert status == 202, "destroy: HTTP %d — %s" % (status, acc)
    context.state["job"] = acc["job_id"]


@then("the destroy job succeeds")
def step_destroy_done(context):
    job = wait_job(context, context.state["job"], 300)
    assert not job.get("error"), "destroy failed: %s" % job.get("error")
    for name in list(context.state["created"]):
        context.state["created"].remove(name)


@then('the session "{name}" is gone')
def step_gone(context, name):
    status, _ = api(context, "GET", "/api/sessions/%s" % name)
    assert status == 404, "session still answers: HTTP %d" % status
