# internal/orchestrator — plan execution

Executes a `Plan` against any sandbox backend: create the instance, run
install steps with registry network access, start the server under the
manifest's egress allowlist, forward the port. Backend-agnostic and
fully testable with the `sandboxtest` fake.

## Surface

- `Run(ctx, *plan.Plan, Options) (*Running, error)` — `Options` carries
  the backend, repo dir, per-app data root, secret values, and
  stdout/stderr writers for progress UX.
- `Running` — a live app:
  - `URL` — the plan's open URL rewritten to the forwarded host address
    (what the browser opens);
  - `WaitReady(ctx)` — polls TCP on the forwarded port until it's safe
    to open the browser (readiness can lag "port forwarded" by seconds,
    because network lockdown happens before the server starts);
  - `Wait(ctx)` — blocks until the server exits;
  - `Close(ctx)` — tears the sandbox down; data dirs survive on the
    host.
- `GuestAppDir` — `/app`, where the repo is mounted in every sandbox.

## Execution order

1. Toolchain steps, then install steps — each with
   `AllowRegistries: true` and a `step N of M` progress line.
2. All run commands except the last, as setup (migrations, builds) —
   with runtime network policy, no registries.
3. Port forwarding, then the last run command in the foreground as the
   server (in a goroutine; its exit resolves `Wait`/`WaitReady`).

## Spec construction (buildSpec)

- Secrets: required-but-missing values are an error before anything
  boots; values go into `Spec.Env` only.
- Data dirs: each manifest path is created under the per-app host data
  root and mounted at `path.Join("/app", rel)`; the mountpoint is also
  created inside the repo checkout so the guest can mount over it.
- `Plan.ToolchainEnv` goes to `Spec.ExpandEnv` (shell-expanded in the
  guest — never secrets).

## Invariants owned here

- `AllowRegistries` is set only on toolchain/install commands, never on
  run commands. Backends don't decide this — the orchestrator does.
- App deletion semantics: `Close` discards the sandbox; the data root
  under `~/RunAnywhere/<app>` is the only thing that persists.
