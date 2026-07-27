package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"runanywhere/internal/secrets"
	"runanywhere/internal/session"
)

const secretUsage = `runanywhere secret — store secrets for sandbox sessions in the OS keychain.

A session injects a secret by NAME (` + "`--secret NAME`" + ` / the "secrets" MCP
field): the value is resolved from the keychain (then the environment) at
launch and handed to the guest as an env var — never written to disk or argv.
This command is how a value gets into the keychain in the first place.

Usage:
  runanywhere secret set [--repo DIR] <NAME>
        Store a value for sessions on DIR (default: the current directory).
        The value is read from stdin (piped) or prompted for without echo, so
        it never lands in argv or shell history:

          printf %s "$MY_TOKEN" | runanywhere secret set MY_TOKEN
          runanywhere secret set MY_TOKEN            # prompts, input hidden

Secrets are scoped per checkout: a value stored for a repo dir is visible to
every session started on that same dir. A repo-less session (` + "`sandbox start`" + `
with no dir) scopes its secrets to the session name instead — target one with
--app session-<name>.
`

// cmdSecret dispatches the secret subcommands.
func cmdSecret(ctx context.Context, args []string) error {
	if len(args) == 0 {
		io.WriteString(os.Stderr, secretUsage)
		return fmt.Errorf("missing secret subcommand")
	}
	switch args[0] {
	case "set":
		return cmdSecretSet(args[1:])
	case "help", "-h", "--help":
		io.WriteString(os.Stdout, secretUsage)
		return nil
	default:
		io.WriteString(os.Stderr, secretUsage)
		return fmt.Errorf("unknown secret subcommand %q", args[0])
	}
}

func cmdSecretSet(args []string) error {
	fs := flag.NewFlagSet("secret set", flag.ExitOnError)
	repo := fs.String("repo", ".", "checkout the secret is scoped to (a session's repo dir)")
	app := fs.String("app", "", "raw keychain app scope, overriding --repo (advanced; e.g. session-<name>)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: runanywhere secret set [--repo DIR] <NAME>")
	}
	name := fs.Arg(0)
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("secret name must not be empty")
	}

	// The keychain scope must match what a session derives at launch:
	// LocalAppID(repoDir) for a repo session, or session-<name> for a
	// repo-less one (passed via --app).
	appID := *app
	if appID == "" {
		abs, err := filepath.Abs(*repo)
		if err != nil {
			return err
		}
		appID = session.LocalAppID(abs)
	}

	value, err := readSecretValue(name)
	if err != nil {
		return err
	}
	if value == "" {
		return fmt.Errorf("no value provided — pipe it in, e.g. `printf %%s \"$TOKEN\" | runanywhere secret set %s`", name)
	}

	if err := secrets.NewStore().Set(appID, name, value); err != nil {
		return err
	}
	// Never echo the value; confirm only the name and scope.
	fmt.Fprintf(os.Stderr, "Stored secret %q for %s. Start a session with `--secret %s` to inject it.\n", name, appID, name)
	return nil
}

// readSecretValue gets the value off stdin without exposing it: a prompt with
// echo disabled on a terminal, or the raw piped input otherwise (one trailing
// newline stripped, as `printf`/`echo` add).
func readSecretValue(name string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprintf(os.Stderr, "Value for %q (input hidden): ", name)
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	b, err := io.ReadAll(os.Stdin)
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}
