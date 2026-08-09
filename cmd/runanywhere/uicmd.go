package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"runanywhere/internal/uiserver"
)

// cmdUI serves the human-facing control plane: a loopback-only HTTP server
// with an embedded browser UI that lists every sandbox on this machine,
// shows each one's approved policy, and controls its lifecycle. It cannot
// exec, cannot read or write files in a workspace, and cannot start a new
// session — those stay with the CLI and the MCP surface.
//
// It runs in the foreground and exits on Ctrl-C or after --idle-exit with
// no requests; there is no daemon mode and no flag to listen beyond
// loopback. Remote access is `ssh -L`.
func cmdUI(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ui", flag.ExitOnError)
	addr := fs.String("addr", "", "listen address (loopback only; default 127.0.0.1 on a random port)")
	poll := fs.Duration("poll", 0, "how often the server re-reads session state from disk (default 1s, floor 250ms)")
	idleExit := fs.Duration("idle-exit", 0, "exit after this long with no requests (default 60m; negative disables)")
	logFile := fs.String("log-file", "", "append the request log to this file instead of stderr")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: runanywhere ui [--addr 127.0.0.1:PORT] [--poll D] [--idle-exit D] [--log-file PATH]")
	}
	var logw io.Writer = os.Stderr
	if *logFile != "" {
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("opening log file: %w", err)
		}
		defer f.Close()
		logw = f
	}
	srv, err := uiserver.New(version, logw, uiserver.Options{
		Addr:     *addr,
		Poll:     *poll,
		IdleExit: *idleExit,
	})
	if err != nil {
		return err
	}
	return srv.Serve(ctx, os.Stdout)
}
