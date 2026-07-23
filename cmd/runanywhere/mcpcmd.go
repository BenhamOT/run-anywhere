package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"runanywhere/internal/mcpserver"
)

// cmdMCP serves the sandbox-session tools over MCP on stdio, for Claude
// Code, Claude Desktop, and every other MCP client. Register it as:
//
//	{"command": "runanywhere", "args": ["mcp"]}
//
// The approval contract is the CLI's, unchanged: the preflight tool
// returns the summary a human must see plus a digest, and sandbox_start
// refuses to boot anything above zero-grant without a matching digest.
//
// Every request and tool call is logged — method, tool name, arguments,
// duration, outcome — to stderr by default (which MCP clients capture as
// server logs), or to --log-file for a durable audit trail. Stdout is
// the protocol channel and never carries log output.
func cmdMCP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	logFile := fs.String("log-file", "", "append the request/tool-call log to this file instead of stderr")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: runanywhere mcp [--log-file PATH]")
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
	return mcpserver.New(version, logw).Serve(ctx, os.Stdin, os.Stdout)
}
