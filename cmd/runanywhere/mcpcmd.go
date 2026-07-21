package main

import (
	"context"
	"os"

	"runanywhere/internal/mcpserver"
)

// cmdMCP serves the sandbox-session tools over MCP on stdio, for Claude
// Desktop and every other MCP client. Register it as:
//
//	{"command": "runanywhere", "args": ["mcp"]}
//
// The approval contract is the CLI's, unchanged: the preflight tool
// returns the summary a human must see plus a digest, and sandbox_start
// refuses to boot without a matching digest.
func cmdMCP(ctx context.Context) error {
	return mcpserver.New(version).Serve(ctx, os.Stdin, os.Stdout)
}
