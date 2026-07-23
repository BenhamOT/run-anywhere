// Package mcpserver serves RunAnywhere's sandbox-session surface over the
// Model Context Protocol (stdio transport), so any MCP client — Claude
// Desktop, Claude Code, editors — can drive sessions: preflight, start,
// exec, logs, list, stop. It is deliberately a thin shim over
// internal/session; the approval contract is identical to the CLI's
// (preflight returns a summary the human must see plus a digest, and
// start refuses to boot without a matching digest).
//
// The protocol layer is hand-rolled: MCP's stdio transport is
// newline-delimited JSON-RPC 2.0, and the five methods a tools-only
// server needs (initialize, ping, tools/list, tools/call, notifications)
// don't justify a dependency in a binary whose whole pitch is being
// auditable.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"time"
)

const protocolVersion = "2025-06-18"

// Server speaks MCP on an input/output stream pair.
type Server struct {
	version string // runanywhere version, reported in serverInfo
	tools   []tool
	log     *log.Logger

	mu  sync.Mutex // serializes writes to out
	out *json.Encoder
}

// New builds a server wired to the real session implementation. version
// is the binary's version string. logw receives the request/tool-call
// log (every method, every tool call with its arguments, duration, and
// outcome); nil disables logging. Never point it at the MCP output
// stream — stdout is the protocol channel.
func New(version string, logw io.Writer) *Server {
	if logw == nil {
		logw = io.Discard
	}
	s := &Server{
		version: version,
		log:     log.New(logw, "mcp ", log.LstdFlags|log.Lmsgprefix),
	}
	s.tools = sessionTools()
	return s
}

// Serve reads JSON-RPC messages from in and answers on out until in
// closes or ctx is canceled. Tool calls run sequentially — MCP clients
// pipeline rarely, and sandbox operations are not safely concurrent
// against one session anyway.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	s.out = json.NewEncoder(out)
	s.log.Printf("serving (runanywhere %s, protocol %s)", s.version, protocolVersion)
	dec := json.NewDecoder(in)
	for {
		var msg rpcMessage
		if err := dec.Decode(&msg); err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				s.log.Printf("client closed the stream; exiting")
				return nil
			}
			s.log.Printf("error reading message: %v", err)
			return fmt.Errorf("mcp: reading message: %w", err)
		}
		if ctx.Err() != nil {
			return nil
		}
		s.dispatch(ctx, &msg)
	}
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *Server) reply(id json.RawMessage, result any) {
	s.write(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (s *Server) replyError(id json.RawMessage, code int, msg string) {
	s.write(map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcError{code, msg}})
}

func (s *Server) write(v any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.out.Encode(v)
}

func (s *Server) dispatch(ctx context.Context, msg *rpcMessage) {
	// Notifications (no id) expect no reply.
	if msg.ID == nil {
		s.log.Printf("notification %s", msg.Method)
		return
	}
	if msg.Method != "tools/call" {
		// tools/call logs itself below, with the tool name and outcome.
		s.log.Printf("request id=%s %s", msg.ID, msg.Method)
	}
	switch msg.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(msg.Params, &p)
		// Echo the client's requested version — the shapes this server
		// uses are stable across the versions in the wild; ours is the
		// fallback for clients that send none.
		v := p.ProtocolVersion
		if v == "" {
			v = protocolVersion
		}
		s.reply(msg.ID, map[string]any{
			"protocolVersion": v,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]any{
				"name":    "runanywhere",
				"version": s.version,
			},
		})
	case "ping":
		s.reply(msg.ID, map[string]any{})
	case "tools/list":
		defs := make([]map[string]any, len(s.tools))
		for i, t := range s.tools {
			defs[i] = map[string]any{
				"name":        t.name,
				"description": t.description,
				"inputSchema": t.schema,
			}
		}
		s.reply(msg.ID, map[string]any{"tools": defs})
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &p); err != nil {
			s.replyError(msg.ID, -32602, "bad tools/call params: "+err.Error())
			return
		}
		for _, t := range s.tools {
			if t.name == p.Name {
				s.log.Printf("tool call id=%s %s args=%s", msg.ID, t.name, truncateForLog(p.Arguments, 2048))
				start := time.Now()
				text, err := t.call(ctx, p.Arguments)
				if err != nil {
					// Tool-level failures are results the model can
					// read and act on, not protocol errors.
					s.log.Printf("tool call id=%s %s failed after %s: %s", msg.ID, t.name, time.Since(start).Round(time.Millisecond), truncateForLog([]byte(err.Error()), 512))
					s.reply(msg.ID, toolResult(err.Error(), true))
					return
				}
				s.log.Printf("tool call id=%s %s ok in %s (%d bytes)", msg.ID, t.name, time.Since(start).Round(time.Millisecond), len(text))
				s.reply(msg.ID, toolResult(text, false))
				return
			}
		}
		s.log.Printf("tool call id=%s unknown tool %q", msg.ID, p.Name)
		s.replyError(msg.ID, -32602, fmt.Sprintf("unknown tool %q", p.Name))
	default:
		s.replyError(msg.ID, -32601, fmt.Sprintf("method %q not supported", msg.Method))
	}
}

func toolResult(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

// truncateForLog keeps log lines bounded: one line, at most n bytes.
// Tool arguments never carry secret values (sessions inject secrets by
// name), so logging them is an audit trail, not a leak.
func truncateForLog(b []byte, n int) string {
	s := string(b)
	if len(s) > n {
		s = s[:n] + fmt.Sprintf("…(%d bytes total)", len(b))
	}
	return s
}

// tool is one MCP tool: a JSON-schema'd input and a text-returning body.
type tool struct {
	name        string
	description string
	schema      map[string]any
	call        func(ctx context.Context, args json.RawMessage) (string, error)
}
