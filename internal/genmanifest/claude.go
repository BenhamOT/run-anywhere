package genmanifest

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/anthropics/anthropic-sdk-go"
	"github.com/anthropics/anthropic-sdk-go/option"
)

// defaultModel is the Claude model used for manifest generation.
const defaultModel = anthropic.ModelClaudeOpus4_8

// ClaudeCompleter calls the Claude API with the user's own key — the
// BYO-key model: RunAnywhere runs no hosted proxy, so generation costs
// land on the key holder and nothing flows through us.
type ClaudeCompleter struct {
	client anthropic.Client
	model  anthropic.Model
}

// NewClaudeCompleter builds a completer from the ANTHROPIC_API_KEY
// environment variable, failing with an actionable message when unset.
func NewClaudeCompleter() (*ClaudeCompleter, error) {
	key := os.Getenv("ANTHROPIC_API_KEY")
	if key == "" {
		return nil, fmt.Errorf("ANTHROPIC_API_KEY is not set — manifest generation uses your own Claude API key (get one at console.anthropic.com)")
	}
	return &ClaudeCompleter{
		client: anthropic.NewClient(option.WithAPIKey(key)),
		model:  defaultModel,
	}, nil
}

// Complete sends one system+user request and returns the text output.
func (c *ClaudeCompleter) Complete(ctx context.Context, system, user string) (string, error) {
	adaptive := anthropic.ThinkingConfigAdaptiveParam{}
	resp, err := c.client.Messages.New(ctx, anthropic.MessageNewParams{
		Model:     c.model,
		MaxTokens: 16000,
		Thinking:  anthropic.ThinkingConfigParamUnion{OfAdaptive: &adaptive},
		System:    []anthropic.TextBlockParam{{Text: system}},
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock(user)),
		},
	})
	if err != nil {
		return "", fmt.Errorf("claude api: %w", err)
	}
	if resp.StopReason == anthropic.StopReasonRefusal {
		return "", fmt.Errorf("claude api declined the request")
	}

	var b strings.Builder
	for _, block := range resp.Content {
		if t, ok := block.AsAny().(anthropic.TextBlock); ok {
			b.WriteString(t.Text)
		}
	}
	if b.Len() == 0 {
		return "", fmt.Errorf("claude api returned no text (stop reason %q)", resp.StopReason)
	}
	return b.String(), nil
}
