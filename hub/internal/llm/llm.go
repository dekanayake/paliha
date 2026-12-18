// Package llm sends one structured-output request to Claude and returns
// the parsed JSON answer. Shared by the profile reviewer and the triage.
package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
)

// Client is a configured Claude model.
type Client struct {
	API    anthropic.Client
	Model  string
	Effort string // low, medium, high, xhigh, max
}

// Usage of one request.
type Usage struct {
	Input, Output, CacheRead int64
}

// fallbackModels accept Anthropic's server-side refusal fallback.
var fallbackModels = []string{"claude-opus-5-5", "claude-opus-5", "claude-fable-5-2", "claude-fable-5-1", "claude-sonnet-5-5"}

// JSON sends system + user and decodes the answer, which must match
// schema, into out. cacheSystem marks the system prompt for prompt caching
// (worth it when it is large and the same on every call).
func (c *Client) JSON(ctx context.Context, system, user, schema string, cacheSystem bool, out any) (Usage, error) {
	var u Usage
	sys := anthropic.BetaTextBlockParam{Text: system}
	if cacheSystem {
		sys.CacheControl = anthropic.NewBetaCacheControlEphemeralParam()
	}
	params := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(c.Model),
		MaxTokens: 16000,
		System:    []anthropic.BetaTextBlockParam{sys},
		Messages:  []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(user))},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(c.Effort),
			Format: anthropic.BetaJSONOutputFormatParam{Schema: json.RawMessage(schema)},
		},
	}
	// Security content can trip a safety classifier; let the API retry
	// on a fallback model instead of failing.
	if slices.Contains(fallbackModels, c.Model) {
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
		params.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
	}
	msg, err := c.API.Beta.Messages.New(ctx, params)
	if err != nil {
		return u, fmt.Errorf("claude: %w", err)
	}
	u = Usage{Input: msg.Usage.InputTokens, Output: msg.Usage.OutputTokens, CacheRead: msg.Usage.CacheReadInputTokens}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return u, fmt.Errorf("the model declined (%s)", msg.StopDetails.Category)
	case anthropic.BetaStopReasonMaxTokens:
		return u, errors.New("the answer was cut off (max tokens)")
	}
	var text strings.Builder
	for _, b := range msg.Content {
		if t, ok := b.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	if err := json.Unmarshal([]byte(text.String()), out); err != nil {
		return u, fmt.Errorf("unreadable answer: %w", err)
	}
	return u, nil
}

// DataJSON encodes v for a prompt: indented, with < > & kept as they are
// (the default HTML escaping would garble labels such as <private-ip-1>).
func DataJSON(v any) (string, error) {
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return strings.TrimSpace(buf.String()), nil
}
