// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// This file carries the backend codec (upstream side) of the OpenAI
// Responses dialect: encoding an IR request as a Responses API body,
// decoding the response, and decoding the Responses SSE stream into
// canonical IR events. It is the inverse of the frontend in
// openairesp.go and, like it, operates statelessly: full history is
// encoded per request, never a previous_response_id. A request that
// asks for ir.Request.ReasoningReplay is sent with store false, and the
// reasoning items that come back are kept as opaque blocks, which this
// backend replays as the input items they were. Its reason to
// exist is that OpenAI reasoning models require the Responses API for
// function tools (Chat Completions rejects tools + reasoning_effort),
// so a Messages- or Chat-dialect client can only drive them through
// this backend.
package openairesp

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"

	"latere.ai/x/pkg/llmdialect/internal/sse"
	"latere.ai/x/pkg/llmdialect/internal/wirejson"
	"latere.ai/x/pkg/llmdialect/ir"
)

// Backend is the upstream-side Responses codec.
type Backend struct{}

// NewBackend returns a Responses backend codec.
func NewBackend() *Backend { return &Backend{} }

// Name returns the dialect name.
func (*Backend) Name() ir.Dialect { return DialectName }

// maxUserLen is the Responses API cap on the `user` field.
const maxUserLen = 64

// EncodeRequest renders the IR request as a Responses API body.
func (*Backend) EncodeRequest(req *ir.Request) ([]byte, error) {
	body := map[string]any{"model": req.Model}

	if s := encodeInstructions(req); s != "" {
		body["instructions"] = s
	}
	input := make([]any, 0, len(req.Messages))
	for i, m := range req.Messages {
		items, err := encodeMessage(m, req)
		if err != nil {
			return nil, fmt.Errorf("openairesp: messages[%d]: %w", i, err)
		}
		input = append(input, items...)
	}
	body["input"] = input

	// The Responses API has server tools of its own, but they are a
	// different, non-overlapping vocabulary from the types this IR carries.
	// Forwarding one blind would ask the provider for a tool it does not
	// have, so the capability is reported lost rather than guessed at.
	for _, t := range req.ServerTools {
		req.Loss.Add(ir.LossServerToolOf(t.Type))
	}
	if req.WebSearch != nil {
		req.Loss.Add(ir.LossWebSearch)
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			schema := t.InputSchema
			if len(schema) == 0 {
				schema = jsontext.Value(`{"type":"object"}`)
			}
			tool := map[string]any{"type": "function", "name": t.Name, "parameters": schema}
			if t.Description != "" {
				tool["description"] = t.Description
			}
			tools = append(tools, tool)
		}
		body["tools"] = tools
	}
	if req.ToolChoice != nil {
		switch req.ToolChoice.Mode {
		case ir.ToolChoiceAuto:
			body["tool_choice"] = "auto"
		case ir.ToolChoiceAny:
			body["tool_choice"] = "required"
		case ir.ToolChoiceNone:
			body["tool_choice"] = "none"
		case ir.ToolChoiceTool:
			body["tool_choice"] = map[string]any{"type": "function", "name": req.ToolChoice.Name}
		default:
			return nil, fmt.Errorf("openairesp: unknown tool choice mode %q", req.ToolChoice.Mode)
		}
		if req.ToolChoice.DisableParallel {
			body["parallel_tool_calls"] = false
		}
	}

	if req.MaxTokens != nil {
		body["max_output_tokens"] = *req.MaxTokens
	}
	if req.Temperature != nil {
		body["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		body["top_p"] = *req.TopP
	}
	if req.TopK != nil {
		req.Loss.Add(ir.LossTopK)
	}
	if len(req.StopSequences) > 0 {
		req.Loss.Add(ir.LossStopSequences)
	}
	if req.Reasoning != nil {
		effort, banded := req.Reasoning.AsEffort()
		if banded {
			req.Loss.Add(ir.LossThinkingBudget)
		}
		if effort != "" {
			body["reasoning"] = map[string]any{"effort": effort}
		}
	}
	if req.Schema != nil {
		format := map[string]any{"type": "json_schema", "name": req.Schema.Name, "schema": req.Schema.Schema}
		if req.Schema.Description != "" {
			format["description"] = req.Schema.Description
		}
		if req.Schema.Strict {
			format["strict"] = true
		}
		body["text"] = map[string]any{"format": format}
	}
	var include []string
	if req.LogProbs {
		// The count alone reports nothing on this dialect: include is
		// what makes a response carry logprobs, and top_logprobs only
		// sizes the alternatives, so the pair travels together.
		include = append(include, includeLogProbs)
		if req.TopLogProbs > 0 {
			body["top_logprobs"] = req.TopLogProbs
		}
	}
	if req.ReasoningReplay {
		// encrypted_content is what lets a later request carry the item
		// back without the upstream holding it, so nothing is stored
		// there either.
		include = append(include, includeReasoning)
		body["store"] = false
	}
	if include != nil {
		body["include"] = include
	}
	if req.UserID != "" {
		// The Responses API caps `user` at 64 chars; harnesses send
		// longer session ids, so truncate rather than 400 upstream.
		user := req.UserID
		if len(user) > maxUserLen {
			user = user[:maxUserLen]
			req.Loss.Add(ir.LossUserTruncated)
		}
		body["user"] = user
	}
	if req.Stream {
		body["stream"] = true
	}
	return json.Marshal(body, wirejson.Out)
}

// encodeInstructions folds the IR system blocks into the Responses
// `instructions` string.
func encodeInstructions(req *ir.Request) string {
	var parts []string
	for _, blk := range req.System {
		if blk.CacheHint {
			req.Loss.Add(ir.LossCacheControl)
		}
		if blk.Type == ir.BlockText {
			parts = append(parts, blk.Text)
		}
	}
	return strings.Join(parts, "\n\n")
}

// encodeMessage converts one IR message into Responses input items,
// preserving block order: text/image coalesce into a message item;
// tool uses become function_call items; tool results, images included,
// become function_call_output items; an opaque block of this dialect is
// its item, re-emitted as it came.
func encodeMessage(m ir.Message, req *ir.Request) ([]any, error) {
	var out []any
	var content []map[string]any

	role := "user"
	textType := "input_text"
	if m.Role == ir.RoleAssistant {
		role = "assistant"
		textType = "output_text"
	} else if m.Role != ir.RoleUser {
		return nil, fmt.Errorf("unknown role %q", m.Role)
	}

	flush := func() {
		if len(content) > 0 {
			out = append(out, map[string]any{"type": "message", "role": role, "content": content})
			content = nil
		}
	}

	for i, blk := range m.Blocks {
		if blk.CacheHint {
			req.Loss.Add(ir.LossCacheControl)
		}
		switch blk.Type {
		case ir.BlockText:
			content = append(content, map[string]any{"type": textType, "text": blk.Text})
		case ir.BlockImage:
			if m.Role != ir.RoleUser {
				return nil, fmt.Errorf("image not allowed in an assistant message")
			}
			content = append(content, map[string]any{"type": "input_image", "image_url": imageURL(blk.Image)})
		case ir.BlockToolUse:
			flush()
			args := string(blk.ToolUse.Args)
			if args == "" {
				args = "{}"
			}
			out = append(out, map[string]any{
				"type": "function_call", "call_id": blk.ToolUse.ID,
				"name": blk.ToolUse.Name, "arguments": args,
			})
		case ir.BlockToolResult:
			flush()
			out = append(out, encodeToolResult(blk, req))
		case ir.BlockThinking, ir.BlockRedactedThinking:
			// A thinking block right before a reasoning item of this
			// dialect is that item's summary, as the decoders emit the
			// pair, and the item carries the summary itself. Any other
			// thinking has no item to travel in and is never replayed.
			if blk.Type == ir.BlockThinking && summaryOf(m.Blocks, i) {
				continue
			}
			req.Loss.Add(ir.LossThinking)
		case ir.BlockOpaque:
			switch {
			case blk.Opaque == nil:
				return nil, fmt.Errorf("opaque block missing opaque payload")
			case blk.Opaque.Dialect != DialectName:
				req.Loss.Add(ir.LossOpaque)
			case len(blk.Opaque.Raw) == 0:
				return nil, fmt.Errorf("opaque block carries no item")
			default:
				flush()
				out = append(out, blk.Opaque.Raw)
			}
		default:
			return nil, fmt.Errorf("block type %q not allowed in a message", blk.Type)
		}
	}
	flush()
	return out, nil
}

// summaryOf reports whether blocks[i] is followed by a reasoning item of
// this dialect, the item whose summary it holds.
func summaryOf(blocks []ir.Block, i int) bool {
	return i+1 < len(blocks) && reasoningItem(blocks[i+1])
}

// reasoningItem reports whether blk is an opaque reasoning item of this
// dialect.
func reasoningItem(blk ir.Block) bool {
	return blk.Type == ir.BlockOpaque && blk.Opaque != nil &&
		blk.Opaque.Dialect == DialectName && blk.Opaque.Kind == kindReasoning
}

// encodeToolResult renders a tool result as a function_call_output
// item. Its output is a string when the result is text only, and
// otherwise the list of input_text and input_image parts the dialect
// takes there, in block order, so the images stay with the call they
// answer.
func encodeToolResult(blk ir.Block, req *ir.Request) map[string]any {
	tr := blk.ToolResult
	var texts []string
	var parts []map[string]any
	hasImage := false
	for _, inner := range tr.Blocks {
		switch inner.Type {
		case ir.BlockText:
			texts = append(texts, inner.Text)
			parts = append(parts, map[string]any{"type": "input_text", "text": inner.Text})
		case ir.BlockImage:
			hasImage = true
			parts = append(parts, map[string]any{"type": "input_image", "image_url": imageURL(inner.Image)})
		}
	}
	if tr.IsError {
		req.Loss.Add(ir.LossToolResultIsError)
	}
	var output any = strings.Join(texts, "\n\n")
	if hasImage {
		output = parts
	}
	return map[string]any{"type": "function_call_output", "call_id": tr.ToolUseID, "output": output}
}

func imageURL(img *ir.Image) string {
	if img.URL != "" {
		return img.URL
	}
	return "data:" + img.MediaType + ";base64," + img.Data
}

// ── response decoding ───────────────────────────────────────────────

type respOutputItem struct {
	Type    string         `json:"type"`
	Role    string         `json:"role"`
	Content jsontext.Value `json:"content"`
	CallID  string         `json:"call_id"`
	Name    string         `json:"name"`
	Args    string         `json:"arguments"`
	Summary []struct {
		Text string `json:"text"`
	} `json:"summary"`
	EncryptedContent string `json:"encrypted_content"`
}

// kindReasoning is the Kind of the opaque block a reasoning item is
// kept as.
const kindReasoning = "reasoning"

// includeReasoning is the include member that makes a reasoning item
// carry its encrypted_content.
const includeReasoning = "reasoning.encrypted_content"

// reasoningBlock keeps a reasoning item as an opaque block for replay,
// in the form ir.Opaque documents. The decoders call it only for an
// item with encrypted_content: that member arrives only when the
// request asked for it, and without it a request that stores nothing
// upstream has nothing to resolve the item by, so a caller that did not
// ask sees no opaque block.
func reasoningBlock(item jsontext.Value) (ir.Block, error) {
	raw, err := json.Marshal(item, wirejson.Out)
	if err != nil {
		return ir.Block{}, fmt.Errorf("openairesp: reasoning item: %w", err)
	}
	return ir.Block{Type: ir.BlockOpaque, Opaque: &ir.Opaque{Dialect: DialectName, Kind: kindReasoning, Raw: raw}}, nil
}

// respUsage is the Responses usage object. input_tokens_details and its
// cached_tokens are pointers because their absence is a datum: a server
// without per-request cache accounting writes neither, and that is not
// a cache that served nothing.
type respUsage struct {
	InputTokens        int64 `json:"input_tokens"`
	OutputTokens       int64 `json:"output_tokens"`
	InputTokensDetails *struct {
		CachedTokens *int64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	OutputTokensDetails struct {
		ReasoningTokens int64 `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

// toUsage converts wire usage to IR semantics: IR input tokens exclude
// cache reads, while input_tokens includes them. The cache read count
// is set only when the wire carried one; this dialect has no cache
// write count.
func (u *respUsage) toUsage() ir.Usage {
	var cached *int64
	if u.InputTokensDetails != nil {
		cached = u.InputTokensDetails.CachedTokens
	}
	return ir.Usage{
		InputTokens:          max(u.InputTokens-deref(cached), 0),
		OutputTokens:         u.OutputTokens,
		CacheReadInputTokens: cached,
		ReasoningTokens:      u.OutputTokensDetails.ReasoningTokens,
	}
}

// deref is an optional count's value, zero when it was not reported.
func deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

type respError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code"`
}

func (e *respError) Error() string {
	kind := e.Code
	if kind == "" {
		kind = e.Type
	}
	if kind == "" {
		kind = "unknown"
	}
	return fmt.Sprintf("openairesp: upstream error (%s): %s", kind, e.Message)
}

// DecodeResponse parses a non-streaming Responses API response into the IR.
func (*Backend) DecodeResponse(body []byte) (*ir.Response, error) {
	var wire struct {
		ID                string `json:"id"`
		Model             string `json:"model"`
		Status            string `json:"status"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
		Output []jsontext.Value `json:"output"`
		Usage  *respUsage       `json:"usage"`
		Error  *respError       `json:"error"`
	}
	if err := json.Unmarshal(body, &wire, wirejson.In); err != nil {
		return nil, fmt.Errorf("openairesp: invalid response JSON: %w", err)
	}
	if wire.Error != nil {
		return nil, wire.Error
	}

	resp := &ir.Response{ID: strings.TrimPrefix(wire.ID, "resp_"), Model: wire.Model}
	sawTool, refused := false, false
	for _, rawItem := range wire.Output {
		var item respOutputItem
		if err := json.Unmarshal(rawItem, &item, wirejson.In); err != nil {
			return nil, fmt.Errorf("openairesp: invalid response JSON: %w", err)
		}
		switch item.Type {
		case "reasoning":
			var texts []string
			for _, s := range item.Summary {
				texts = append(texts, s.Text)
			}
			if t := strings.Join(texts, "\n\n"); t != "" {
				resp.Blocks = append(resp.Blocks, ir.Block{Type: ir.BlockThinking, Text: t})
			}
			if item.EncryptedContent != "" {
				blk, err := reasoningBlock(rawItem)
				if err != nil {
					return nil, err
				}
				resp.Blocks = append(resp.Blocks, blk)
			}
		case "message":
			texts, refusal := decodeOutputText(item.Content)
			for _, t := range texts {
				resp.Blocks = append(resp.Blocks, ir.Block{Type: ir.BlockText, Text: t})
			}
			refused = refused || refusal
			resp.LogProbs = append(resp.LogProbs, decodeOutputLogProbs(item.Content)...)
		case "function_call":
			sawTool = true
			args := item.Args
			if args == "" {
				args = "{}"
			}
			resp.Blocks = append(resp.Blocks, ir.Block{Type: ir.BlockToolUse, ToolUse: &ir.ToolUse{
				ID: item.CallID, Name: item.Name, Args: jsontext.Value(args),
			}})
		}
	}

	resp.StopReason = responseStop(wire.Status, incompleteReason(wire.IncompleteDetails), sawTool, refused)
	if wire.Usage != nil {
		resp.Usage = wire.Usage.toUsage()
	}
	return resp, nil
}

func incompleteReason(d *struct {
	Reason string `json:"reason"`
}) string {
	if d == nil {
		return ""
	}
	return d.Reason
}

// responseStop is why a response ended. This dialect has no stop reason:
// its status, the items it carried, and whether one of them was a refusal
// say it.
func responseStop(status, incompleteReason string, sawTool, refused bool) ir.StopReason {
	incomplete := status == "incomplete"
	switch {
	case refused, incomplete && incompleteReason == "content_filter":
		return ir.StopRefusal
	case incomplete && incompleteReason == "max_output_tokens":
		return ir.StopMaxTokens
	case sawTool:
		return ir.StopToolUse
	default:
		return ir.StopEndTurn
	}
}

// respTokenLogProb is one token's entry on this dialect. bytes is a
// JSON array of integers, not the base64 string encoding/json gives a
// []byte, so it decodes through []int -- and the streaming shape omits
// the member entirely, which leaves it nil.
type respTokenLogProb struct {
	Token   string             `json:"token"`
	LogProb ir.LogProb         `json:"logprob"`
	Bytes   []int              `json:"bytes"`
	Top     []respTokenLogProb `json:"top_logprobs"`
}

func logProbsToIR(in []respTokenLogProb) []ir.TokenLogProb {
	if len(in) == 0 {
		return nil
	}
	out := make([]ir.TokenLogProb, len(in))
	for i, w := range in {
		out[i] = ir.TokenLogProb{
			Token:   w.Token,
			Bytes:   bytesFromInts(w.Bytes),
			LogProb: w.LogProb,
			Top:     logProbsToIR(w.Top),
		}
	}
	return out
}

// bytesFromInts narrows the wire's integer array. A value outside a
// byte is not a UTF-8 byte and the entry is dropped rather than
// truncated: a wrong byte reconstructs wrong text.
func bytesFromInts(in []int) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, 0, len(in))
	for _, v := range in {
		if v < 0 || v > 255 {
			return nil
		}
		out = append(out, byte(v))
	}
	return out
}

// decodeOutputLogProbs pulls the per-token sequence off a message
// item's output_text parts.
func decodeOutputLogProbs(raw jsontext.Value) []ir.TokenLogProb {
	if len(raw) == 0 {
		return nil
	}
	var parts []struct {
		Type     string             `json:"type"`
		LogProbs []respTokenLogProb `json:"logprobs"`
	}
	if err := json.Unmarshal(raw, &parts, wirejson.In); err != nil {
		return nil
	}
	var out []ir.TokenLogProb
	for _, p := range parts {
		if p.Type == "output_text" || p.Type == "text" {
			out = append(out, logProbsToIR(p.LogProbs)...)
		}
	}
	return out
}

// decodeOutputText pulls the strings out of a message item's content
// (string or content-part array): its output_text and, for a model that
// declined, its refusal, which refused reports.
func decodeOutputText(raw jsontext.Value) (texts []string, refused bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var s string
	if err := json.Unmarshal(raw, &s, wirejson.In); err == nil {
		if s == "" {
			return nil, false
		}
		return []string{s}, false
	}
	var parts []struct {
		Type    string `json:"type"`
		Text    string `json:"text"`
		Refusal string `json:"refusal"`
	}
	if err := json.Unmarshal(raw, &parts, wirejson.In); err != nil {
		return nil, false
	}
	for _, p := range parts {
		switch {
		case (p.Type == "output_text" || p.Type == "text") && p.Text != "":
			texts = append(texts, p.Text)
		case p.Type == "refusal":
			refused = true
			if p.Refusal != "" {
				texts = append(texts, p.Refusal)
			}
		}
	}
	return texts, refused
}

// ── streaming ───────────────────────────────────────────────────────

// NewEventDecoder returns a decoder for a Responses SSE stream. It
// dispatches on each frame's JSON "type" field (robust to the presence
// or absence of the `event:` line).
func (*Backend) NewEventDecoder(r io.Reader) ir.EventDecoder {
	return &EventDecoder{r: sse.NewReader(r)}
}

// EventDecoder converts Responses SSE frames into canonical IR events.
type EventDecoder struct {
	r *sse.Reader

	pending  []ir.Event
	started  bool
	finished bool
	open     bool
	openIdx  int
	sawTool  bool
	refused  bool
	usage    *ir.Usage
}

// Next returns the next IR event, or io.EOF after MessageStop.
func (d *EventDecoder) Next() (ir.Event, error) {
	for {
		if len(d.pending) > 0 {
			ev := d.pending[0]
			d.pending = d.pending[1:]
			return ev, nil
		}
		if d.finished {
			return ir.Event{}, io.EOF
		}
		frame, err := d.r.Next()
		if errors.Is(err, io.EOF) {
			d.finished = true
			return ir.Event{}, io.ErrUnexpectedEOF
		}
		if err != nil {
			return ir.Event{}, err
		}
		if err := d.consume(frame.Data); err != nil {
			return ir.Event{}, err
		}
	}
}

func (d *EventDecoder) finish(stop ir.StopReason) {
	d.closeOpen()
	d.pending = append(d.pending,
		ir.Event{Type: ir.EventMessageDelta, StopReason: stop, Usage: d.usage},
		ir.Event{Type: ir.EventMessageStop},
	)
	d.finished = true
}

func (d *EventDecoder) closeOpen() {
	if d.open {
		d.pending = append(d.pending, ir.Event{Type: ir.EventBlockStop, Index: d.openIdx})
		d.open = false
	}
}

func (d *EventDecoder) consume(data []byte) error {
	var ev struct {
		Type     string             `json:"type"`
		Code     string             `json:"code"`
		Message  string             `json:"message"`
		Delta    string             `json:"delta"`
		LogProbs []respTokenLogProb `json:"logprobs"`
		Response struct {
			ID                string `json:"id"`
			Model             string `json:"model"`
			Status            string `json:"status"`
			IncompleteDetails *struct {
				Reason string `json:"reason"`
			} `json:"incomplete_details"`
			Usage *respUsage `json:"usage"`
			Error *respError `json:"error"`
		} `json:"response"`
		Item  jsontext.Value `json:"item"`
		Error *respError     `json:"error"`
	}
	if err := json.Unmarshal(data, &ev, wirejson.In); err != nil {
		return fmt.Errorf("openairesp: invalid stream frame: %w", err)
	}
	// The item stays raw beside its typed head, so a finished reasoning
	// item is kept as this frame carried it.
	var item struct {
		Type             string `json:"type"`
		CallID           string `json:"call_id"`
		Name             string `json:"name"`
		EncryptedContent string `json:"encrypted_content"`
	}
	if len(ev.Item) > 0 {
		if err := json.Unmarshal(ev.Item, &item, wirejson.In); err != nil {
			return fmt.Errorf("openairesp: invalid stream frame: %w", err)
		}
	}
	if ev.Error != nil {
		d.finished = true
		return ev.Error
	}
	if ev.Type == "error" {
		d.finished = true
		return &respError{Code: ev.Code, Type: ev.Type, Message: ev.Message}
	}

	switch ev.Type {
	case "response.created":
		if !d.started {
			d.started = true
			d.pending = append(d.pending, ir.Event{
				Type: ir.EventMessageStart, ID: strings.TrimPrefix(ev.Response.ID, "resp_"), Model: ev.Response.Model,
			})
		}
	case "response.output_item.added":
		d.closeOpen()
		switch item.Type {
		case "message":
			d.open = true
			d.pending = append(d.pending, ir.Event{Type: ir.EventBlockStart, Index: d.openIdx, Block: &ir.Block{Type: ir.BlockText}})
		case "function_call":
			d.open = true
			d.sawTool = true
			d.pending = append(d.pending, ir.Event{Type: ir.EventBlockStart, Index: d.openIdx, Block: &ir.Block{
				Type: ir.BlockToolUse, ToolUse: &ir.ToolUse{ID: item.CallID, Name: item.Name},
			}})
		case "reasoning":
			d.open = true
			d.pending = append(d.pending, ir.Event{Type: ir.EventBlockStart, Index: d.openIdx, Block: &ir.Block{Type: ir.BlockThinking}})
		}
	case "response.output_text.delta":
		// The frame's logprobs are the tokens this delta decodes from,
		// so they ride the same IR event. The .done frame repeats the
		// whole sequence and is skipped for that reason.
		d.pending = append(d.pending, ir.Event{Type: ir.EventTextDelta, Index: d.openIdx, Delta: ev.Delta,
			LogProbs: logProbsToIR(ev.LogProbs)})
	case "response.refusal.delta":
		d.refused = true
		d.pending = append(d.pending, ir.Event{Type: ir.EventTextDelta, Index: d.openIdx, Delta: ev.Delta})
	case "response.reasoning_summary_text.delta":
		d.pending = append(d.pending, ir.Event{Type: ir.EventThinkingDelta, Index: d.openIdx, Delta: ev.Delta})
	case "response.function_call_arguments.delta":
		d.pending = append(d.pending, ir.Event{Type: ir.EventArgsDelta, Index: d.openIdx, Delta: ev.Delta})
	case "response.output_item.done":
		if d.open {
			d.pending = append(d.pending, ir.Event{Type: ir.EventBlockStop, Index: d.openIdx})
			d.open = false
			d.openIdx++
		}
		if item.Type == "reasoning" && item.EncryptedContent != "" {
			// The item is complete only now, so its opaque block follows
			// the summary's thinking block: one header with the payload,
			// then its stop.
			blk, err := reasoningBlock(ev.Item)
			if err != nil {
				return err
			}
			d.pending = append(d.pending,
				ir.Event{Type: ir.EventBlockStart, Index: d.openIdx, Block: &blk},
				ir.Event{Type: ir.EventBlockStop, Index: d.openIdx},
			)
			d.openIdx++
		}
	case "response.completed", "response.incomplete":
		if ev.Response.Usage != nil {
			u := ev.Response.Usage.toUsage()
			d.usage = &u
		}
		d.finish(responseStop(ev.Response.Status, incompleteReason(ev.Response.IncompleteDetails), d.sawTool, d.refused))
	case "response.failed":
		d.finished = true
		if ev.Response.Error != nil {
			return ev.Response.Error
		}
		return fmt.Errorf("openairesp: upstream response failed")
	case "response.cancelled":
		d.finished = true
		return fmt.Errorf("openairesp: upstream response cancelled")
	}
	return nil
}
