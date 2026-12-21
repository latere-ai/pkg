// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package openaichat

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"latere.ai/x/pkg/llmdialect/ir"
)

func i64(v int64) *int64     { return &v }
func f64(v float64) *float64 { return &v }

func encode(t *testing.T, req *ir.Request, opts BackendOptions) map[string]any {
	t.Helper()
	raw, err := NewBackend(opts).EncodeRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestName(t *testing.T) {
	if NewBackend(BackendOptions{}).Name() != DialectName {
		t.Fatal("name mismatch")
	}
}

func TestEncodeRequestFull(t *testing.T) {
	req := &ir.Request{
		Model:  "qwen3-32b",
		System: []ir.Block{{Type: ir.BlockText, Text: "sys a"}, {Type: ir.BlockText, Text: "sys b", CacheHint: true}},
		Messages: []ir.Message{
			{Role: ir.RoleUser, Blocks: []ir.Block{{Type: ir.BlockText, Text: "hello"}}},
			{Role: ir.RoleAssistant, Blocks: []ir.Block{
				{Type: ir.BlockText, Text: "checking"},
				{Type: ir.BlockToolUse, ToolUse: &ir.ToolUse{ID: "t1", Name: "get_time", Args: jsontext.Value(`{"tz":"UTC"}`)}},
			}},
			{Role: ir.RoleUser, Blocks: []ir.Block{
				{Type: ir.BlockToolResult, ToolResult: &ir.ToolResult{ToolUseID: "t1", Blocks: []ir.Block{{Type: ir.BlockText, Text: "14:02"}}}},
				{Type: ir.BlockText, Text: "thanks"},
			}},
		},
		Tools:         []ir.Tool{{Name: "get_time", Description: "clock", InputSchema: jsontext.Value(`{"type":"object"}`)}},
		ToolChoice:    &ir.ToolChoice{Mode: ir.ToolChoiceAuto, DisableParallel: true},
		MaxTokens:     i64(4096),
		Temperature:   f64(0.5),
		TopP:          f64(0.9),
		StopSequences: []string{"END"},
		Stream:        true,
		UserID:        "u-1",
	}
	got := encode(t, req, BackendOptions{})

	if got["model"] != "qwen3-32b" || got["max_tokens"].(float64) != 4096 ||
		got["temperature"].(float64) != 0.5 || got["top_p"].(float64) != 0.9 ||
		got["user"] != "u-1" || got["stream"] != true {
		t.Fatalf("scalars wrong: %v", got)
	}
	if !reflect.DeepEqual(got["stream_options"], map[string]any{"include_usage": true}) {
		t.Fatalf("stream_options wrong: %v", got["stream_options"])
	}
	if !reflect.DeepEqual(got["stop"], []any{"END"}) {
		t.Fatalf("stop wrong: %v", got["stop"])
	}
	if got["tool_choice"] != "auto" || got["parallel_tool_calls"] != false {
		t.Fatalf("tool choice wrong: %v", got)
	}

	msgs := got["messages"].([]any)
	if len(msgs) != 5 { // system, user, assistant, tool, user
		t.Fatalf("want 5 messages, got %d: %v", len(msgs), msgs)
	}
	sys := msgs[0].(map[string]any)
	if sys["role"] != "system" || sys["content"] != "sys a\n\nsys b" {
		t.Fatalf("system wrong: %v", sys)
	}
	if m := msgs[1].(map[string]any); m["content"] != "hello" {
		t.Fatalf("user message should be a plain string: %v", m)
	}
	asst := msgs[2].(map[string]any)
	tc := asst["tool_calls"].([]any)[0].(map[string]any)
	if asst["content"] != "checking" || tc["id"] != "t1" ||
		tc["function"].(map[string]any)["arguments"] != `{"tz":"UTC"}` {
		t.Fatalf("assistant wrong: %v", asst)
	}
	tool := msgs[3].(map[string]any)
	if tool["role"] != "tool" || tool["tool_call_id"] != "t1" || tool["content"] != "14:02" {
		t.Fatalf("tool message wrong: %v", tool)
	}
	if m := msgs[4].(map[string]any); m["content"] != "thanks" {
		t.Fatalf("trailing user wrong: %v", m)
	}
	if !slices.Contains(req.Loss.Fields(), "cache_control") {
		t.Fatalf("cache_control loss missing: %v", req.Loss.Fields())
	}
}

func TestEncodeRequestImagesAndParts(t *testing.T) {
	req := &ir.Request{
		Model: "m",
		Messages: []ir.Message{{Role: ir.RoleUser, Blocks: []ir.Block{
			{Type: ir.BlockText, Text: "what is this"},
			{Type: ir.BlockImage, Image: &ir.Image{MediaType: "image/png", Data: "AAAA"}},
			{Type: ir.BlockImage, Image: &ir.Image{URL: "https://x/y.png"}},
		}}},
	}
	got := encode(t, req, BackendOptions{})
	content := got["messages"].([]any)[0].(map[string]any)["content"].([]any)
	if len(content) != 3 {
		t.Fatalf("want 3 parts, got %v", content)
	}
	p1 := content[1].(map[string]any)["image_url"].(map[string]any)
	if p1["url"] != "data:image/png;base64,AAAA" {
		t.Fatalf("data uri wrong: %v", p1)
	}
	p2 := content[2].(map[string]any)["image_url"].(map[string]any)
	if p2["url"] != "https://x/y.png" {
		t.Fatalf("url wrong: %v", p2)
	}
}

func TestEncodeRequestPreservesMixedUserBlockOrder(t *testing.T) {
	req := &ir.Request{
		Model: "m",
		Messages: []ir.Message{{Role: ir.RoleUser, Blocks: []ir.Block{
			{Type: ir.BlockText, Text: "before"},
			{Type: ir.BlockToolResult, ToolResult: &ir.ToolResult{
				ToolUseID: "call-1",
				Blocks:    []ir.Block{{Type: ir.BlockText, Text: "result"}},
			}},
			{Type: ir.BlockText, Text: "after"},
		}}},
	}
	msgs := encode(t, req, BackendOptions{})["messages"].([]any)
	if len(msgs) != 3 {
		t.Fatalf("messages = %v, want three ordered segments", msgs)
	}
	wantRoles := []string{"user", "tool", "user"}
	wantContent := []string{"before", "result", "after"}
	for i, raw := range msgs {
		msg := raw.(map[string]any)
		if msg["role"] != wantRoles[i] || msg["content"] != wantContent[i] {
			t.Fatalf("messages[%d] = %v, want role=%q content=%q", i, msg, wantRoles[i], wantContent[i])
		}
	}
}

func TestEncodeRequestToolChoiceModes(t *testing.T) {
	base := func() *ir.Request {
		return &ir.Request{Model: "m", Messages: []ir.Message{{Role: ir.RoleUser, Blocks: []ir.Block{{Type: ir.BlockText, Text: "x"}}}}}
	}
	req := base()
	req.ToolChoice = &ir.ToolChoice{Mode: ir.ToolChoiceAny}
	if got := encode(t, req, BackendOptions{}); got["tool_choice"] != "required" {
		t.Fatalf("any → %v", got["tool_choice"])
	}
	req = base()
	req.ToolChoice = &ir.ToolChoice{Mode: ir.ToolChoiceNone}
	if got := encode(t, req, BackendOptions{}); got["tool_choice"] != "none" {
		t.Fatalf("none → %v", got["tool_choice"])
	}
	req = base()
	req.ToolChoice = &ir.ToolChoice{Mode: ir.ToolChoiceTool, Name: "f"}
	got := encode(t, req, BackendOptions{})
	want := map[string]any{"type": "function", "function": map[string]any{"name": "f"}}
	if !reflect.DeepEqual(got["tool_choice"], want) {
		t.Fatalf("tool → %v", got["tool_choice"])
	}
	req = base()
	req.ToolChoice = &ir.ToolChoice{Mode: "weird"}
	if _, err := NewBackend(BackendOptions{}).EncodeRequest(req); err == nil {
		t.Fatal("want unknown mode error")
	}
}

func TestEncodeRequestLossyParams(t *testing.T) {
	req := &ir.Request{
		Model:         "m",
		Messages:      []ir.Message{{Role: ir.RoleUser, Blocks: []ir.Block{{Type: ir.BlockText, Text: "x"}}}},
		TopK:          i64(40),
		StopSequences: []string{"a", "b", "c", "d", "e"},
	}
	got := encode(t, req, BackendOptions{})
	if _, ok := got["top_k"]; ok {
		t.Fatal("top_k must not be emitted")
	}
	if stop := got["stop"].([]any); len(stop) != 4 {
		t.Fatalf("stop should truncate to 4, got %v", stop)
	}
	for _, want := range []ir.LossField{"top_k", "stop_sequences"} {
		if !slices.Contains(req.Loss.Fields(), want) {
			t.Fatalf("loss %v missing %q", req.Loss.Fields(), want)
		}
	}
}

func TestEncodeRequestReasoning(t *testing.T) {
	base := func(r *ir.Reasoning) *ir.Request {
		return &ir.Request{Model: "m", Reasoning: r,
			Messages: []ir.Message{{Role: ir.RoleUser, Blocks: []ir.Block{{Type: ir.BlockText, Text: "x"}}}}}
	}
	req := base(&ir.Reasoning{Effort: "high"})
	if got := encode(t, req, BackendOptions{}); got["reasoning_effort"] != "high" {
		t.Fatalf("effort passthrough wrong: %v", got["reasoning_effort"])
	}
	for budget, want := range map[int64]string{1024: "low", 4096: "medium", 30000: "high"} {
		req := base(&ir.Reasoning{BudgetTokens: budget})
		if got := encode(t, req, BackendOptions{}); got["reasoning_effort"] != want {
			t.Fatalf("budget %d → %v want %s", budget, got["reasoning_effort"], want)
		}
		if !slices.Contains(req.Loss.Fields(), "thinking.budget_tokens") {
			t.Fatal("budget approximation must be recorded as loss")
		}
	}
	// Reasoning asked for without a strength leaves it to the model.
	req = base(&ir.Reasoning{})
	if got, ok := encode(t, req, BackendOptions{})["reasoning_effort"]; ok || len(req.Loss.Fields()) != 0 {
		t.Fatalf("no strength → %v, loss %v; want no member and no loss", got, req.Loss.Fields())
	}
}

func TestEncodeRequestSchemaAndMaxCompletionTokens(t *testing.T) {
	req := &ir.Request{
		Model:     "m",
		MaxTokens: i64(100),
		Schema:    &ir.ResponseSchema{Name: "out", Description: "d", Schema: jsontext.Value(`{"type":"object"}`), Strict: true},
		Messages:  []ir.Message{{Role: ir.RoleUser, Blocks: []ir.Block{{Type: ir.BlockText, Text: "x"}}}},
	}
	got := encode(t, req, BackendOptions{UseMaxCompletionTokens: true})
	if _, ok := got["max_tokens"]; ok {
		t.Fatal("max_tokens must not be emitted with UseMaxCompletionTokens")
	}
	if got["max_completion_tokens"].(float64) != 100 {
		t.Fatalf("max_completion_tokens wrong: %v", got)
	}
	rf := got["response_format"].(map[string]any)
	js := rf["json_schema"].(map[string]any)
	if rf["type"] != "json_schema" || js["name"] != "out" || js["strict"] != true || js["description"] != "d" {
		t.Fatalf("response_format wrong: %v", rf)
	}
}

func TestEncodeRequestThinkingDroppedAndEmptySchema(t *testing.T) {
	req := &ir.Request{
		Model: "m",
		Messages: []ir.Message{{Role: ir.RoleAssistant, Blocks: []ir.Block{
			{Type: ir.BlockThinking, Text: "hm", Signature: "s"},
			{Type: ir.BlockToolUse, ToolUse: &ir.ToolUse{ID: "t1", Name: "f"}},
		}}},
		Tools: []ir.Tool{{Name: "f"}},
	}
	got := encode(t, req, BackendOptions{})
	asst := got["messages"].([]any)[0].(map[string]any)
	if asst["content"] != nil {
		t.Fatalf("empty assistant content should be null: %v", asst)
	}
	tc := asst["tool_calls"].([]any)[0].(map[string]any)
	if tc["function"].(map[string]any)["arguments"] != "{}" {
		t.Fatalf("empty args should encode as {}: %v", tc)
	}
	fn := got["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if !reflect.DeepEqual(fn["parameters"], map[string]any{"type": "object"}) {
		t.Fatalf("empty schema should default: %v", fn)
	}
	if !slices.Contains(req.Loss.Fields(), "thinking") {
		t.Fatalf("thinking loss missing: %v", req.Loss.Fields())
	}
}

func TestEncodeRequestToolResultLosses(t *testing.T) {
	req := &ir.Request{
		Model: "m",
		Messages: []ir.Message{{Role: ir.RoleUser, Blocks: []ir.Block{
			{Type: ir.BlockToolResult, ToolResult: &ir.ToolResult{ToolUseID: "t1", IsError: true, Blocks: []ir.Block{
				{Type: ir.BlockText, Text: "boom"},
				{Type: ir.BlockImage, Image: &ir.Image{URL: "https://x"}},
			}}},
		}}},
	}
	got := encode(t, req, BackendOptions{})
	tool := got["messages"].([]any)[0].(map[string]any)
	if tool["content"] != "boom" {
		t.Fatalf("tool content wrong: %v", tool)
	}
	if want := []ir.LossField{"tool_result.is_error"}; !reflect.DeepEqual(req.Loss.Fields(), want) {
		t.Fatalf("loss = %v, want %v", req.Loss.Fields(), want)
	}
}

func TestEncodeRequestRoleErrors(t *testing.T) {
	cases := []ir.Message{
		{Role: "system", Blocks: []ir.Block{{Type: ir.BlockText}}},
		{Role: ir.RoleUser, Blocks: []ir.Block{{Type: ir.BlockToolUse, ToolUse: &ir.ToolUse{}}}},
		{Role: ir.RoleAssistant, Blocks: []ir.Block{{Type: ir.BlockToolResult, ToolResult: &ir.ToolResult{}}}},
	}
	for i, m := range cases {
		req := &ir.Request{Model: "m", Messages: []ir.Message{m}}
		if _, err := NewBackend(BackendOptions{}).EncodeRequest(req); err == nil {
			t.Fatalf("case %d: want error", i)
		}
	}
}

func TestDecodeResponse(t *testing.T) {
	body := `{
		"id": "chatcmpl-1", "model": "qwen3",
		"choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
			"content": "on it",
			"reasoning_content": "think",
			"tool_calls": [{"id": "t1", "type": "function", "function": {"name": "f", "arguments": "{\"a\":1}"}}]
		}}],
		"usage": {"prompt_tokens": 100, "completion_tokens": 20,
			"prompt_tokens_details": {"cached_tokens": 60},
			"completion_tokens_details": {"reasoning_tokens": 5}}
	}`
	resp, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.ID != "chatcmpl-1" || resp.Model != "qwen3" || resp.StopReason != ir.StopToolUse {
		t.Fatalf("envelope wrong: %+v", resp)
	}
	if len(resp.Blocks) != 3 ||
		resp.Blocks[0].Type != ir.BlockThinking || resp.Blocks[0].Text != "think" ||
		resp.Blocks[1].Text != "on it" ||
		resp.Blocks[2].ToolUse.Name != "f" || string(resp.Blocks[2].ToolUse.Args) != `{"a":1}` {
		t.Fatalf("blocks wrong: %+v", resp.Blocks)
	}
	// IR input tokens exclude cache reads: 100 prompt - 60 cached = 40.
	want := ir.Usage{InputTokens: 40, OutputTokens: 20, CacheReadInputTokens: i64(60), ReasoningTokens: 5}
	if !reflect.DeepEqual(resp.Usage, want) {
		t.Fatalf("usage = %+v want %+v", resp.Usage, want)
	}
}

// TestDecodeUsageCacheReporting pins the nil/zero distinction on the
// cache read count: a usage without prompt_tokens_details, or with it
// null, is a server that measured nothing and decodes to nil; one that
// carries cached_tokens decodes to that count, zero included. The
// buffered body and the stream's usage chunk agree.
func TestDecodeUsageCacheReporting(t *testing.T) {
	cases := []struct {
		name, usage string
		wantIn      int64
		wantCached  *int64
	}{
		{"no details", `{"prompt_tokens":10,"completion_tokens":1}`, 10, nil},
		{"null details", `{"prompt_tokens":10,"completion_tokens":1,"prompt_tokens_details":null}`, 10, nil},
		{"details without cached_tokens", `{"prompt_tokens":10,"completion_tokens":1,"prompt_tokens_details":{"audio_tokens":0}}`, 10, nil},
		{"reported zero", `{"prompt_tokens":10,"completion_tokens":1,"prompt_tokens_details":{"cached_tokens":0}}`, 10, i64(0)},
		{"reported count", `{"prompt_tokens":10,"completion_tokens":1,"prompt_tokens_details":{"cached_tokens":7}}`, 3, i64(7)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(
				`{"id":"x","choices":[{"message":{"content":"y"}}],"usage":` + tc.usage + `}`))
			if err != nil {
				t.Fatal(err)
			}
			want := ir.Usage{InputTokens: tc.wantIn, OutputTokens: 1, CacheReadInputTokens: tc.wantCached}
			if !reflect.DeepEqual(resp.Usage, want) {
				t.Fatalf("buffered usage = %+v want %+v", resp.Usage, want)
			}
			events := drain(t, chunk(`{"id":"x","choices":[],"usage":`+tc.usage+`}`)+chunk(`[DONE]`))
			if got := events[1].Usage; got == nil || !reflect.DeepEqual(*got, want) {
				t.Fatalf("stream usage = %+v want %+v", got, want)
			}
		})
	}
}

// TestDecodeResponseReasoningAlias: vLLM's server writes the thinking
// under reasoning in some versions and reasoning_content in others. A
// body with either yields the same thinking block; one with both keeps
// reasoning_content; a reasoning member that is not a string is not
// thinking and does not fail the decode.
func TestDecodeResponseReasoningAlias(t *testing.T) {
	cases := []struct {
		name, message string
		want          []ir.Block
	}{
		{"reasoning alone", `{"content":"on it","reasoning":"think"}`,
			[]ir.Block{{Type: ir.BlockThinking, Text: "think"}, {Type: ir.BlockText, Text: "on it"}}},
		{"reasoning_content alone", `{"content":"on it","reasoning_content":"think"}`,
			[]ir.Block{{Type: ir.BlockThinking, Text: "think"}, {Type: ir.BlockText, Text: "on it"}}},
		{"both, reasoning_content wins", `{"content":"on it","reasoning_content":"canonical","reasoning":"alias"}`,
			[]ir.Block{{Type: ir.BlockThinking, Text: "canonical"}, {Type: ir.BlockText, Text: "on it"}}},
		{"empty reasoning", `{"content":"on it","reasoning":""}`,
			[]ir.Block{{Type: ir.BlockText, Text: "on it"}}},
		{"null reasoning", `{"content":"on it","reasoning":null}`,
			[]ir.Block{{Type: ir.BlockText, Text: "on it"}}},
		{"object reasoning is not thinking", `{"content":"on it","reasoning":{"effort":"high"}}`,
			[]ir.Block{{Type: ir.BlockText, Text: "on it"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"id":"x","model":"m","choices":[{"index":0,"finish_reason":"stop","message":` + tc.message + `}]}`
			resp, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(body))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(resp.Blocks, tc.want) {
				t.Fatalf("blocks = %+v\nwant %+v", resp.Blocks, tc.want)
			}
		})
	}
}

// jsonHasKey reports whether any object in raw has a member whose name
// folds to key, which is how encoding/json matches a member, so the
// fuzz invariant asks the question the decoder answers.
func jsonHasKey(raw []byte, key string) bool {
	var obj map[string]jsontext.Value
	if json.Unmarshal(raw, &obj) != nil {
		return false
	}
	for k, v := range obj {
		if strings.EqualFold(k, key) || jsonHasKey(v, key) {
			return true
		}
	}
	return false
}

// FuzzUsageDecode holds the cache read count to its wire member under
// any usage object: it is set only when cached_tokens appeared, this
// dialect never sets a write count, input never goes negative, and the
// buffered and streamed decodes of one usage object agree.
func FuzzUsageDecode(f *testing.F) {
	f.Add([]byte(`{"prompt_tokens":10,"completion_tokens":1}`))
	f.Add([]byte(`{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":0}}`))
	f.Add([]byte(`{"prompt_tokens":1,"prompt_tokens_details":{"cached_tokens":9}}`))
	f.Add([]byte(`{"prompt_tokens_details":null}`))
	f.Add([]byte(`{"prompt_tokens_details":{"cached_tokens":null}}`))
	f.Add([]byte(`null`))
	f.Add([]byte("{}\n"))
	f.Fuzz(func(t *testing.T, usage []byte) {
		resp, err := NewBackend(BackendOptions{}).DecodeResponse(
			append(append([]byte(`{"id":"x","choices":[{"message":{"content":"y"}}],"usage":`), usage...), '}'))
		if err != nil {
			return
		}
		u := resp.Usage
		if u.CacheReadInputTokens != nil && !jsonHasKey(usage, "cached_tokens") {
			t.Fatalf("cache read %d reported by %s", *u.CacheReadInputTokens, usage)
		}
		if u.CacheWriteInputTokens != nil {
			t.Fatalf("a cache write count from a wire that has none: %s", usage)
		}
		if u.InputTokens < 0 {
			t.Fatalf("negative input: %+v", u)
		}
		if bytes.ContainsAny(usage, "\r\n") {
			return // a line break splits the SSE data line; not a usage question
		}
		// A usage member that is null is no usage on the stream and the
		// zero value on the body; anything else decodes the same on both.
		events := drain(t, chunk(`{"id":"x","choices":[],"usage":`+string(usage)+`}`)+chunk(`[DONE]`))
		switch got := events[1].Usage; {
		case got == nil && u != (ir.Usage{}):
			t.Fatalf("stream reported no usage, buffered %+v", u)
		case got != nil && !reflect.DeepEqual(*got, u):
			t.Fatalf("stream usage %+v, buffered %+v", got, u)
		}
	})
}

// TestEventDecoderReasoningAlias is the stream side of the alias: deltas
// spelled reasoning open and extend the same thinking block that
// reasoning_content deltas do, a delta carrying both keeps
// reasoning_content, and a non-string reasoning delta contributes nothing.
func TestEventDecoderReasoningAlias(t *testing.T) {
	stream := chunk(`{"id":"c1","model":"m","choices":[{"index":0,"delta":{"reasoning":"hm"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"reasoning_content":"canonical","reasoning":"alias"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"reasoning":{"effort":"high"}}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"reasoning":"m2"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"content":"answer"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`) +
		chunk(`[DONE]`)
	events := drain(t, stream)
	var types []ir.EventType
	var thinking []string
	for _, ev := range events {
		types = append(types, ev.Type)
		if ev.Type == ir.EventThinkingDelta {
			thinking = append(thinking, ev.Delta)
		}
	}
	want := []ir.EventType{
		ir.EventMessageStart,
		ir.EventBlockStart, ir.EventThinkingDelta, ir.EventThinkingDelta, ir.EventThinkingDelta, ir.EventBlockStop,
		ir.EventBlockStart, ir.EventTextDelta, ir.EventBlockStop,
		ir.EventMessageDelta, ir.EventMessageStop,
	}
	if !reflect.DeepEqual(types, want) {
		t.Fatalf("event types = %v\nwant %v", types, want)
	}
	if !reflect.DeepEqual(thinking, []string{"hm", "canonical", "m2"}) {
		t.Fatalf("thinking deltas = %q", thinking)
	}
	if events[1].Block.Type != ir.BlockThinking || events[6].Block.Type != ir.BlockText {
		t.Fatal("block kinds wrong")
	}
}

// FuzzReasoningAlias holds the alias to reasoning_content under any
// string: a message that carries only reasoning decodes to the thinking
// block a message carrying only reasoning_content would, and one that
// carries both decodes as if it carried reasoning_content alone. The
// comparisons are between decodes rather than against the input, since
// json.Marshal rewrites a string that is not UTF-8.
func FuzzReasoningAlias(f *testing.F) {
	f.Add("think", "")
	f.Add("", "x")
	f.Add("a\"b\\c\n", "\u0000")
	f.Add("\xf0", "0")
	f.Add("既に", "alias")
	f.Fuzz(func(t *testing.T, canonical, alias string) {
		decode := func(message map[string]any) []ir.Block {
			t.Helper()
			raw, _ := json.Marshal(map[string]any{"id": "x", "choices": []any{map[string]any{"message": message}}}, jsontext.AllowInvalidUTF8(true))
			resp, err := NewBackend(BackendOptions{}).DecodeResponse(raw)
			if err != nil {
				t.Fatal(err)
			}
			return resp.Blocks
		}
		aliasOnly := decode(map[string]any{"reasoning": alias})
		if sameValueCanonical := decode(map[string]any{"reasoning_content": alias}); !reflect.DeepEqual(aliasOnly, sameValueCanonical) {
			t.Fatalf("reasoning %q decoded to %+v, reasoning_content to %+v", alias, aliasOnly, sameValueCanonical)
		}
		both := decode(map[string]any{"reasoning_content": canonical, "reasoning": alias})
		if canonical == "" {
			if !reflect.DeepEqual(both, aliasOnly) {
				t.Fatalf("an empty reasoning_content hid reasoning %q: %+v", alias, both)
			}
			return
		}
		if canonicalOnly := decode(map[string]any{"reasoning_content": canonical}); !reflect.DeepEqual(both, canonicalOnly) {
			t.Fatalf("reasoning_content %q lost to reasoning %q: %+v", canonical, alias, both)
		}
	})
}

func TestDecodeResponseStopReasons(t *testing.T) {
	for finish, want := range map[string]ir.StopReason{
		"stop": ir.StopEndTurn, "length": ir.StopMaxTokens,
		"content_filter": ir.StopRefusal, "function_call": ir.StopToolUse,
	} {
		body := `{"id":"x","choices":[{"finish_reason":"` + finish + `","message":{"content":"y"}}]}`
		resp, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StopReason != want {
			t.Fatalf("%s → %v want %v", finish, resp.StopReason, want)
		}
	}
	// Runtimes that report "stop" despite emitting tool calls.
	body := `{"id":"x","choices":[{"finish_reason":"stop","message":{
		"tool_calls":[{"id":"t","function":{"name":"f","arguments":"{}"}}]}}]}`
	resp, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StopReason != ir.StopToolUse {
		t.Fatalf("tool presence must win: %v", resp.StopReason)
	}
}

func TestDecodeResponseRefusalAndCappedUsage(t *testing.T) {
	body := `{"id":"x","choices":[{"finish_reason":"stop","message":{"refusal":"no"}}],
		"usage":{"prompt_tokens":5,"prompt_tokens_details":{"cached_tokens":9}}}`
	resp, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StopReason != ir.StopRefusal || resp.Blocks[0].Text != "no" {
		t.Fatalf("refusal wrong: %+v", resp)
	}
	if resp.Usage.InputTokens != 0 {
		t.Fatalf("input tokens must not go negative: %+v", resp.Usage)
	}
}

func TestDecodeResponseErrors(t *testing.T) {
	if _, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(`{`)); err == nil {
		t.Fatal("want JSON error")
	}
	if _, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(`{"id":"x","choices":[]}`)); err == nil {
		t.Fatal("want no-choices error")
	}
	_, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(`{"error":{"message":"nope","type":"invalid_request_error"}}`))
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Fatalf("want upstream error, got %v", err)
	}
}

func drain(t *testing.T, stream string) []ir.Event {
	t.Helper()
	dec := NewBackend(BackendOptions{}).NewEventDecoder(strings.NewReader(stream))
	var out []ir.Event
	for {
		ev, err := dec.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
}

func chunk(s string) string { return "data: " + s + "\n\n" }

func TestEventDecoderTextAndTools(t *testing.T) {
	stream := chunk(`{"id":"c1","model":"qwen3","choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"content":"he"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"content":"y"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"t1","function":{"name":"f","arguments":""}}]}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"a\":1}"}}]}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"t2","function":{"name":"g","arguments":"{}"}}]}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`) +
		chunk(`{"id":"c1","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":4}}`) +
		chunk(`[DONE]`)

	events := drain(t, stream)
	var types []ir.EventType
	for _, ev := range events {
		types = append(types, ev.Type)
	}
	want := []ir.EventType{
		ir.EventMessageStart,
		ir.EventBlockStart, ir.EventTextDelta, ir.EventTextDelta, ir.EventBlockStop,
		ir.EventBlockStart, ir.EventArgsDelta, ir.EventBlockStop,
		ir.EventBlockStart, ir.EventArgsDelta, ir.EventBlockStop,
		ir.EventMessageDelta, ir.EventMessageStop,
	}
	if !reflect.DeepEqual(types, want) {
		t.Fatalf("event types = %v\nwant %v", types, want)
	}
	if events[0].ID != "c1" || events[0].Model != "qwen3" {
		t.Fatalf("message start wrong: %+v", events[0])
	}
	if events[5].Block.ToolUse.ID != "t1" || events[5].Block.ToolUse.Name != "f" || events[5].Index != 1 {
		t.Fatalf("first tool start wrong: %+v", events[5])
	}
	if events[8].Block.ToolUse.ID != "t2" || events[8].Index != 2 {
		t.Fatalf("second tool start wrong: %+v", events[8])
	}
	md := events[11]
	if md.StopReason != ir.StopToolUse || md.Usage == nil || md.Usage.InputTokens != 10 || md.Usage.OutputTokens != 4 {
		t.Fatalf("message delta wrong: %+v", md)
	}
}

func TestEventDecoderReasoningTransition(t *testing.T) {
	stream := chunk(`{"id":"c1","model":"m","choices":[{"index":0,"delta":{"reasoning_content":"hm"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"reasoning_content":"m2"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{"content":"answer"}}]}`) +
		chunk(`{"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`) +
		chunk(`[DONE]`)
	events := drain(t, stream)
	var types []ir.EventType
	for _, ev := range events {
		types = append(types, ev.Type)
	}
	want := []ir.EventType{
		ir.EventMessageStart,
		ir.EventBlockStart, ir.EventThinkingDelta, ir.EventThinkingDelta, ir.EventBlockStop,
		ir.EventBlockStart, ir.EventTextDelta, ir.EventBlockStop,
		ir.EventMessageDelta, ir.EventMessageStop,
	}
	if !reflect.DeepEqual(types, want) {
		t.Fatalf("event types = %v\nwant %v", types, want)
	}
	if events[1].Block.Type != ir.BlockThinking || events[5].Block.Type != ir.BlockText {
		t.Fatal("block kinds wrong")
	}
	if events[8].StopReason != ir.StopEndTurn {
		t.Fatalf("stop reason wrong: %v", events[8].StopReason)
	}
}

func TestEventDecoderNoDoneMarker(t *testing.T) {
	// Some runtimes close the stream without data: [DONE]. A finish reason
	// says that the answer is whole.
	text := chunk(`{"id":"c1","model":"m","choices":[{"index":0,"delta":{"content":"x"}}]}`)
	events := drain(t, text+chunk(`{"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"length"}]}`))
	last := events[len(events)-1]
	if last.Type != ir.EventMessageStop || events[len(events)-2].StopReason != ir.StopMaxTokens {
		t.Fatalf("stream must still end with message_stop, got %+v", events)
	}
	// With neither, it broke off, and stays broken.
	for _, stream := range []string{"", text} {
		dec := NewBackend(BackendOptions{}).NewEventDecoder(strings.NewReader(stream))
		var err error
		for err == nil {
			_, err = dec.Next()
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("%q: err = %v, want io.ErrUnexpectedEOF", stream, err)
		}
		if _, err := dec.Next(); !errors.Is(err, io.EOF) {
			t.Fatalf("%q: after the error: %v, want io.EOF", stream, err)
		}
	}
}

func TestEventDecoderSkipsOtherChoices(t *testing.T) {
	stream := chunk(`{"id":"c1","model":"m","choices":[{"index":1,"delta":{"content":"IGNORED"}}]}`) +
		chunk(`[DONE]`)
	for _, ev := range drain(t, stream) {
		if ev.Type == ir.EventTextDelta {
			t.Fatal("choice index 1 must be skipped")
		}
	}
}

func TestEventDecoderErrors(t *testing.T) {
	dec := NewBackend(BackendOptions{}).NewEventDecoder(strings.NewReader(chunk(`{nope`)))
	if _, err := dec.Next(); err == nil {
		t.Fatal("want chunk parse error")
	}
	dec = NewBackend(BackendOptions{}).NewEventDecoder(strings.NewReader(chunk(`{"error":{"message":"overloaded","type":"server_error"}}`)))
	if _, err := dec.Next(); err == nil || !strings.Contains(err.Error(), "overloaded") {
		t.Fatal("want upstream stream error")
	}
}

func TestEventDecoderUsageOnlyStream(t *testing.T) {
	// Degenerate: usage chunk then DONE, no content at all.
	stream := chunk(`{"id":"c1","model":"m","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":0}}`) +
		chunk(`[DONE]`)
	events := drain(t, stream)
	var types []ir.EventType
	for _, ev := range events {
		types = append(types, ev.Type)
	}
	want := []ir.EventType{ir.EventMessageStart, ir.EventMessageDelta, ir.EventMessageStop}
	if !reflect.DeepEqual(types, want) {
		t.Fatalf("event types = %v want %v", types, want)
	}
	if events[1].Usage == nil || events[1].Usage.InputTokens != 3 {
		t.Fatalf("usage missing: %+v", events[1])
	}
}

func FuzzDecodeResponse(f *testing.F) {
	f.Add([]byte(`{"id":"x","choices":[{"message":{"content":"y"}}]}`))
	f.Add([]byte(`{"id":"x","choices":[{"message":{"content":"y"},"logprobs":{"content":[` +
		`{"token":"y","logprob":null,"bytes":[121],"top_logprobs":[]}]}}]}`))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = NewBackend(BackendOptions{}).DecodeResponse(body) // must not panic
	})
}

func FuzzEventDecoder(f *testing.F) {
	f.Add([]byte("data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"}}]}\n\ndata: [DONE]\n\n"))
	f.Add([]byte("data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"x\"}," +
		"\"logprobs\":{\"content\":[{\"token\":\"x\",\"logprob\":null,\"bytes\":null}]}}]}\n\ndata: [DONE]\n\n"))
	f.Add([]byte("data: {\n\n"))
	f.Fuzz(func(t *testing.T, stream []byte) {
		dec := NewBackend(BackendOptions{}).NewEventDecoder(strings.NewReader(string(stream)))
		for range 10000 {
			if _, err := dec.Next(); err != nil {
				return
			}
		}
	})
}

// TestANativeOutputLimitIsMaxTokens: a stream an aggregator normalized,
// captured from OpenRouter, where the model ran to its output limit
// inside a tool call's string argument. finish_reason says tool_calls;
// native_finish_reason says max_output_tokens, and that wins, so a
// harness reads a response cut at the limit, not a call to run.
func TestANativeOutputLimitIsMaxTokens(t *testing.T) {
	raw, err := os.ReadFile("testdata/runaway-arguments.sse")
	if err != nil {
		t.Fatal(err)
	}
	events := drain(t, string(raw))
	md := events[len(events)-2]
	if md.Type != ir.EventMessageDelta || md.StopReason != ir.StopMaxTokens {
		t.Fatalf("message delta %+v, want max_tokens", md)
	}
	for _, c := range []struct {
		finish, native string
		want           ir.StopReason
	}{
		{"tool_calls", "max_output_tokens", ir.StopMaxTokens},
		{"stop", "MAX_TOKENS", ir.StopMaxTokens},
		{"tool_calls", "max_tokens", ir.StopMaxTokens},
		{"stop", "length", ir.StopMaxTokens},
		{"tool_calls", "completed", ir.StopToolUse},
		{"stop", "", ir.StopToolUse},
	} {
		body := `{"id":"x","choices":[{"finish_reason":"` + c.finish + `","native_finish_reason":"` + c.native + `","message":{
			"tool_calls":[{"id":"t","function":{"name":"f","arguments":"{}"}}]}}]}`
		resp, err := NewBackend(BackendOptions{}).DecodeResponse([]byte(body))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StopReason != c.want {
			t.Fatalf("%s/%s: %v, want %v", c.finish, c.native, resp.StopReason, c.want)
		}
	}
}

// grammatical checks the IR stream grammar, one block open at a time and
// every delta for the open block, and returns each tool block's
// arguments by its IR index.
func grammatical(t *testing.T, events []ir.Event) map[int]string {
	t.Helper()
	open := -1
	args := map[int]string{}
	for i, ev := range events {
		switch ev.Type {
		case ir.EventBlockStart:
			if open >= 0 {
				t.Fatalf("event %d: block %d starts while %d is open", i, ev.Index, open)
			}
			open = ev.Index
			if ev.Block.Type == ir.BlockToolUse {
				args[ev.Index] = ""
			}
		case ir.EventArgsDelta, ir.EventTextDelta, ir.EventThinkingDelta:
			if ev.Index != open {
				t.Fatalf("event %d: %s for block %d while %d is open", i, ev.Type, ev.Index, open)
			}
			if ev.Type == ir.EventArgsDelta {
				args[ev.Index] += ev.Delta
			}
		case ir.EventBlockStop:
			if ev.Index != open {
				t.Fatalf("event %d: stop of block %d while %d is open", i, ev.Index, open)
			}
			open = -1
		}
	}
	if open >= 0 {
		t.Fatalf("block %d never stopped", open)
	}
	return args
}

// TestInterleavedToolCallsFollowTheGrammar: parallel calls whose
// arguments interleave decode to one block per call, in the calls'
// order, each with its whole arguments, and no delta for a block that
// is not open.
func TestInterleavedToolCallsFollowTheGrammar(t *testing.T) {
	head := func(i int, id, name string) string {
		return chunk(`{"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":` + string(rune('0'+i)) + `,"id":"` + id + `","function":{"name":"` + name + `","arguments":""}}]}}]}`)
	}
	frag := func(i int, a string) string {
		b, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		return chunk(`{"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":` + string(rune('0'+i)) + `,"function":{"arguments":` + string(b) + `}}]}}]}`)
	}
	end := chunk(`{"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`) + chunk(`[DONE]`)
	for _, c := range []struct {
		name   string
		stream string
		want   map[int]string
		ids    []string
	}{
		{"one after another", head(0, "a", "f") + frag(0, `{"x":1}`) + head(1, "b", "g") + frag(1, `{"y":2}`) + end,
			map[int]string{0: `{"x":1}`, 1: `{"y":2}`}, []string{"a", "b"}},
		{"headers first", head(0, "a", "f") + head(1, "b", "g") + head(2, "c", "h") +
			frag(0, `{"x":`) + frag(0, `1}`) + frag(1, `{"y":2}`) + frag(2, `{"z":3}`) + end,
			map[int]string{0: `{"x":1}`, 1: `{"y":2}`, 2: `{"z":3}`}, []string{"a", "b", "c"}},
		{"alternating fragments", head(0, "a", "f") + frag(0, `{"x":`) + head(1, "b", "g") + frag(1, `{"y":`) +
			frag(0, `1}`) + frag(1, `2}`) + end,
			map[int]string{0: `{"x":1}`, 1: `{"y":2}`}, []string{"a", "b"}},
		{"later calls complete first", head(0, "a", "f") + frag(0, `{"x":`) + head(1, "b", "g") + frag(1, `{"y":2}`) +
			head(2, "c", "h") + frag(2, `{"z":3}`) + frag(0, `1}`) + end,
			map[int]string{0: `{"x":1}`, 1: `{"y":2}`, 2: `{"z":3}`}, []string{"a", "b", "c"}},
		{"an open call that never completes", head(0, "a", "f") + frag(0, `{"x":"runaway`) + head(1, "b", "g") + frag(1, `{"y":2}`) + end,
			map[int]string{0: `{"x":"runaway`, 1: `{"y":2}`}, []string{"a", "b"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			events := drain(t, c.stream)
			if got := grammatical(t, events); !reflect.DeepEqual(got, c.want) {
				t.Fatalf("arguments %v, want %v", got, c.want)
			}
			var ids []string
			for _, ev := range events {
				if ev.Type == ir.EventBlockStart {
					ids = append(ids, ev.Block.ToolUse.ID)
				}
			}
			if !slices.Equal(ids, c.ids) {
				t.Fatalf("calls %v, want %v", ids, c.ids)
			}
			if md := events[len(events)-2]; md.StopReason != ir.StopToolUse {
				t.Fatalf("stop %v", md.StopReason)
			}
		})
	}
}
