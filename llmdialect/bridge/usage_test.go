// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package bridge

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"
	"testing/iotest"

	"latere.ai/x/pkg/llmdialect/ir"
)

func i64(v int64) *int64 { return &v }

// TestUsageMembersPerWire reads each wire's usage members off one body,
// with input excluding cached input on every wire and every member
// floored at zero.
func TestUsageMembersPerWire(t *testing.T) {
	cases := []struct {
		w    Wire
		body string
		want Usage
		ok   bool
	}{
		{WireOpenAI, string(fixture(t, "fixtures/openai-chat.response.json")), Usage{Input: 10, Output: 3, CachedInput: 2}, true},
		{WireOpenAI, `{"usage":{"prompt_tokens":1,"prompt_tokens_details":{"cached_tokens":5},"completion_tokens_details":{"reasoning_tokens":2}}}`, Usage{Input: 0, CachedInput: 5, Reasoning: 2}, true},
		{WireAnthropic, string(fixture(t, "fixtures/anthropic-messages.response.json")), Usage{Input: 10, Output: 4, CachedInput: 1, CacheWrite: 5}, true},
		{WireGoogle, string(fixture(t, "fixtures/google.response.json")), Usage{Input: 6, Output: 2, CachedInput: 3}, true},
		{WireGoogle, `{"usageMetadata":{"promptTokenCount":9,"thoughtsTokenCount":4}}`, Usage{Input: 9, Output: 4, Reasoning: 4}, true},
		{WireGoogle, `{"usageMetadata":{"promptTokenCount":100,"cachedContentTokenCount":40,"toolUsePromptTokenCount":25,"candidatesTokenCount":10,"thoughtsTokenCount":1380,"totalTokenCount":1515}}`, Usage{Input: 85, Output: 1390, CachedInput: 40, Reasoning: 1380}, true},
		{WireOpenAI, string(fixture(t, "fixtures/openai-responses.response.json")), Usage{Input: 90, Output: 20, CachedInput: 10, Reasoning: 8}, true},
		{WireOpenAI, `{"type":"response.completed","response":{"usage":{"input_tokens":3000,"output_tokens":5000,"output_tokens_details":{"reasoning_tokens":4000}}}}`, Usage{Input: 3000, Output: 5000, Reasoning: 4000}, true},
		{WireOpenAI, `{"type":"response.created","response":{"usage":null}}`, Usage{}, false},
		{WireOpenAI, `{"usage":{"prompt_tokens":7,"completion_tokens":2,"input_tokens":0,"output_tokens":0}}`, Usage{Input: 7, Output: 2}, true},
		{WireLux, string(fixture(t, "fixtures/lux.response.json")), Usage{Input: 7, Output: 1, Reasoning: 1}, true},
		{WireLux, `{"usage":{"input_tokens":1,"output_tokens":2,"cache_read_input_tokens":3,"cache_write_input_tokens":4}}`, Usage{Input: 1, Output: 2, CachedInput: 3, CacheWrite: 4}, true},
		{WireLux, `{"usage":{"input_tokens":-1,"output_tokens":-2}}`, Usage{}, true},
		{WireOpenAI, `{"choices":[]}`, Usage{}, false},
		{WireOpenAI, `not json`, Usage{}, false},
		{WireAnthropic, `{"usage":{"prompt_tokens":5}}`, Usage{}, false},
		{"", `{"usage":{"input_tokens":5}}`, Usage{}, false},
	}
	for _, c := range cases {
		got, ok := UsageOf(c.w, []byte(c.body))
		if ok != c.ok || counts(got) != c.want {
			t.Errorf("%s %s: %+v %v, want %+v %v", c.w, c.body, got, ok, c.want, c.ok)
		}
	}
}

// TestUsageIsTheLastValue feeds an SSE stream in awkward chunks and
// reads the last value of each member, with a final frame the stream
// did not terminate.
func TestUsageIsTheLastValue(t *testing.T) {
	s := NewUsageScanner(WireOpenAI, FramingSSE)
	stream := "data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1}}\r\n\r\n: comment\n\ndata: {\"usage\":\ndata: {\"completion_tokens\":4}}\n\ndata: [DONE]\n\ndata: {\"usage\":{\"completion_tokens\":9}}"
	for i := 0; i < len(stream); i += 7 {
		end := min(i+7, len(stream))
		if n, err := s.Write([]byte(stream[i:end])); err != nil || n != end-i {
			t.Fatal(n, err)
		}
	}
	s.Close()
	s.Close() // idempotent
	got, ok := s.Usage()
	if !ok || counts(got) != (Usage{Input: 10, Output: 9}) {
		t.Errorf("%+v %v", got, ok)
	}
	empty := NewUsageScanner(WireAnthropic, FramingSSE)
	_, _ = empty.Write([]byte("event: ping\ndata: {}\n\n"))
	empty.Close()
	if _, ok := empty.Usage(); ok {
		t.Error("a stream without usage reported some")
	}
	if end, size := frameEnd([]byte("a\r\n\r\nb\n\n")); end != 1 || size != 4 {
		t.Errorf("frameEnd crlf: %d %d", end, size)
	}
	if end, size := frameEnd([]byte("a\n\nb\r\n\r\n")); end != 1 || size != 2 {
		t.Errorf("frameEnd lf: %d %d", end, size)
	}
	// The anthropic stream: input on message_start, output on
	// message_delta, the cache read kept.
	a := NewUsageScanner(WireAnthropic, FramingSSE)
	_, _ = a.Write(fixture(t, "fixtures/anthropic-messages.stream.sse"))
	a.Close()
	if got, ok := a.Usage(); !ok || counts(got) != (Usage{Input: 11, Output: 6, CachedInput: 2}) {
		t.Errorf("anthropic stream %+v %v", got, ok)
	}
	// A later chunk's usage over an earlier one's, member by member.
	o := NewUsageScanner(WireOpenAI, FramingSSE)
	_, _ = o.Write([]byte("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":1,\"prompt_tokens_details\":{\"cached_tokens\":50}}}\n\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":7}}\n\ndata: [DONE]\n\n"))
	if got, _ := o.Usage(); counts(got) != (Usage{Input: 50, Output: 7, CachedInput: 50}) {
		t.Errorf("openai last value %+v", got)
	}
}

// TestJSONScanner reads a Google array element by element across chunk
// boundaries, strings with brackets and escapes included, one object
// that is not an array, and a cut element that is not read.
func TestJSONScanner(t *testing.T) {
	s := NewUsageScanner(WireGoogle, FramingJSON)
	array := "  [ {\"text\":\"a [ } \\\" ] {\",\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":1}}\n, {\"nested\":[{\"x\":[1,2]}],\"usageMetadata\":{\"promptTokenCount\":3,\"candidatesTokenCount\":5}} , {\"usageMetadata\":{\"cachedContentTokenCount\":2}}]"
	for i := 0; i < len(array); i += 5 {
		end := min(i+5, len(array))
		_, _ = s.Write([]byte(array[i:end]))
	}
	s.Close()
	got, ok := s.Usage()
	if !ok || counts(got) != (Usage{Input: 1, Output: 5, CachedInput: 2}) {
		t.Errorf("%+v %v", got, ok)
	}
	whole := NewUsageScanner(WireGoogle, FramingJSON)
	_, _ = whole.Write(fixture(t, "fixtures/google.stream.json"))
	if got, ok := whole.Usage(); !ok || counts(got) != (Usage{Input: 4, Output: 2, CachedInput: 1}) {
		t.Errorf("the fixture array: %+v %v", got, ok)
	}
	one := NewUsageScanner(WireGoogle, FramingJSON)
	_, _ = one.Write(fixture(t, "fixtures/google.response.json"))
	if got, ok := one.Usage(); !ok || counts(got) != (Usage{Input: 6, Output: 2, CachedInput: 3}) {
		t.Errorf("one object: %+v %v", got, ok)
	}
	cut := NewUsageScanner(WireGoogle, FramingJSON)
	_, _ = cut.Write([]byte(`[{"usageMetadata":{"promptTokenCount":3}},{"usageMetadata":{"promptTokenCount":9}`))
	cut.Close()
	if got, _ := cut.Usage(); got.Input != 3 {
		t.Errorf("a cut element was read: %+v", got)
	}
	none := NewUsageScanner(WireGoogle, FramingJSON)
	_, _ = none.Write([]byte(`  "just a string"`))
	if _, ok := none.Usage(); ok {
		t.Error("a scalar body reported usage")
	}
}

// TestUsageFromIR merges IR usage member by member: a later event's
// nonzero member replaces an earlier one, a zero never erases a value
// already reported, and a usage of zeros alone is no report.
func TestUsageFromIR(t *testing.T) {
	var p parts
	p.fromIR(nil)
	if _, ok := p.usage(); ok {
		t.Error("nil usage reported something")
	}
	p.fromIR(&ir.Usage{InputTokens: 10, CacheReadInputTokens: i64(2)})
	p.fromIR(&ir.Usage{OutputTokens: 5})
	p.fromIR(&ir.Usage{OutputTokens: 7, CacheWriteInputTokens: i64(1), ReasoningTokens: 3})
	got, ok := p.usage()
	if !ok || counts(got) != (Usage{Input: 10, Output: 7, CachedInput: 2, CacheWrite: 1, Reasoning: 3}) {
		t.Errorf("%+v %v", got, ok)
	}
	var zero parts
	zero.fromIR(&ir.Usage{CacheReadInputTokens: i64(0)})
	if got, ok := zero.usage(); ok || got != (Usage{}) {
		t.Errorf("a usage of zeros alone was taken for a report: %+v %v", got, ok)
	}
}

func FuzzUsageScanner(f *testing.F) {
	f.Add(uint8(0), uint8(0), []byte("data: {\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":1}}\n\ndata: {\"usage\":{\"completion_tokens\":4}}\n\n"))
	f.Add(uint8(2), uint8(1), []byte(`[{"usageMetadata":{"promptTokenCount":3}},{"usageMetadata":{"candidatesTokenCount":9}}]`))
	f.Add(uint8(1), uint8(0), []byte("event: message_start\ndata: {\"message\":{\"usage\":{\"input_tokens\":4}}}\n\n"))
	f.Add(uint8(3), uint8(1), []byte(`"a \" ] } string"`))
	wires := []Wire{WireOpenAI, WireAnthropic, WireGoogle, WireLux}
	f.Fuzz(func(t *testing.T, wire, framing uint8, stream []byte) {
		w, fr := wires[int(wire)%4], Framing(int(framing)%2)
		whole := NewUsageScanner(w, fr)
		_, _ = whole.Write(stream)
		whole.Close()
		want, wantOK := whole.Usage()
		chunked := NewUsageScanner(w, fr)
		for i := 0; i < len(stream); i += 3 {
			_, _ = chunked.Write(stream[i:min(i+3, len(stream))])
		}
		chunked.Close()
		if got, ok := chunked.Usage(); got != want || ok != wantOK {
			t.Fatalf("chunking changed the answer: %+v %v, whole %+v %v", got, ok, want, wantOK)
		}
		// One SSE frame's data reads as UsageOf reads the same bytes.
		if fr == FramingSSE && bytes.Count(stream, []byte("\n\n")) == 0 && bytes.Count(stream, []byte("\r\n\r\n")) == 0 {
			if got, ok := UsageOf(w, frameData(stream)); got != want || ok != wantOK {
				t.Fatalf("one frame: %+v %v, UsageOf %+v %v", want, wantOK, got, ok)
			}
		}
		if want.Input < 0 || want.Output < 0 || want.CachedInput < 0 || want.CacheWrite < 0 || want.Reasoning < 0 {
			t.Fatalf("a negative member: %+v", want)
		}
	})
}

// TestUsageCountsOpenRouterCacheWrites: OpenRouter counts the tokens a
// request wrote to the provider's cache in prompt_tokens and names them
// in cache_write_tokens; they are metered as cache writes, not as fresh
// input, on a buffered body and on a stream alike.
func TestUsageCountsOpenRouterCacheWrites(t *testing.T) {
	body := `{"usage":{"prompt_tokens":26799,"completion_tokens":8,"prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":26797}}}`
	want := Usage{Input: 2, Output: 8, CacheWrite: 26797}
	if got, ok := UsageOf(WireOpenAI, []byte(body)); !ok || counts(got) != want {
		t.Fatalf("UsageOf = %+v %v, want %+v", got, ok, want)
	}
	s := NewUsageScanner(WireOpenAI, FramingSSE)
	if _, err := s.Write([]byte("data: " + body + "\n\ndata: [DONE]\n\n")); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Usage(); !ok || counts(got) != want {
		t.Fatalf("scanner = %+v %v, want %+v", got, ok, want)
	}
}

// delivery is one answer in one dialect, whole and streamed, that delivers
// 4000 bytes of text, thinking, refusal and tool arguments and reports no
// usage.
type delivery struct {
	name   string
	wire   Wire
	from   ir.Dialect // "" when no codec reads it
	body   string
	stream string // SSE, or a JSON array for Google
}

func deliveries() []delivery {
	a, args := strings.Repeat("a", 1000), `{"q":"`+strings.Repeat("b", 992)+`"}` // 1000 bytes with its braces
	esc := func(s string) string { return strconv.Quote(s) }
	return []delivery{
		{"openai-chat", WireOpenAI, ir.DialectOpenAIChat,
			`{"id":"c","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"` + a + a + `","reasoning_content":"` + a + `","reasoning":"` + a + `","tool_calls":[{"id":"t","type":"function","function":{"name":"f","arguments":` + esc(args) + `}}]},"finish_reason":"tool_calls"}]}`,
			`data: {"id":"c","model":"m","choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"` + a + `"}}]}` + "\n\n" +
				`data: {"id":"c","choices":[{"index":0,"delta":{"content":"` + a + a + `"}}]}` + "\n\n" +
				`data: {"id":"c","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"t","type":"function","function":{"name":"f","arguments":` + esc(args) + `}}]}}]}` + "\n\n" +
				`data: {"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}` + "\n\ndata: [DONE]\n\n"},
		{"openai-responses", WireOpenAI, ir.DialectOpenAIResponses,
			`{"id":"resp_1","model":"m","status":"completed","output":[{"type":"reasoning","summary":[{"type":"summary_text","text":"` + a + `"}]},{"type":"message","content":[{"type":"output_text","text":"` + a + a + `"}]},{"type":"function_call","call_id":"t","name":"f","arguments":` + esc(args) + `}]}`,
			`data: {"type":"response.created","response":{"id":"resp_1","model":"m"}}` + "\n\n" +
				`data: {"type":"response.output_item.added","item":{"type":"reasoning"}}` + "\n\n" +
				`data: {"type":"response.reasoning_summary_text.delta","delta":"` + a + `"}` + "\n\n" +
				`data: {"type":"response.output_item.done","item":{"type":"reasoning"}}` + "\n\n" +
				`data: {"type":"response.output_item.added","item":{"type":"message"}}` + "\n\n" +
				`data: {"type":"response.output_text.delta","delta":"` + a + a + `"}` + "\n\n" +
				`data: {"type":"response.output_text.done","text":"` + a + a + `"}` + "\n\n" +
				`data: {"type":"response.output_item.done","item":{"type":"message","content":[{"type":"output_text","text":"` + a + a + `"}]}}` + "\n\n" +
				`data: {"type":"response.output_item.added","item":{"type":"function_call","call_id":"t","name":"f"}}` + "\n\n" +
				`data: {"type":"response.function_call_arguments.delta","delta":` + esc(args) + `}` + "\n\n" +
				`data: {"type":"response.output_item.done","item":{"type":"function_call","call_id":"t","name":"f","arguments":` + esc(args) + `}}` + "\n\n" +
				`data: {"type":"response.completed","response":{"id":"resp_1","status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"` + a + a + `"}]}]}}` + "\n\n"},
		{"anthropic", WireAnthropic, ir.DialectAnthropicMessages,
			`{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[{"type":"thinking","thinking":"` + a + `","signature":"sig"},{"type":"text","text":"` + a + a + `"},{"type":"tool_use","id":"t","name":"f","input":` + args + `}],"stop_reason":"tool_use"}`,
			`data: {"type":"message_start","message":{"id":"msg_1","model":"m","content":[]}}` + "\n\n" +
				`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}` + "\n\n" +
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"` + a + `"}}` + "\n\n" +
				`data: {"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig"}}` + "\n\n" +
				`data: {"type":"content_block_stop","index":0}` + "\n\n" +
				`data: {"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}` + "\n\n" +
				`data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"` + a + a + `"}}` + "\n\n" +
				`data: {"type":"content_block_stop","index":1}` + "\n\n" +
				`data: {"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"t","name":"f","input":{}}}` + "\n\n" +
				`data: {"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":` + esc(args) + `}}` + "\n\n" +
				`data: {"type":"content_block_stop","index":2}` + "\n\n" +
				`data: {"type":"message_delta","delta":{"stop_reason":"tool_use"}}` + "\n\n" +
				`data: {"type":"message_stop"}` + "\n\n"},
		{"lux", WireLux, ir.DialectLux,
			`{"id":"l","model":"m","blocks":[{"type":"thinking","text":"` + a + `","signature":"sig"},{"type":"text","text":"` + a + a + `"},{"type":"tool_use","tool_use":{"id":"t","name":"f","args":` + args + `}}],"stop_reason":"tool_use"}`,
			`event: message_start` + "\n" + `data: {"type":"message_start","id":"l","model":"m","index":0}` + "\n\n" +
				`event: block_start` + "\n" + `data: {"type":"block_start","index":0,"block":{"type":"thinking"}}` + "\n\n" +
				`event: thinking_delta` + "\n" + `data: {"type":"thinking_delta","index":0,"delta":"` + a + `"}` + "\n\n" +
				`event: signature_delta` + "\n" + `data: {"type":"signature_delta","index":0,"delta":"sig"}` + "\n\n" +
				`event: block_stop` + "\n" + `data: {"type":"block_stop","index":0}` + "\n\n" +
				`event: block_start` + "\n" + `data: {"type":"block_start","index":1,"block":{"type":"text"}}` + "\n\n" +
				`event: text_delta` + "\n" + `data: {"type":"text_delta","index":1,"delta":"` + a + a + `"}` + "\n\n" +
				`event: block_stop` + "\n" + `data: {"type":"block_stop","index":1}` + "\n\n" +
				`event: block_start` + "\n" + `data: {"type":"block_start","index":2,"block":{"type":"tool_use","tool_use":{"id":"t","name":"f"}}}` + "\n\n" +
				`event: args_delta` + "\n" + `data: {"type":"args_delta","index":2,"delta":` + esc(args) + `}` + "\n\n" +
				`event: block_stop` + "\n" + `data: {"type":"block_stop","index":2}` + "\n\n" +
				`event: message_delta` + "\n" + `data: {"type":"message_delta","index":0,"stop_reason":"tool_use"}` + "\n\n" +
				`event: message_stop` + "\n" + `data: {"type":"message_stop","index":0}` + "\n\n"},
		{"google", WireGoogle, "",
			`{"candidates":[{"content":{"parts":[{"text":"` + a + `","thought":true},{"text":"` + a + a + `"},{"functionCall":{"name":"f","args":` + args + `}}]}}]}`,
			`[{"candidates":[{"content":{"parts":[{"text":"` + a + `","thought":true},{"text":"` + a + `"}]}}]},{"candidates":[{"content":{"parts":[{"text":"` + a + `"},{"functionCall":{"name":"f","args":` + args + `}}]}}]}]`},
	}
}

// TestOutputEstimateIsTheSameHoweverAnAnswerIsRead: an answer that reports
// no usage is not taken for a free one, and what it delivered is counted the
// same whole and streamed, passed through and translated.
func TestOutputEstimateIsTheSameHoweverAnAnswerIsRead(t *testing.T) {
	want := Usage{OutputEstimate: 1000}
	for _, d := range deliveries() {
		t.Run(d.name, func(t *testing.T) {
			if got, ok := UsageOf(d.wire, []byte(d.body)); ok || got != want {
				t.Errorf("UsageOf = %+v %v", got, ok)
			}
			framing := FramingSSE
			if d.wire == WireGoogle {
				framing = FramingJSON
			}
			s := NewUsageScanner(d.wire, framing)
			_, _ = s.Write([]byte(d.stream))
			s.Close()
			if got, ok := s.Usage(); ok || got != want {
				t.Errorf("scanner = %+v %v", got, ok)
			}
			if d.from == "" {
				return
			}
			b, err := Open(ir.DialectLux, d.from, Options{})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, got, err := b.Response([]byte(d.body), ResponseOptions{}); err != nil || got != want {
				t.Errorf("Response = %+v %v", got, err)
			}
			if got, err := b.StreamResponse(io.Discard, []byte(d.body), StreamOptions{}); err != nil || got != want {
				t.Errorf("StreamResponse = %+v %v", got, err)
			}
			if got, err := b.Stream(io.Discard, strings.NewReader(d.stream), StreamOptions{}); err != nil || got != want {
				t.Errorf("Stream = %+v %v", got, err)
			}
		})
	}
}

// lastWriter takes n writes and then fails, as a caller does that goes away.
type lastWriter struct{ n int }

func (w *lastWriter) Write(p []byte) (int, error) {
	if w.n--; w.n < 0 {
		return 0, errors.New("the caller is gone")
	}
	return len(p), nil
}

// TestCutStreamSaysWhatWasDelivered: a stream that ends before its usage
// leaves the count of what the caller received, whichever side ended it, and
// a first output count sent before the text does not hide it.
func TestCutStreamSaysWhatWasDelivered(t *testing.T) {
	text := strings.Repeat("a", 4000)
	chat := `data: {"id":"c","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":"` + text + `"}}]}` + "\n\n"
	b, err := Open(ir.DialectLux, ir.DialectOpenAIChat, Options{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := b.Stream(&lastWriter{n: 6}, strings.NewReader(chat+chat), StreamOptions{}) // two writes each for message_start, block_start and the first text_delta
	var e *Error
	if !errors.As(err, &e) || e.Code != WriteFailed || got != (Usage{OutputEstimate: 1000}) {
		t.Errorf("the caller left: %+v %v", got, err)
	}
	cut := io.MultiReader(strings.NewReader(chat), iotest.ErrReader(errors.New("reset")))
	got, err = b.Stream(io.Discard, cut, StreamOptions{})
	if !errors.As(err, &e) || e.Code != StreamFailed || got != (Usage{OutputEstimate: 1000}) {
		t.Errorf("the upstream broke off: %+v %v", got, err)
	}

	s := NewUsageScanner(WireAnthropic, FramingSSE)
	_, _ = s.Write([]byte(`data: {"type":"message_start","message":{"usage":{"input_tokens":25,"output_tokens":1}}}` + "\n\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"` + text + `"}}` + "\n\n"))
	s.Close()
	if got, ok := s.Usage(); !ok || got != (Usage{Input: 25, Output: 1, Reported: true, OutputEstimate: 1000}) {
		t.Errorf("anthropic cut after its text: %+v %v", got, ok)
	}
}

// TestUsageSurvivesMembersOfAnotherShape: a member the output is read from
// may hold something else in a body this package does not know, which costs
// neither the usage nor the count of the output beside it.
func TestUsageSurvivesMembersOfAnotherShape(t *testing.T) {
	for _, body := range []string{
		`{"usage":{"prompt_tokens":3},"output":"text","choices":{"a":1},"type":7,"delta":[1,2],"candidates":null,"blocks":5}`,
		`{"usage":{"prompt_tokens":3},"choices":[{"message":{"content":[{"type":"text","text":12}],"tool_calls":"x"}}]}`,
		`{"usage":{"prompt_tokens":3},"type":"response.audio.delta","delta":"` + strings.Repeat("A", 64) + `"}`,
	} {
		if got, ok := UsageOf(WireOpenAI, []byte(body)); !ok || got != (Usage{Input: 3, Reported: true}) {
			t.Errorf("%s: %+v %v", body, got, ok)
		}
	}
	// Escapes are counted as the text they stand for, and invalid UTF-8 is
	// still text.
	for text, want := range map[string]int64{`\u4e2d\u6587\n\t`: 2, "ab\xffcdefg\\n": 2, `[{"text":"12345678"},{"text":"12345678"}]`: 4} {
		content := `"` + text + `"`
		if text[0] == '[' {
			content = text
		}
		if got, _ := UsageOf(WireOpenAI, []byte(`{"choices":[{"message":{"content":`+content+`}}]}`)); got.OutputEstimate != want {
			t.Errorf("%q: estimate %d, want %d", text, got.OutputEstimate, want)
		}
	}
}
