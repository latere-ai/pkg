// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package bridge

import (
	"errors"
	"testing"

	"latere.ai/x/pkg/llmdialect"
	"latere.ai/x/pkg/llmdialect/ir"
)

// TestCountTokensFor counts a body by its own dialect, always estimated:
// DecodeRequest for a body the dialect's frontend refuses, a body of the
// wire's other dialect included, and Unsupported for a dialect with none.
func TestCountTokensFor(t *testing.T) {
	bodies := map[ir.Dialect][]byte{
		ir.DialectOpenAIResponses: []byte(`{"model":"m","input":"hello there"}`),
	}
	for _, d := range []ir.Dialect{ir.DialectOpenAIChat, ir.DialectAnthropicMessages, ir.DialectLux} {
		bodies[d] = fixture(t, "fixtures/"+string(d)+".request.json")
	}
	var e *Error
	for d, body := range bodies {
		if n, estimated, err := CountTokensFor(d, body); err != nil || !estimated || n <= 0 {
			t.Errorf("%s: %d %v %v", d, n, estimated, err)
		}
		if _, _, err := CountTokensFor(d, []byte(`{"model":"gpt"}`)); !errors.As(err, &e) || e.Code != DecodeRequest || e.Scope == llmdialect.ScopeNone {
			t.Errorf("%s undecodable: %v", d, err)
		}
	}
	if _, _, err := CountTokensFor(ir.DialectOpenAIChat, bodies[ir.DialectOpenAIResponses]); !errors.As(err, &e) || e.Code != DecodeRequest {
		t.Errorf("the Chat codec read a Responses body: %v", err)
	}
	// A longer prompt estimates more.
	short, _, _ := CountTokensFor(ir.DialectAnthropicMessages, []byte(`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`))
	long, _, _ := CountTokensFor(ir.DialectAnthropicMessages, []byte(`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"hello there, this is a much longer prompt with many more words in it"}]}`))
	if long <= short {
		t.Errorf("estimates %d and %d are not ordered by length", short, long)
	}
	for _, d := range []ir.Dialect{"nope", ""} {
		if _, estimated, err := CountTokensFor(d, []byte(`{}`)); !errors.As(err, &e) || e.Code != Unsupported || estimated {
			t.Errorf("%q: %v", d, err)
		}
	}
}

func FuzzCountTokensFor(f *testing.F) {
	f.Add("anthropic-messages", []byte(`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}`))
	f.Add("openai-chat", []byte(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`))
	f.Add("lux", []byte(`{"model":"m","messages":[{"role":"user","blocks":[{"type":"text","text":"hi"}]}]}`))
	f.Add("nope", []byte(`{}`))
	f.Fuzz(func(t *testing.T, dialect string, body []byte) {
		n, estimated, err := CountTokensFor(ir.Dialect(dialect), body)
		if err != nil {
			checkError(t, err)
			if n != 0 || estimated {
				t.Fatalf("a count beside an error: %d %v", n, estimated)
			}
			return
		}
		if n < 0 || !estimated {
			t.Fatalf("a success with %d %v", n, estimated)
		}
	})
}
