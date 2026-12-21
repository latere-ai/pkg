// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package bridge

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"strings"

	"latere.ai/x/pkg/llmdialect/internal/wirejson"
	"latere.ai/x/pkg/llmdialect/ir"
)

// lenient is a member that is read when it has the shape T and is the zero
// value when it has another: a dialect may use the same name for something
// else, and a member that does not fit must not cost the frame its usage.
type lenient[T any] struct{ v T }

func (l *lenient[T]) UnmarshalJSON(b []byte) error {
	var v T
	if err := json.Unmarshal(b, &v, wirejson.In); err != nil {
		return nil // another shape, which holds nothing to read
	}
	l.v = v
	return nil
}

// textLen is the length in bytes of a JSON string's text, and zero for any
// other value. The text is measured and not kept.
type textLen int64

func (n *textLen) UnmarshalJSON(b []byte) error {
	*n = 0
	if len(b) < 2 || b[0] != '"' {
		return nil
	}
	if bytes.IndexByte(b, '\\') < 0 {
		*n = textLen(len(b) - 2)
		return nil
	}
	// The error is invalid UTF-8, which model output may hold and which is
	// still text that was delivered.
	text, _ := jsontext.AppendUnquote(nil, b)
	*n = textLen(len(text))
	return nil
}

// valueLen is the length in bytes of a JSON value as written, and zero for
// null.
type valueLen int64

func (n *valueLen) UnmarshalJSON(b []byte) error {
	*n = 0
	if string(b) != "null" {
		*n = valueLen(len(b))
	}
	return nil
}

// partText is the output one content part, block or item holds, under every
// name the dialects give it.
type partText struct {
	Text        textLen  `json:"text"`         // every dialect's text, and Lux's thinking
	Thinking    textLen  `json:"thinking"`     // anthropic
	PartialJSON textLen  `json:"partial_json"` // an anthropic input_json_delta
	Input       valueLen `json:"input"`        // an anthropic tool call, or a custom tool call of the Responses API
	Refusal     textLen  `json:"refusal"`      // openai
	Arguments   textLen  `json:"arguments"`    // a Responses API function_call
	ToolUse     struct {
		Args valueLen `json:"args"`
	} `json:"tool_use"` // lux
	FunctionCall struct {
		Args valueLen `json:"args"`
	} `json:"functionCall"` // google
}

func (p *partText) len() int64 {
	return int64(p.Text) + int64(p.Thinking) + int64(p.PartialJSON) + int64(p.Input) +
		int64(p.Refusal) + int64(p.Arguments) + int64(p.ToolUse.Args) + int64(p.FunctionCall.Args)
}

// contentText is a content member: one string, one part, or a list of parts.
type contentText int64

func (n *contentText) UnmarshalJSON(b []byte) error {
	*n = 0
	if len(b) == 0 {
		return nil
	}
	switch b[0] {
	case '"':
		var s textLen
		_ = s.UnmarshalJSON(b) // never fails
		*n = contentText(s)
	case '{':
		var p lenient[partText]
		_ = p.UnmarshalJSON(b) // never fails
		*n = contentText(p.v.len())
	case '[':
		var ps lenient[[]partText]
		_ = ps.UnmarshalJSON(b) // never fails
		for i := range ps.v {
			*n += contentText(ps.v[i].len())
		}
	}
	return nil
}

// chatMessage is a Chat Completions message or delta. A provider that sends
// reasoning under both of its names sends the same text twice.
type chatMessage struct {
	Content          contentText `json:"content"`
	Refusal          textLen     `json:"refusal"`
	ReasoningContent textLen     `json:"reasoning_content"`
	Reasoning        textLen     `json:"reasoning"`
	ToolCalls        []struct {
		Function struct {
			Arguments textLen `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

func (m *chatMessage) len() int64 {
	n := int64(m.Content) + int64(m.Refusal) + int64(max(m.ReasoningContent, m.Reasoning))
	for _, t := range m.ToolCalls {
		n += int64(t.Function.Arguments)
	}
	return n
}

// wireOutput is where the output itself sits in a whole body or in one frame
// of a stream, for every dialect. A frame that repeats what earlier frames
// delivered, such as response.completed, holds it under names not read here.
type wireOutput struct {
	Type    lenient[string] `json:"type"`
	Delta   contentText     `json:"delta"`   // Responses, Lux and Anthropic streams
	Content contentText     `json:"content"` // an Anthropic body
	Blocks  contentText     `json:"blocks"`  // a Lux body
	Choices lenient[[]struct {
		Message chatMessage `json:"message"`
		Delta   chatMessage `json:"delta"`
	}] `json:"choices"` // Chat Completions
	Output lenient[[]struct {
		partText
		Content contentText `json:"content"`
		Summary contentText `json:"summary"`
	}] `json:"output"` // a Responses API body
	Candidates lenient[[]struct {
		Content struct {
			Parts contentText `json:"parts"`
		} `json:"content"`
	}] `json:"candidates"` // Google
}

// len is the bytes of text, thinking, refusal and tool arguments the body or
// frame delivers in the wire w.
func (o *wireOutput) len(w Wire) int64 {
	var n int64
	switch w {
	case WireOpenAI:
		if !strings.Contains(o.Type.v, "audio") {
			n = int64(o.Delta)
		}
		for i := range o.Choices.v {
			n += o.Choices.v[i].Message.len() + o.Choices.v[i].Delta.len()
		}
		for i := range o.Output.v {
			n += o.Output.v[i].len() + int64(o.Output.v[i].Content) + int64(o.Output.v[i].Summary)
		}
	case WireAnthropic:
		n = int64(o.Delta) + int64(o.Content)
	case WireGoogle:
		for i := range o.Candidates.v {
			n += int64(o.Candidates.v[i].Content.Parts)
		}
	case WireLux:
		if o.Type.v != string(ir.EventSignatureDelta) {
			n = int64(o.Delta)
		}
		n += int64(o.Blocks)
	}
	return n
}

// eventLen is the bytes of output one IR event delivers.
func eventLen(ev ir.Event) int64 {
	switch ev.Type {
	case ir.EventTextDelta, ir.EventThinkingDelta, ir.EventArgsDelta:
		return int64(len(ev.Delta))
	case ir.EventMessageStart, ir.EventBlockStart, ir.EventSignatureDelta, ir.EventBlockStop, ir.EventMessageDelta, ir.EventMessageStop:
	}
	return 0
}

// blocksLen is the bytes of output a whole response's blocks deliver.
func blocksLen(blocks []ir.Block) int64 {
	var n int64
	for _, b := range blocks {
		n += int64(len(b.Text))
		if b.ToolUse != nil {
			n += int64(len(b.ToolUse.Args))
		}
	}
	return n
}
