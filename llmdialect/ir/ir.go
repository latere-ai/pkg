// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// Package ir defines the neutral intermediate representation that all
// llmdialect frontends and backends translate through. The IR is a
// superset of the OpenAI (Chat Completions, Responses) and Anthropic
// (Messages) wire dialects: every codec decodes its dialect into these
// types and encodes them back out, so translation is hub-and-spoke and
// never pairwise.
//
// Fields a target dialect cannot represent are recorded in the request
// Loss report rather than silently dropped; consumers surface the
// report (Lux emits it as a Lux-Loss header and OTEL
// counters).
package ir

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"io"
	"slices"
	"strconv"

	"latere.ai/x/sdk-go/llm/wire"
)

// Dialect names an LLM inference wire dialect. Every codec package
// exports its own DialectName typed as this.
//
// Dialect and the IR's other closed vocabularies below (Role, BlockType,
// ToolChoiceMode, Effort, LogProb, StopReason, EventType) are the public Lux
// dialect's types in latere.ai/x/sdk-go/llm/wire, so the gateway's codec
// and the SDK's client read and write one definition and cannot drift. That
// package imports the standard library alone and sends nothing. The IR
// declares its own constants of them, so it may name a value the dialect's
// public constants do not list.
type Dialect = wire.Dialect

// Dialects.
const (
	DialectAnthropicMessages Dialect = "anthropic-messages"
	DialectOpenAIChat        Dialect = "openai-chat"
	DialectOpenAIResponses   Dialect = "openai-responses"
	DialectLux               Dialect = "lux"
)

// Role is a conversation turn author. The IR keeps the Anthropic
// two-role model; system content lives on Request.System and
// tool results are blocks inside a user message.
type Role = wire.Role

// Roles.
const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
)

// BlockType discriminates Block variants.
type BlockType = wire.BlockType

// Block types.
const (
	BlockText             BlockType = "text"
	BlockImage            BlockType = "image"
	BlockToolUse          BlockType = "tool_use"
	BlockToolResult       BlockType = "tool_result"
	BlockThinking         BlockType = "thinking"
	BlockRedactedThinking BlockType = "redacted_thinking"
	BlockOpaque           BlockType = "opaque"
)

// Block is one typed content unit inside a message (or the system
// prompt). Exactly the fields for its Type are set.
type Block struct {
	Type BlockType

	// Text carries BlockText and BlockThinking content.
	Text string

	Image      *Image
	ToolUse    *ToolUse
	ToolResult *ToolResult

	// Signature is the provider-issued replay token on a thinking
	// block. Synthesized thinking blocks have none; codecs must never
	// fabricate one.
	Signature string

	// Redacted is the opaque payload of a redacted_thinking block.
	Redacted string

	// Opaque is the payload of a BlockOpaque block.
	Opaque *Opaque

	// CacheHint marks a prompt-cache breakpoint after this block
	// (Anthropic cache_control). Backends without explicit caching
	// drop it into the loss report.
	CacheHint bool
}

// Opaque is a provider item carried verbatim: a unit of a conversation
// that one dialect defines and the IR has no member for, such as an
// OpenAI Responses reasoning item with its encrypted_content. It exists
// so a caller that stores the IR can replay the item on a later request
// to the same dialect: a reasoning model served over Responses keeps its
// reasoning across turns only when its earlier reasoning items come
// back in the input.
//
// The item is meaningful only to Dialect. A backend of that dialect
// re-emits Raw unchanged at the block's position; a backend of any other
// dialect drops the block and records LossOpaque. The lux codecs carry
// the block unchanged in both directions, because the lux dialect is
// the IR on the wire. A frontend of Dialect writes an item of a kind it
// knows back to its caller as the item it was and decodes the one its
// caller sends back, so the item also survives a caller of that
// dialect; the other frontends drop the block from the responses and
// streams they encode. In a stream the block is a BlockStart whose
// header carries the whole payload, followed by its BlockStop.
type Opaque struct {
	// Dialect is the dialect that produced the item.
	Dialect Dialect

	// Kind is the item's type within that dialect, e.g. "reasoning".
	Kind string

	// Raw is the item's JSON. Codecs that produce an opaque block store
	// it in the form encoding/json writes a jsontext.Value: compact,
	// with <, > and & escaped. Raw then survives every later marshal,
	// the lux wire and a backend request body included, byte for byte.
	Raw jsontext.Value
}

// Image is image content, either inline base64 or by URL.
type Image struct {
	MediaType string // MIME type for inline data, e.g. image/png
	Data      string // base64 payload; empty when URL-sourced
	URL       string // https URL; empty when inline
}

// ToolUse is a model-issued tool invocation.
type ToolUse struct {
	ID   string
	Name string
	Args jsontext.Value // arguments object as JSON
}

// ToolResult is a caller-supplied result for a prior ToolUse.
type ToolResult struct {
	ToolUseID string
	Blocks    []Block // text and image blocks
	IsError   bool
}

// Message is one conversation turn.
type Message struct {
	Role   Role
	Blocks []Block
}

// Tool is a callable tool definition.
type Tool struct {
	Name        string
	Description string
	InputSchema jsontext.Value // JSON Schema object
}

// ServerTool is a tool the provider runs itself.
//
// It is deliberately not a [Tool]. A Tool is a capability the caller
// implements: the model asks for it, the caller executes it, and the answer
// comes back as a tool_result block. A ServerTool never leaves the provider —
// it runs mid-turn and its outcome is folded into the response — so a caller
// that walks Tools to build its dispatch table must not find web search in
// there.
//
// The fields are opaque on purpose. Server tools are versioned per provider
// and gain options faster than an IR can model them, so the type string and
// its sibling fields pass through unread. A dialect that has no server tools
// records [LossServerToolOf] rather than inventing one.
type ServerTool struct {
	// Type is the provider's versioned identifier for the tool, e.g.
	// "web_search_20250305". It is what selects the behavior.
	Type string

	// Name is what the model calls the tool by, e.g. "web_search".
	Name string

	// Config carries the fields that sit beside Type and Name in the same
	// object — max_uses, allowed_domains, and whatever a provider adds
	// next — as a JSON object. Nil when the tool takes no options.
	Config jsontext.Value
}

// WebSearch asks the provider to ground the answer in a web search it runs
// itself. It is a request-level switch rather than a [ServerTool] because
// that is how the OpenAI Chat Completions dialect expresses it: a sibling of
// tools, not an entry in it.
type WebSearch struct {
	// ContextSize is how much retrieved material the provider should feed
	// the model: "low", "medium" or "high". Empty leaves it to the
	// provider's default.
	ContextSize string

	// UserLocation biases results geographically. Provider-shaped and
	// passed through unread, since the dialects that accept it do not
	// agree on its fields.
	UserLocation jsontext.Value
}

// ToolChoiceMode says how the model may use tools.
type ToolChoiceMode = wire.ToolChoiceMode

// Tool choice modes.
const (
	ToolChoiceAuto ToolChoiceMode = "auto" // model decides
	ToolChoiceAny  ToolChoiceMode = "any"  // must call some tool
	ToolChoiceNone ToolChoiceMode = "none" // must not call tools
	ToolChoiceTool ToolChoiceMode = "tool" // must call Name
)

// ToolChoice constrains tool use for a request.
type ToolChoice struct {
	Mode            ToolChoiceMode
	Name            string // for ToolChoiceTool
	DisableParallel bool
}

// Effort is the OpenAI-style reasoning effort scale, the SDK's
// wire.ReasoningLevel under the name the providers' dialects use. It is an
// open enum: decoders pass unknown wire values through unchanged so a new
// upstream tier does not break translation.
type Effort = wire.ReasoningLevel

// Efforts.
const (
	EffortMinimal Effort = "minimal"
	EffortLow     Effort = "low"
	EffortMedium  Effort = "medium"
	EffortHigh    Effort = "high"
)

// Reasoning configures extended thinking. At most one of Effort
// (OpenAI style) or BudgetTokens (Anthropic style) is set by a
// decoder. With neither, reasoning is asked for and its strength is
// left to the model.
type Reasoning struct {
	Effort       Effort
	BudgetTokens int64
}

// The token budgets up to which AsEffort answers low and medium.
const (
	budgetForEffortLow    = 2048
	budgetForEffortMedium = 8192
)

// AsEffort is r on the effort scale, for a dialect that has no token
// budget. An effort is answered as it is, and "" when r names no
// strength, which the encoder leaves out. A budget is banded, and banded
// reports that the answer stands in for one: the encoder records
// LossThinkingBudget.
func (r Reasoning) AsEffort() (e Effort, banded bool) {
	switch {
	case r.Effort != "" || r.BudgetTokens <= 0:
		return r.Effort, false
	case r.BudgetTokens <= budgetForEffortLow:
		return EffortLow, true
	case r.BudgetTokens <= budgetForEffortMedium:
		return EffortMedium, true
	default:
		return EffortHigh, true
	}
}

// LogProb is a natural-log probability that survives JSON. A token the
// sampling policy masked scores math.Inf(-1) — it could not have been
// drawn at all — and JSON has no infinity, so any non-finite value
// encodes as null and null decodes back to math.Inf(-1). null is what
// "this token could not be drawn" means; a floor value is worse,
// because a consumer averages it. Its JSON methods are wire.LogProb's.
type LogProb = wire.LogProb

// TokenLogProb is one token and its log probability under the
// distribution it was drawn from: the post-policy distribution, after
// bias, penalties, temperature and top-k/top-p. That is the number a
// provider must report, because a raw softmax over the untruncated
// vocabulary describes a distribution nothing sampled from.
type TokenLogProb struct {
	Token string

	// Bytes is the UTF-8 encoding of Token. A byte-level vocabulary
	// splits many characters across several tokens, so a consumer that
	// joins bytes can reconstruct text that one joining strings cannot.
	// Nil when the dialect reports none (the Responses streaming shape
	// carries no bytes member).
	Bytes []byte

	LogProb LogProb

	// Top is the most likely alternatives at this position, most likely
	// first, as many as the request asked for. Entries in Top have no
	// Top of their own.
	Top []TokenLogProb
}

// ResponseSchema requests structured output conforming to Schema.
type ResponseSchema struct {
	Name        string
	Description string
	Schema      jsontext.Value
	Strict      bool
}

// Request is a dialect-neutral inference request.
type Request struct {
	Model         string
	System        []Block // text blocks only
	Messages      []Message
	Tools         []Tool
	ServerTools   []ServerTool
	ToolChoice    *ToolChoice
	MaxTokens     *int64
	Temperature   *float64
	TopP          *float64
	TopK          *int64
	StopSequences []string
	Stream        bool
	Reasoning     *Reasoning
	Schema        *ResponseSchema
	WebSearch     *WebSearch
	UserID        string // caller-supplied end-user identifier

	// CacheKey is the caller's prefix-cache key: requests that share it
	// share a cacheable prefix, so whoever sits in front of the engine
	// can keep them on the replica whose cache holds it. It is routing
	// information for that layer, not a member for the engine, and
	// backends do not emit it. Frontends fill it from the signal each
	// wire has: the Responses and Chat prompt_cache_key, the Chat
	// cache_salt extension, and for Messages the breakpoints its
	// cache_control blocks mark, hashed by PrefixCacheKeys. Empty when
	// the request carried none.
	CacheKey string

	// LogProbs asks for the log probability of every token the model
	// emits, and TopLogProbs for that many alternatives at each
	// position. TopLogProbs > 0 implies LogProbs: alternatives to a
	// number the caller did not ask for is not what any OpenAI client
	// means by it, so decoders set both.
	LogProbs    bool
	TopLogProbs int

	// ReasoningReplay asks for the model's reasoning in a form a later
	// request to the same dialect can replay. The Responses frontend
	// sets it from include reasoning.encrypted_content. The Responses
	// backend writes that include with store false, and each reasoning
	// item that comes back with its encrypted_content is kept as a
	// BlockOpaque, after the thinking block of its summary when it has
	// one. The Messages backend needs no ask, since its thinking blocks
	// carry their signatures. The Chat backend has no replayable
	// reasoning to return and records LossReasoningReplay.
	ReasoningReplay bool

	// Loss accumulates fields dropped or approximated during decode
	// and encode.
	Loss Loss
}

// LossField names one dropped or approximated field in a loss report.
// The static vocabulary is enumerated below; structurally dynamic
// entries (an unknown tool type, an unrecognized content block) are
// built with the Loss*Of constructors so their shape stays uniform.
type LossField string

// Static loss fields.
const (
	LossCacheControl      LossField = "cache_control"
	LossCacheSalt         LossField = "cache_salt"
	LossCitations         LossField = "citations"
	LossInclude           LossField = "include"
	LossLogProbs          LossField = "logprobs"
	LossOpaque            LossField = "opaque"
	LossReasoningEffort   LossField = "reasoning_effort"
	LossReasoningItems    LossField = "reasoning"
	LossReasoningReplay   LossField = "reasoning_replay"
	LossReasoningSummary  LossField = "reasoning.summary"
	LossStopSequences     LossField = "stop_sequences"
	LossTemperature       LossField = "temperature"
	LossTextVerbosity     LossField = "text.verbosity"
	LossThinking          LossField = "thinking"
	LossThinkingBudget    LossField = "thinking.budget_tokens"
	LossToolCacheControl  LossField = "tools.cache_control"
	LossToolResultImage   LossField = "tool_result.image"
	LossToolResultIsError LossField = "tool_result.is_error"
	LossToolStrict        LossField = "tools.strict"
	LossTopK              LossField = "top_k"
	LossTopLogProbs       LossField = "top_logprobs"
	LossTopP              LossField = "top_p"
	LossUserTruncated     LossField = "user.truncated"
	LossWebSearch         LossField = "web_search_options"
	LossWebSearchLocation LossField = "web_search_options.user_location"
)

// Dynamic loss-field constructors.

// LossRequestFieldOf marks an unrecognized top-level request field.
func LossRequestFieldOf(name string) LossField { return LossField(name) }

// LossToolTypeOf marks an unsupported tool type.
func LossToolTypeOf(t string) LossField { return LossField("tools." + t) }

// LossServerToolOf marks a provider-executed tool the target dialect has no
// way to express. The type is carried so a reader can tell which capability
// went missing, not merely that one did.
func LossServerToolOf(t string) LossField { return LossField("server_tools." + t) }

// LossContentTypeOf marks an unsupported content block/part type.
func LossContentTypeOf(t string) LossField { return LossField("content." + t) }

// LossSystemTypeOf marks an unsupported system block type.
func LossSystemTypeOf(t string) LossField { return LossField("system." + t) }

// LossInputTypeOf marks an unsupported Responses input item type.
func LossInputTypeOf(t string) LossField { return LossField("input." + t) }

// LossTextFormatOf marks an unsupported Responses text.format type.
func LossTextFormatOf(t string) LossField { return LossField("text.format." + t) }

// LossResponseFormatOf marks an unsupported response_format type.
func LossResponseFormatOf(t string) LossField { return LossField("response_format." + t) }

// PrefixCacheKeys derives the prefix-cache keys a request's breakpoints
// mark: one key per block whose CacheHint is set, in order, each the
// lowercase hex SHA-256 of the system blocks and message blocks up to
// and including that block. Nil when no block has a hint. The last key
// covers the longest marked prefix and is what a frontend puts in
// Request.CacheKey; the earlier ones cover the shorter prefixes a
// router can fall back to when no replica holds the longest. Two
// requests that share a marked prefix share its key whatever follows.
//
// The hash input is fixed so a key computed elsewhere matches. Each
// covered block contributes, in this order: its role ("system" for a
// system block, otherwise the message's role), its type, its text (a
// text or thinking block's), its signature, its redacted payload, then
// for an image its media type, data and URL, for a tool use its id,
// name and arguments, and for a tool result its tool_use_id, "1" or "0"
// for is_error, and its inner blocks each contributed the same way
// under the role "tool_result", and for an opaque block its dialect,
// kind and raw JSON. Every field is written as its byte
// length in decimal, a colon, the bytes and a comma, so no boundary is
// ambiguous. The model, tools and sampling parameters are not part of
// it: a router knows the model, and the prefix is what a cache holds.
func PrefixCacheKeys(system []Block, messages []Message) []string {
	h := sha256.New()
	var keys []string
	visit := func(role string, b Block) {
		hashBlock(h, role, b)
		if b.CacheHint {
			keys = append(keys, hex.EncodeToString(h.Sum(nil)))
		}
	}
	for _, b := range system {
		visit("system", b)
	}
	for _, m := range messages {
		for _, b := range m.Blocks {
			visit(string(m.Role), b)
		}
	}
	return keys
}

func hashBlock(w io.Writer, role string, b Block) {
	hashField(w, role)
	hashField(w, string(b.Type))
	hashField(w, b.Text)
	hashField(w, b.Signature)
	hashField(w, b.Redacted)
	if b.Image != nil {
		hashField(w, b.Image.MediaType)
		hashField(w, b.Image.Data)
		hashField(w, b.Image.URL)
	}
	if b.ToolUse != nil {
		hashField(w, b.ToolUse.ID)
		hashField(w, b.ToolUse.Name)
		hashField(w, string(b.ToolUse.Args))
	}
	if b.ToolResult != nil {
		hashField(w, b.ToolResult.ToolUseID)
		if b.ToolResult.IsError {
			hashField(w, "1")
		} else {
			hashField(w, "0")
		}
		for _, inner := range b.ToolResult.Blocks {
			hashBlock(w, "tool_result", inner)
		}
	}
	if b.Opaque != nil {
		hashField(w, string(b.Opaque.Dialect))
		hashField(w, b.Opaque.Kind)
		hashField(w, string(b.Opaque.Raw))
	}
}

// hashField writes one field as a netstring: length, colon, bytes,
// comma. A hash.Hash never fails to write, so the errors are dropped.
func hashField(w io.Writer, s string) {
	_, _ = io.WriteString(w, strconv.Itoa(len(s)))
	_, _ = io.WriteString(w, ":")
	_, _ = io.WriteString(w, s)
	_, _ = io.WriteString(w, ",")
}

// Loss is an ordered, deduplicated list of lost fields.
type Loss struct {
	fields []LossField
}

// Add records a lost field once.
func (l *Loss) Add(field LossField) {
	if slices.Contains(l.fields, field) {
		return
	}
	l.fields = append(l.fields, field)
}

// Fields returns the recorded losses in insertion order.
func (l *Loss) Fields() []LossField { return l.fields }

// Strings returns the recorded losses as plain strings, for callers
// that serialize the report (headers, metrics).
func (l *Loss) Strings() []string {
	if len(l.fields) == 0 {
		return nil
	}
	out := make([]string, len(l.fields))
	for i, f := range l.fields {
		out[i] = string(f)
	}
	return out
}

// StopReason says why generation ended, in Anthropic vocabulary (the
// richer of the two); codecs map to dialect-native values.
type StopReason = wire.StopReason

// Stop reasons.
const (
	StopEndTurn      StopReason = "end_turn"
	StopToolUse      StopReason = "tool_use"
	StopMaxTokens    StopReason = "max_tokens"
	StopStopSequence StopReason = "stop_sequence"
	StopRefusal      StopReason = "refusal"
)

// Usage is token and cost accounting for one call.
type Usage struct {
	InputTokens  int64
	OutputTokens int64
	// CacheReadInputTokens and CacheWriteInputTokens are the input
	// tokens the provider served from and wrote to its prompt cache, or
	// nil when the backend reported no such figure. Nil means not
	// measured, never zero: an engine without per-request cache
	// accounting reports nothing, and a frontend that wrote 0 for it
	// would tell the caller a measurement was taken and found nothing
	// cached. A reported zero is carried as a zero, so a frontend writes
	// it. Backends set each from its own wire member and only when that
	// member is present.
	CacheReadInputTokens  *int64
	CacheWriteInputTokens *int64
	ReasoningTokens       int64
	// CostUSDMicro is the gateway-reported cost in millionths of a USD,
	// or nil when the gateway reported none. Nil means unknown, never
	// zero: zero is a legitimate cost (local and cached calls report
	// it), so a consumer that fails closed on an unknown cost must be
	// able to tell the two apart. Carried verbatim, including a
	// gateway's own unpriced sentinel; this layer computes no prices.
	CostUSDMicro *int64
}

// Response is a dialect-neutral non-streaming inference response.
type Response struct {
	ID           string
	Model        string
	Blocks       []Block
	StopReason   StopReason
	StopSequence string
	Usage        Usage

	// LogProbs is one entry per token of the response text, in
	// emission order, and empty unless Request.LogProbs asked for
	// them. It is flat rather than per block because the dialects that
	// carry it report one sequence per choice.
	LogProbs []TokenLogProb
}

// EventType discriminates streaming events.
type EventType = wire.EventType

// Event types. A well-formed stream is:
//
//	MessageStart (BlockStart (TextDelta|ArgsDelta|ThinkingDelta|SignatureDelta)* BlockStop)* MessageDelta MessageStop
const (
	EventMessageStart   EventType = "message_start"
	EventBlockStart     EventType = "block_start"
	EventTextDelta      EventType = "text_delta"
	EventArgsDelta      EventType = "args_delta"
	EventThinkingDelta  EventType = "thinking_delta"
	EventSignatureDelta EventType = "signature_delta"
	EventBlockStop      EventType = "block_stop"
	EventMessageDelta   EventType = "message_delta"
	EventMessageStop    EventType = "message_stop"
)

// EventEncoder writes one dialect-native SSE frame set per IR event.
// Frontend codecs return one from their NewEventEncoder constructor.
type EventEncoder interface {
	Encode(ev Event) error
}

// EventDecoder yields canonical IR events from a dialect-native SSE
// stream, returning io.EOF after the final event. Backend codecs
// return one from their NewEventDecoder constructor.
type EventDecoder interface {
	Next() (Event, error)
}

// Event is one canonical streaming event. Backends decode their native
// SSE into this sequence; frontends re-synthesize their native events
// from it, so the transform stays incremental.
type Event struct {
	Type EventType

	// MessageStart fields.
	ID    string
	Model string

	// Block-scoped fields (BlockStart..BlockStop). Index is the
	// zero-based output block ordinal. Block carries the header on
	// BlockStart (type, and tool id/name for tool_use).
	Index int
	Block *Block

	// Delta is the incremental payload for the delta event types.
	Delta string

	// LogProbs is the tokens Delta decodes from, on a TextDelta event
	// and only when the request asked. It is per event rather than per
	// message because both dialects that carry logprobs put them on the
	// same frame as the text, so a stream stays translatable one event
	// at a time. A delta can decode from several tokens, or from part
	// of one, so the count does not track the event count.
	LogProbs []TokenLogProb

	// MessageDelta fields. Usage also appears on MessageStart when the
	// backend reports input tokens up front (Anthropic does; OpenAI
	// reports everything at the end).
	StopReason   StopReason
	StopSequence string
	Usage        *Usage
}
