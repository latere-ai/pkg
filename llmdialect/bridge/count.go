// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package bridge

import (
	"strconv"

	"latere.ai/x/pkg/llmdialect/ir"
	"latere.ai/x/pkg/llmdialect/tokencount"
)

// CountTokensFor is the estimate for a body in dialect d, for a wire whose
// upstream cannot answer a count: the body is decoded with the dialect's
// frontend and estimated with tokencount.Estimate. The dialect names the
// request's shape, since a wire may carry more than one, as WireOpenAI
// carries Chat Completions and Responses. estimated is true whenever the
// answer came from the estimator, which is always today; the return exists
// so a dialect that gains an exact count can say so. A body the frontend
// cannot read is DecodeRequest; a dialect with no frontend is Unsupported.
func CountTokensFor(d ir.Dialect, body []byte) (n int64, estimated bool, err error) {
	fe := frontendFor(d)
	if fe == nil {
		return 0, false, &Error{Code: Unsupported, Detail: "no frontend codec for dialect " + quote(string(d))}
	}
	req, err := fe.DecodeRequest(body)
	if err != nil {
		return 0, false, wrap(DecodeRequest, err)
	}
	return tokencount.Estimate(req), true, nil
}

// CountBody renders the count answer in the wire's shape, one trailing
// newline: {"input_tokens":n} for WireAnthropic and WireLux,
// {"totalTokens":n} for WireGoogle. WireOpenAI has no count route and
// renders nil.
func CountBody(w Wire, n int64) []byte {
	switch w {
	case WireAnthropic, WireLux:
		return []byte(`{"input_tokens":` + strconv.FormatInt(n, 10) + "}\n")
	case WireGoogle:
		return []byte(`{"totalTokens":` + strconv.FormatInt(n, 10) + "}\n")
	}
	return nil
}
