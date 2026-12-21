// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// Package openaiwire holds the values that Chat Completions and the
// Responses API write the same way, so that each has one reading.
package openaiwire

import (
	"errors"
	"strings"

	"latere.ai/x/pkg/llmdialect/ir"
)

// DecodeImageURL splits a data URI into inline image data, or keeps an
// https URL as-is.
func DecodeImageURL(url string) (*ir.Image, error) {
	rest, inline := strings.CutPrefix(url, "data:")
	if !inline {
		return &ir.Image{URL: url}, nil
	}
	mediaType, data, ok := strings.Cut(rest, ";base64,")
	if !ok {
		return nil, errors.New("unsupported data URI (want ;base64,)")
	}
	return &ir.Image{MediaType: mediaType, Data: data}, nil
}

// ImageURL is the image's URL, or its inline data as a data URI.
func ImageURL(img *ir.Image) string {
	if img.URL != "" {
		return img.URL
	}
	return "data:" + img.MediaType + ";base64," + img.Data
}

// EncodeTokenBytes renders a token's bytes as the integer array the
// dialects declare; encoding/json would render a []byte as base64. A token
// with no byte representation keeps the null.
func EncodeTokenBytes(b []byte) any {
	if b == nil {
		return nil
	}
	out := make([]int, len(b))
	for i, v := range b {
		out[i] = int(v)
	}
	return out
}

// BytesFromInts narrows the wire's integer array. A value outside a
// byte is not a UTF-8 byte and the entry is dropped rather than
// truncated: a wrong byte reconstructs wrong text.
func BytesFromInts(in []int) []byte {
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

// Deref is an optional count's value, zero when it was not reported.
func Deref(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
