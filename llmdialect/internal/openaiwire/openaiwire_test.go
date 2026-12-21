// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package openaiwire

import (
	"bytes"
	"reflect"
	"testing"

	"latere.ai/x/pkg/llmdialect/ir"
)

func TestImageURLRoundTrips(t *testing.T) {
	for url, want := range map[string]ir.Image{
		"https://example.com/a.png":  {URL: "https://example.com/a.png"},
		"data:image/png;base64,aGk=": {MediaType: "image/png", Data: "aGk="},
	} {
		img, err := DecodeImageURL(url)
		if err != nil || *img != want {
			t.Errorf("DecodeImageURL(%q) = %+v, %v; want %+v", url, img, err, want)
			continue
		}
		if got := ImageURL(img); got != url {
			t.Errorf("ImageURL = %q, want %q", got, url)
		}
	}
	if img, err := DecodeImageURL("data:image/png,raw"); err == nil {
		t.Errorf("a data URI that is not base64 decoded to %+v", img)
	}
}

func TestTokenBytesRoundTrip(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		wire any
	}{
		{nil, nil},
		{[]byte{}, []int{}},
		{[]byte{0, 200, 255}, []int{0, 200, 255}},
	} {
		wire := EncodeTokenBytes(c.b)
		if !reflect.DeepEqual(wire, c.wire) {
			t.Errorf("EncodeTokenBytes(%v) = %#v, want %#v", c.b, wire, c.wire)
		}
		ints, _ := wire.([]int)
		if got := BytesFromInts(ints); !bytes.Equal(got, c.b) || (got == nil) != (c.b == nil) {
			t.Errorf("BytesFromInts(%v) = %#v, want %#v", ints, got, c.b)
		}
	}
	for _, in := range [][]int{{65, 256}, {-1}} {
		if got := BytesFromInts(in); got != nil {
			t.Errorf("BytesFromInts(%v) = %v, want none", in, got)
		}
	}
}

func TestDeref(t *testing.T) {
	n := int64(7)
	if Deref(nil) != 0 || Deref(&n) != 7 {
		t.Errorf("Deref = %d and %d, want 0 and 7", Deref(nil), Deref(&n))
	}
}
