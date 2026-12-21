// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package s3

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"

	"latere.ai/x/pkg/retry"
)

// Object is one listed or headed key.
type Object struct {
	Key  string
	Size int64
	// ETag as the provider sent it, quotes included where it sends them.
	ETag         string
	LastModified time.Time
	// ContentType is what the provider answered on GET or HEAD: the one
	// the upload carried, or the provider's default. A listing does not
	// carry it.
	ContentType string
}

// ListOptions selects one page of keys.
type ListOptions struct {
	// Prefix restricts the listing to keys that start with it.
	Prefix string
	// StartAfter continues a listing after this key, which every provider
	// orders the same way: [ListResult.Next] of the page before. The
	// continuation token is not used.
	StartAfter string
	// MaxKeys bounds the page. The provider's own limit, 1000, applies
	// when zero.
	MaxKeys int
	// Delimiter groups keys after the prefix up to the first delimiter
	// into Prefixes, the way a directory listing does.
	Delimiter string
}

// ListResult is one page of a listing. When Truncated, [ListResult.Next]
// is where the next one starts.
type ListResult struct {
	Objects   []Object
	Prefixes  []string
	Truncated bool
}

// Next is the StartAfter of the page after this one, and "" when this is
// the last:
//
//	for {
//		page, err := c.ListObjects(ctx, opts)
//		// use page
//		if opts.StartAfter = page.Next(); opts.StartAfter == "" {
//			break
//		}
//	}
//
// It is the last entry of the page, an object or a prefix. After a prefix
// the listing goes on behind every key the prefix stands for, since a store
// that compares whole keys would otherwise list the prefix again: U+10FFFF
// is the last character there is, so the prefix followed by it sorts after
// those keys and before any other.
func (r ListResult) Next() string {
	if !r.Truncated {
		return ""
	}
	last := ""
	if n := len(r.Objects); n > 0 {
		last = r.Objects[n-1].Key
	}
	if n := len(r.Prefixes); n > 0 && r.Prefixes[n-1] > last {
		last = r.Prefixes[n-1] + string(utf8.MaxRune)
	}
	return last
}

// PutObject writes key unconditionally and returns the ETag.
func (c *Client) PutObject(ctx context.Context, key string, body Body) (string, error) {
	resp, err := c.do(ctx, request{method: http.MethodPut, key: key, body: &body}, http.StatusOK)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	return resp.Header.Get("ETag"), nil
}

// CreateObject writes key only if it is absent (PUT with If-None-Match:
// *) and returns ErrPreconditionFailed when it is present, leaving the
// object untouched. It is the one primitive that linearizes writers on
// every provider; see the package documentation for why there is no
// If-Match.
//
// The object that is present can be this call's own: a try whose answer
// was lost may have been applied, and the next try then finds it. A
// caller that acts on ErrPreconditionFailed reads the key back first and
// takes its own content for a success.
func (c *Client) CreateObject(ctx context.Context, key string, body Body) (string, error) {
	resp, err := c.do(ctx, request{method: http.MethodPut, key: key, body: &body, headers: map[string]string{"If-None-Match": "*"}}, http.StatusOK)
	if err != nil {
		return "", err
	}
	_ = resp.Body.Close()
	return resp.Header.Get("ETag"), nil
}

// GetObject reads key. With ifNoneMatch set to an ETag the store answers
// ErrNotModified while the object still carries it. The caller closes
// the reader.
func (c *Client) GetObject(ctx context.Context, key, ifNoneMatch string) (io.ReadCloser, Object, error) {
	r := request{method: http.MethodGet, key: key}
	if ifNoneMatch != "" {
		r.headers = map[string]string{"If-None-Match": ifNoneMatch}
	}
	resp, err := c.do(ctx, r, http.StatusOK)
	if err != nil {
		return nil, Object{}, err
	}
	return resp.Body, objectFrom(key, resp), nil
}

// HeadObject reports the object's metadata without a body, or
// ErrNotFound.
func (c *Client) HeadObject(ctx context.Context, key string) (Object, error) {
	resp, err := c.do(ctx, request{method: http.MethodHead, key: key}, http.StatusOK)
	if err != nil {
		return Object{}, err
	}
	_ = resp.Body.Close()
	return objectFrom(key, resp), nil
}

func objectFrom(key string, resp *http.Response) Object {
	o := Object{Key: key, ETag: resp.Header.Get("ETag"), ContentType: resp.Header.Get("Content-Type")}
	if n, err := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64); err == nil {
		o.Size = n
	}
	if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil {
		o.LastModified = t
	}
	return o
}

// DeleteObject removes key. A missing key is not an error: the key is
// gone either way.
func (c *Client) DeleteObject(ctx context.Context, key string) error {
	resp, err := c.do(ctx, request{method: http.MethodDelete, key: key}, http.StatusNoContent, http.StatusOK, http.StatusNotFound)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// ListObjects returns one page of keys in lexical order (ListObjectsV2).
func (c *Client) ListObjects(ctx context.Context, opts ListOptions) (ListResult, error) {
	q := url.Values{"list-type": {"2"}}
	if opts.Prefix != "" {
		q.Set("prefix", opts.Prefix)
	}
	if opts.StartAfter != "" {
		q.Set("start-after", opts.StartAfter)
	}
	if opts.MaxKeys > 0 {
		q.Set("max-keys", strconv.Itoa(opts.MaxKeys))
	}
	if opts.Delimiter != "" {
		q.Set("delimiter", opts.Delimiter)
	}
	var result ListResult
	//nolint:bodyclose // attempt consumes and closes this response before returning
	_, err := c.do(ctx, request{method: http.MethodGet, query: q, consume: func(resp *http.Response) error {
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		if err != nil {
			return fmt.Errorf("s3: list: %w", err)
		}
		result, err = parseListing(raw)
		return retry.Stop(err)
	}}, http.StatusOK)
	return result, err
}

// listBucketResult is the ListObjectsV2 response document. The fake in
// s3test renders the same shape.
type listBucketResult struct {
	XMLName     xml.Name `xml:"ListBucketResult"`
	IsTruncated bool     `xml:"IsTruncated"`
	Contents    []struct {
		Key          string    `xml:"Key"`
		Size         int64     `xml:"Size"`
		ETag         string    `xml:"ETag"`
		LastModified time.Time `xml:"LastModified"`
	} `xml:"Contents"`
	CommonPrefixes []struct {
		Prefix string `xml:"Prefix"`
	} `xml:"CommonPrefixes"`
}

// parseListing decodes a ListObjectsV2 response body.
func parseListing(raw []byte) (ListResult, error) {
	var parsed listBucketResult
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return ListResult{}, fmt.Errorf("s3: list: %w", err)
	}
	res := ListResult{Truncated: parsed.IsTruncated}
	for _, c := range parsed.Contents {
		res.Objects = append(res.Objects, Object{Key: c.Key, Size: c.Size, ETag: c.ETag, LastModified: c.LastModified})
	}
	for _, p := range parsed.CommonPrefixes {
		res.Prefixes = append(res.Prefixes, p.Prefix)
	}
	return res, nil
}
