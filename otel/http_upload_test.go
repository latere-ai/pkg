// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// uploadSize is more than ParseMultipartForm(1) keeps in memory, which is its
// argument and another 10 MB, so the uploaded file goes to a temporary file.
const uploadSize = 11 << 20

// uploadBody is a multipart form with one large file, and its content type.
func uploadBody(t *testing.T) (*bytes.Buffer, string) {
	t.Helper()
	body := &bytes.Buffer{}
	form := multipart.NewWriter(body)
	part, err := form.CreateFormFile("file", "large.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(make([]byte, uploadSize)); err != nil {
		t.Fatal(err)
	}
	if err := form.Close(); err != nil {
		t.Fatal(err)
	}
	return body, form.FormDataContentType()
}

// filesIn counts the entries of dir.
func filesIn(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

// TestHandlerLeavesNoUploadedFile pins that the temporary files of an upload
// are gone once it has been served. net/http removes the files of the form on
// the request it made, and the handler parses the form of a copy, so Handler
// has to hand the form back, also while a panic unwinds to a middleware that
// recovers it.
func TestHandlerLeavesNoUploadedFile(t *testing.T) {
	recovering := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if recover() != nil {
					w.WriteHeader(http.StatusInternalServerError)
				}
			}()
			h.ServeHTTP(w, r)
		})
	}

	for _, tc := range []struct {
		name   string
		panics bool
		opts   []HandlerOption
		want   int
	}{
		{name: "served", want: http.StatusOK},
		{name: "panic recovered in front of Handler", panics: true, want: http.StatusInternalServerError},
		{name: "skipped", opts: []HandlerOption{WithSkip(func(*http.Request) bool { return true })}, want: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installRecorder(t)
			body, contentType := uploadBody(t)
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)

			h := Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				if err := r.ParseMultipartForm(1); err != nil {
					t.Errorf("ParseMultipartForm: %v", err)
				}
				if got := filesIn(t, tmp); got != 1 {
					t.Errorf("%d temporary files while the upload is served, want 1", got)
				}
				if tc.panics {
					panic("kaboom")
				}
			}), "svc", tc.opts...)

			srv := httptest.NewServer(recovering(h))
			defer srv.Close()
			resp, err := srv.Client().Post(srv.URL+"/upload?name=large", contentType, body)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("status = %d, want %d", resp.StatusCode, tc.want)
			}

			// The client has its response before net/http removes the files.
			// Close waits until the connection is done with the request.
			srv.Close()
			if got := filesIn(t, tmp); got != 0 {
				t.Errorf("%d temporary files left after the upload, want 0", got)
			}
		})
	}
}

// TestHandlerKeepsAFormParsedInFrontOfIt pins that a request whose form was
// parsed before it reached Handler still holds that form afterwards.
func TestHandlerKeepsAFormParsedInFrontOfIt(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	body, contentType := uploadBody(t)
	r := httptest.NewRequest(http.MethodPost, "/upload", body)
	r.Header.Set("Content-Type", contentType)
	if err := r.ParseMultipartForm(1); err != nil {
		t.Fatal(err)
	}
	form := r.MultipartForm
	t.Cleanup(func() { _ = form.RemoveAll() })

	Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.MultipartForm != form {
			t.Error("the handler does not get the form parsed in front of Handler")
		}
		r.MultipartForm = nil
	}), "svc").ServeHTTP(httptest.NewRecorder(), r)

	if r.MultipartForm != form {
		t.Error("the request lost the form parsed in front of Handler")
	}
}
