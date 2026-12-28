package gossiper

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

const invalidID = `Invalid "id" parameter: use printable ASCII with no space at the start or end, not starting with "#", and not "earliest"`

// Every publish route refuses the ids Last-Event-ID cannot carry back, and takes ordinary ones.
func TestPublishEventIDs(t *testing.T) {
	e := newEnv(t, Config{})
	tok := tokenFor(t, all, nil)
	for _, tc := range []struct {
		name, id string
		ok       bool
	}{
		{"urn:uuid", "urn:uuid:60a76c80-d399-11d9-b93c-0003939e0af6", true},
		{"URL", "https://example.com/books/1?v=2#part", true},
		{"URI form of an IRI", "urn:caf%C3%A9", true},
		{"inner space", "a b", true},
		{"first and last printable", "!~", true},
		{"accented", "message-é", false},
		{"U+2028", "a\u2028b", false},
		{"emoji", "id-\U0001F600", false},
		{"DEL", "a\x7fb", false},
		{"tab", "a\tb", false},
		{"leading space", " msg", false},
		{"trailing space", "msg ", false},
		{"only a space", " ", false},
		{"spaced earliest", " earliest", false},
		{"earliest with a space after", "earliest ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want, body := http.StatusOK, tc.id
			if !tc.ok {
				want, body = http.StatusBadRequest, invalidID
			}
			r := e.post(t, tok, form("topic", "t", "id", tc.id))
			if r.code != want || strings.TrimSpace(r.body) != body {
				t.Errorf("form: %d %q, want %d %q", r.code, r.body, want, body)
			}

			line := string(jsonMarshal(map[string]any{"topic": []string{"t"}, "id": tc.id}))
			r = e.do(t, http.MethodPost, e.hubURL(), http.Header{"Authorization": {"Bearer " + tok}, "Content-Type": {"application/x-ndjson"}}, line+"\n")
			if refused := strings.Contains(r.body, `"status":400`); r.code != http.StatusOK || refused == tc.ok {
				t.Errorf("stream: %d %q, accepted should be %v", r.code, r.body, tc.ok)
			}

			_, err := e.hub.Publish(t.Context(), &Update{ID: tc.id, Topics: []string{"t"}})
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrInvalidID) {
				t.Errorf("Publish: %v", err)
			}
		})
	}
}
