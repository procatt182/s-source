package transports

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type c2TestSource struct {
	mu   sync.Mutex
	body string
}

func (s *c2TestSource) set(body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.body = body
}

func (s *c2TestSource) get() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.body
}

func newC2TestSource(t *testing.T, body string) (*c2TestSource, *httptest.Server) {
	t.Helper()
	source := &c2TestSource{body: body}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("nocache") == "" {
			t.Errorf("request missing cachebuster: %s", r.URL.String())
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(source.get()))
	}))
	t.Cleanup(server.Close)
	return source, server
}

func TestParseC2Endpoints(t *testing.T) {
	data := strings.Join([]string{
		"# operator-managed endpoints",
		"",
		"203.0.113.10:31337",
		"mtls://[2001:db8::1]:31338/",
		"http://198.51.100.4:80",
		"host-without-port",
		"host:70000",
	}, "\n")

	got, err := parseC2Endpoints(data)
	if err != nil {
		t.Fatalf("parseC2Endpoints() error: %v", err)
	}

	want := []string{
		"mtls://203.0.113.10:31337",
		"mtls://[2001:db8::1]:31338",
		"http://198.51.100.4:80",
	}
	if len(got) != len(want) {
		t.Fatalf("parseC2Endpoints() returned %d endpoints, want %d: %v", len(got), len(want), got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("endpoint %d = %q, want %q", index, got[index], want[index])
		}
	}
}

func TestResolveC2URIUsesRemoteEndpoint(t *testing.T) {
	_, server := newC2TestSource(t, "198.51.100.7:4444\n")
	t.Setenv(remoteC2URLEnv, server.URL)

	uri := ResolveC2URI()
	if uri == nil {
		t.Fatal("ResolveC2URI() returned nil")
	}
	if got, want := uri.String(), "mtls://198.51.100.7:4444"; got != want {
		t.Fatalf("ResolveC2URI() = %q, want %q", got, want)
	}
}

func TestResolveC2URIRefreshesEveryCall(t *testing.T) {
	source, server := newC2TestSource(t, "198.51.100.8:5555\n")
	t.Setenv(remoteC2URLEnv, server.URL)

	first := ResolveC2URI()
	if first == nil || first.String() != "mtls://198.51.100.8:5555" {
		t.Fatalf("first ResolveC2URI() = %v, want mtls://198.51.100.8:5555", first)
	}

	source.set("198.51.100.9:6666\n")
	second := ResolveC2URI()
	if second == nil || second.String() != "mtls://198.51.100.9:6666" {
		t.Fatalf("second ResolveC2URI() = %v, want mtls://198.51.100.9:6666", second)
	}
}

func TestResolveC2URITemporaryOverride(t *testing.T) {
	_, server := newC2TestSource(t, "198.51.100.10:7777\n")
	t.Setenv(remoteC2URLEnv, server.URL)

	uri := ResolveC2URI("mtls://203.0.113.9:9999")
	if uri == nil {
		t.Fatal("ResolveC2URI() returned nil")
	}
	if got, want := uri.String(), "mtls://203.0.113.9:9999"; got != want {
		t.Fatalf("ResolveC2URI() = %q, want %q", got, want)
	}
}
