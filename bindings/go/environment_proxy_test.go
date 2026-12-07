package phantom

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestEnvironmentProxySnapshotsRoutes(t *testing.T) {
	resetEnvironmentProxyVariables(t)
	origin := environmentRoutePeer(t, "origin")
	bypass := environmentRoutePeer(t, "bypass")
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() {
			t.Error("proxy received an origin-form request")
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, bypass.URL, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "first proxy")
	}))
	t.Cleanup(first.Close)
	second := environmentRoutePeer(t, "second proxy")
	t.Setenv("http_proxy", first.URL)
	t.Setenv("no_proxy", strings.TrimPrefix(bypass.URL, "http://"))

	config := Config{ProxyFromEnvironment: true, RedirectPolicy: RedirectPolicy{MaximumHops: 1}}
	client := hookClient(t, config)
	directClient := newClient(t)
	explicitConfig := config
	explicitConfig.Proxy = second.URL
	explicitClient := hookClient(t, explicitConfig)
	direct := ""
	requestProxy := second.URL

	t.Setenv("http_proxy", second.URL)
	freshClient := hookClient(t, config)

	for _, tc := range []struct {
		name   string
		client *Client
		url    string
		proxy  *string
		want   string
	}{
		{name: "off by default", client: directClient, url: origin.URL, want: "origin"},
		{name: "existing snapshot", client: client, url: origin.URL, want: "first proxy"},
		{name: "new snapshot", client: freshClient, url: origin.URL, want: "second proxy"},
		{name: "port-specific bypass", client: client, url: bypass.URL, want: "bypass"},
		{name: "redirect reselects route", client: client, url: origin.URL + "/redirect", want: "bypass"},
		{name: "explicit client proxy beats bypass", client: explicitClient, url: bypass.URL, want: "second proxy"},
		{name: "explicit request proxy beats bypass", client: client, url: bypass.URL, proxy: &requestProxy, want: "second proxy"},
		{name: "explicit direct beats snapshot", client: client, url: origin.URL, proxy: &direct, want: "origin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response, err := tc.client.Do(context.Background(), Request{Method: "GET", URL: tc.url, Proxy: tc.proxy})
			if err != nil {
				t.Fatal(err)
			}
			body, err := response.Body.ReadAll(64)
			if err != nil || response.Status != http.StatusOK || string(body) != tc.want {
				t.Fatalf("response = %d %q, %v; want 200 %q", response.Status, body, err, tc.want)
			}
		})
	}

	_, err := client.ExportSession(context.Background(), [32]byte{1})
	var snapshotErr *SessionSnapshotError
	if !errors.As(err, &snapshotErr) || snapshotErr.Kind != "unsupported" {
		t.Fatalf("environment proxy checkpoint error = %v", err)
	}
}

func TestEnvironmentProxyIgnoresUppercaseHTTPProxyInCGI(t *testing.T) {
	resetEnvironmentProxyVariables(t)
	t.Setenv("HTTP_PROXY", "invalid")
	t.Setenv("REQUEST_METHOD", "")
	t.Setenv("ALL_PROXY", environmentRoutePeer(t, "fallback proxy").URL)
	client := hookClient(t, Config{ProxyFromEnvironment: true})
	origin := environmentRoutePeer(t, "origin")
	response, err := client.Do(context.Background(), Request{Method: "GET", URL: origin.URL})
	if err != nil {
		t.Fatal(err)
	}
	body, err := response.Body.ReadAll(64)
	if err != nil || string(body) != "fallback proxy" {
		t.Fatalf("response = %q, %v; want fallback proxy", body, err)
	}
}

func TestEnvironmentProxyValidationIsOptIn(t *testing.T) {
	resetEnvironmentProxyVariables(t)
	const malformed = "unsupported://synthetic-value@localhost"
	t.Setenv("https_proxy", malformed)
	newClient(t)
	config := Config{Profile: profile, Protocol: "h1", ProxyFromEnvironment: true}
	client, err := New(config)
	if client != nil {
		defer client.Close()
	}
	if client != nil || kind(err) != "invalid_environment_proxy" || strings.Contains(err.Error(), "synthetic-value") {
		t.Fatalf("expected a redacted invalid_environment_proxy error, got %v", err)
	}
}

func environmentRoutePeer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(peer.Close)
	return peer
}

func resetEnvironmentProxyVariables(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY",
		"all_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY", "REQUEST_METHOD",
	} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
}
