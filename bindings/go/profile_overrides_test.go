package phantom

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

func profileSettings(t *testing.T, p *Profile) map[string]any {
	t.Helper()
	doc, err := p.Describe()
	if err != nil {
		t.Fatal(err)
	}
	return doc["profile"].(map[string]any)
}

func TestDerivedProfileKeepsDefaultsAndAppliesSparseEdits(t *testing.T) {
	const selector = "chrome-154-windows"
	base, err := NewBrowserProfile(selector)
	if err != nil {
		t.Fatal(err)
	}
	defer base.Close()
	expected := profileSettings(t, base)
	tls := expected["tls"].(map[string]any)
	if expected["request_template"] == nil || expected["http3"] == nil {
		t.Fatal("fixture requires a default template and HTTP/3")
	}

	derived, err := NewDerivedProfile(selector, ProfileOverrides{TLS: TLSOverrides{CloseNotify: new(false)}})
	if err != nil {
		t.Fatal(err)
	}
	defer derived.Close()
	inspection, err := derived.Inspect()
	if err != nil || inspection.ResolvedID != profile || derived.CatalogID() != "" {
		t.Fatalf("unexpected identity: %+v %v", inspection, err)
	}
	tls["close_notify"] = false
	if !reflect.DeepEqual(profileSettings(t, derived), expected) {
		t.Fatal("one-field override changed inherited settings or lost explicit false")
	}

	ordered := []string{"Method", "Scheme", "Authority", "Path"}
	edited, err := NewDerivedProfile(selector, ProfileOverrides{
		TLS:          TLSOverrides{SessionTicketOrder: TicketOldestFirst},
		HTTP2:        HTTP2Overrides{PseudoHeaderOrder: ordered},
		DisableHTTP3: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer edited.Close()
	settings := profileSettings(t, edited)
	if settings["http3"] != nil || settings["tls"].(map[string]any)["session_ticket_order"] != "OldestFirst" {
		t.Fatal("HTTP/3 clear or ticket order was lost")
	}
	if got := settings["http2"].(map[string]any)["pseudo_header_order"]; !reflect.DeepEqual(got, []any{"Method", "Scheme", "Authority", "Path"}) {
		t.Fatalf("pseudo-header order = %v", got)
	}
}

func TestDerivedProfileDistinguishesEmptyAndOmittedCipherSuites(t *testing.T) {
	_, err := NewDerivedProfile("chrome-154-windows", ProfileOverrides{TLS: TLSOverrides{CipherSuites: []string{}}})
	var invalid *Error
	if !errors.As(err, &invalid) || invalid.Field != "tls.cipher_suites" {
		t.Fatalf("empty list inherited base ciphers: %+v", err)
	}
}

func TestCustomProfileTypoAndOmittedContext(t *testing.T) {
	_, err := NewCustomProfile(ProfileDeclaration{Base: profile, Overrides: map[string]any{"tls": map[string]any{"close_notfy": false}}})
	var invalid *Error
	if !errors.As(err, &invalid) || invalid.Field != "tls.close_notfy" {
		t.Fatalf("missing override path: %+v", err)
	}
	custom, err := NewCustomProfile(ProfileDeclaration{Base: profile})
	if err != nil {
		t.Fatal(err)
	}
	defer custom.Close()
	if profileSettings(t, custom)["request_template"] != nil {
		t.Fatal("omitted context selected a template")
	}
	if _, err := custom.NewClient(Config{}); kind(err) != "context_unavailable" {
		t.Fatalf("implicit template: %v", err)
	}
	raw, err := custom.NewClient(Config{Context: ContextRaw})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
}

func TestProfileClientRequestTemplatesAndCancellation(t *testing.T) {
	owner, err := NewBrowserProfile("chrome-154-windows")
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	for _, config := range []Config{{Profile: profile}, {ProfileSettings: owner}} {
		if _, err := owner.NewClient(config); kind(err) != "invalid_profile_selection" {
			t.Fatalf("conflicting selection: %v", err)
		}
	}
	checkProfileRequests(t, owner)
}

func TestDerivedProfileSendsBrowserTemplate(t *testing.T) {
	owner, err := NewDerivedProfile("chrome-154-windows", ProfileOverrides{TLS: TLSOverrides{CloseNotify: new(false)}})
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	checkProfileRequests(t, owner)
}

func checkProfileRequests(t *testing.T, owner *Profile) {
	t.Helper()
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Method+"|"+r.URL.Path+"|"+r.Header.Get("Sec-Fetch-Mode"))
	}))
	defer peer.Close()
	baseURL := peer.URL

	client, err := owner.NewClient(Config{BaseURL: baseURL + "/", Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.NewClient(Config{}); kind(err) != "profile_closed" {
		t.Fatalf("closed owner: %v", err)
	}

	fetch := NewRequest(http.MethodGet, "api")
	fetch.Context = ContextFetch
	fetch.Headers = []Header{{Name: "Referer", Value: []byte(baseURL + "/")}}
	raw := NewGetRequest("raw")
	raw.Context = ContextRaw
	checkRequestOptionsResponse(t, t.Context(), client, NewGetRequest("page"), "h1", "GET|/page|navigate")
	checkRequestOptionsResponse(t, t.Context(), client, fetch, "h1", "GET|/api|cors")
	checkRequestOptionsResponse(t, t.Context(), client, raw, "h1", "GET|/raw|")
	if _, err := client.Do(t.Context(), NewRequest("", "empty")); err == nil {
		t.Fatal("missing method accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.Do(ctx, NewGetRequest("cancelled")); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}
