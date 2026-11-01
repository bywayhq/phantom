package phantom

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestPureCallerDNSSelectionBoundsAndOwnedWire(t *testing.T) {
	resolver := &DNSResolver{id: 74}
	size, err := networkInputSize(&NetworkOptions{DNS: resolver})
	if err != nil || size != 0 {
		t.Fatalf("provider validation: %d %v", size, err)
	}
	encoded, err := json.Marshal(networkWire(&NetworkOptions{DNS: resolver}))
	if err != nil || string(encoded) != `{"dns":{"kind":"caller","resolver":74}}` {
		t.Fatalf("typed provider identity: %s %v", encoded, err)
	}
	resolver.closed.Store(true)
	for _, provider := range []*DNSResolver{nil, {}, resolver} {
		if _, err := networkInputSize(&NetworkOptions{DNS: provider}); kind(err) != "dns_resolver_closed" {
			t.Fatalf("invalid provider: %v", err)
		}
	}
	if _, err := NewDNSResolver(nil, DNSResolverOptions{}); kind(err) != "invalid_dns_callback" {
		t.Fatalf("nil callback admitted: %v", err)
	}
	if _, err := NewDNSResolver(func(context.Context, string) (DNSAnswer, error) { return DNSAnswer{}, nil }, DNSResolverOptions{LookupTimeout: -1}); kind(err) != "invalid_dns_timeout" {
		t.Fatalf("negative timeout admitted: %v", err)
	}
}

func TestPureCallerDNSCloseRejectsOnlyActualCallbackContext(t *testing.T) {
	resolver := &DNSResolver{id: 1}
	lease := &dnsCallbackLease{owner: resolver.id}
	lease.active.Store(true)
	callbackContext := context.WithValue(context.Background(), dnsCallbackKey{}, lease)
	if err := resolver.CloseContext(callbackContext); kind(err) != "dns_close_from_callback" || resolver.closed.Load() {
		t.Fatalf("callback self-close changed admission: %v", err)
	}
	lease.active.Store(false)
	resolver.stop.Do(func() {})
	resolver.settled = make(chan struct{})
	close(resolver.settled)
	if err := resolver.CloseContext(context.WithoutCancel(callbackContext)); err != nil {
		t.Fatalf("completed scalar callback lease still rejected close: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.WithValue(context.Background(), dnsContextKey{}, resolver))
	cancel()
	if err := resolver.CloseContext(cancelled); !errors.Is(err, context.Canceled) || resolver.closed.Load() {
		t.Fatalf("cancelled close changed admission: %v", err)
	}
	if err := new(DNSResolver).CloseContext(context.Background()); err != nil {
		t.Fatalf("zero owner close: %v", err)
	}
}

func TestPureCallerDNSMetadataAndFailuresStayRedacted(t *testing.T) {
	original := errors.New("private DNS detail")
	resolver := &DNSResolver{id: 1}
	resolver.retain(original)
	resolver.retain(errors.New("later"))
	if resolver.cleanup != original {
		t.Fatal("first unreported failure was replaced")
	}
	if projected := dnsError(context.WithValue(context.Background(), dnsContextKey{}, resolver), 0, original, true); projected != original {
		t.Fatal("a failure before native admission tried to access an operation")
	}
	for _, text := range []string{fmt.Sprint(resolver), fmt.Sprintf("%#v", resolver), fmt.Sprintf("%#v", DNSAnswer{}), (&Error{Kind: "dns_callback_cleanup", cause: original}).Error()} {
		if strings.Contains(text, "private") {
			t.Fatal("callback detail leaked")
		}
	}
}
