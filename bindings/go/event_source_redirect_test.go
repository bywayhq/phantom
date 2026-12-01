package phantom

import (
	"context"
	"testing"
)

func TestPureEventSourceRedirectSelectionSnapshotsAndPreservesDisabledOverride(t *testing.T) {
	client := RedirectPolicy{MaximumHops: 2, CredentialHeaders: []string{"x-secret"}, Callback: func(context.Context, RedirectAttempt) (RedirectDecision, error) { return RedirectFollow, nil }}
	inherited, err := eventSourceRedirectPolicy(client, nil)
	if err != nil || inherited == nil || inherited.Callback == nil || inherited.MaximumHops != 2 {
		t.Fatalf("inherited callback: %v", err)
	}
	client.CredentialHeaders[0] = "changed"
	if inherited.CredentialHeaders[0] != "x-secret" {
		t.Fatal("source credential policy aliases client state")
	}
	disabled, err := eventSourceRedirectPolicy(client, &RedirectPolicy{})
	if err != nil || disabled == nil || disabled.Callback != nil || disabled.MaximumHops != 0 {
		t.Fatalf("disabled override: %+v, %v", disabled, err)
	}
	if value, err := eventSourceRedirectPolicy(RedirectPolicy{MaximumHops: 2}, nil); value != nil || err != nil {
		t.Fatal("inherited static policy requires a new bridge")
	}
	if _, err := eventSourceRedirectPolicy(client, &RedirectPolicy{Callback: client.Callback}); kind(err) != "invalid_redirect_policy" {
		t.Fatalf("unbounded callback: %v", err)
	}
}

func TestPureEventSourceRedirectHopsResetPerGETAndStayOrderedWithinGET(t *testing.T) {
	owner := &requestHooks{source: true}
	for _, hop := range []uint64{1, 2, 3, 1, 2} {
		if !owner.acceptRedirectHop(hop) {
			t.Fatalf("valid source hop rejected: %d", hop)
		}
	}
	for _, hop := range []uint64{0, 4} {
		if owner.acceptRedirectHop(hop) {
			t.Fatalf("invalid source hop accepted: %d", hop)
		}
	}
	ordinary := &requestHooks{}
	if !ordinary.acceptRedirectHop(1) || ordinary.acceptRedirectHop(1) || ordinary.acceptRedirectHop(3) || !ordinary.acceptRedirectHop(2) {
		t.Fatal("ordinary request hop validation changed")
	}
}
