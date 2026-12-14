package auth

import (
	"context"
	"testing"
)

func TestAllowAnonymousAuthorize(t *testing.T) {
	tests := []struct {
		name       string
		allowWrite bool
		op         Operation
		want       Decision
	}{
		{name: "no-write/read", allowWrite: false, op: Read, want: Allow},
		{name: "no-write/write", allowWrite: false, op: Write, want: Deny},
		{name: "allow-write/read", allowWrite: true, op: Read, want: Allow},
		{name: "allow-write/write", allowWrite: true, op: Write, want: Allow},
		{name: "no-write/admin", allowWrite: false, op: Admin, want: Allow},
		{name: "allow-write/admin", allowWrite: true, op: Admin, want: Allow},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := AllowAnonymous{AllowWrite: tt.allowWrite}
			got := a.Authorize(context.Background(), Request{Operation: tt.op})
			if got != tt.want {
				t.Errorf("Authorize() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestChainAuthorize pins the fall-through rule: Unauthenticated moves to the
// next authorizer, and any other decision is final.
func TestChainAuthorize(t *testing.T) {
	ctx := context.Background()
	req := Request{Repo: "acme/widgets", Operation: Read, Transport: "http"}

	tests := []struct {
		name  string
		chain Chain
		want  Decision
	}{
		{
			name:  "empty chain cannot decide",
			chain: nil,
			want:  Unauthenticated,
		},
		{
			name:  "first non-unauthenticated wins",
			chain: Chain{stub{dec: Allow}, stub{dec: Deny}},
			want:  Allow,
		},
		{
			name:  "deny is final",
			chain: Chain{stub{dec: Deny}, stub{dec: Allow}},
			want:  Deny,
		},
		{
			name:  "unauthenticated falls through",
			chain: Chain{stub{dec: Unauthenticated}, stub{dec: Allow}},
			want:  Allow,
		},
		{
			name:  "all unauthenticated stays unauthenticated",
			chain: Chain{stub{dec: Unauthenticated}, stub{dec: Unauthenticated}},
			want:  Unauthenticated,
		},
		{
			name:  "nil authorizer is skipped",
			chain: Chain{nil, stub{dec: Allow}},
			want:  Allow,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.chain.Authorize(ctx, req); got != tt.want {
				t.Errorf("Authorize() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestChainStopsAtTheFirstDecider(t *testing.T) {
	ctx := context.Background()
	var calls []string
	chain := Chain{
		recorder{name: "first", dec: Unauthenticated, calls: &calls},
		recorder{name: "second", dec: Deny, calls: &calls},
		recorder{name: "third", dec: Allow, calls: &calls},
	}
	if got := chain.Authorize(ctx, Request{Operation: Read}); got != Deny {
		t.Fatalf("Authorize() = %v, want %v", got, Deny)
	}
	if len(calls) != 2 || calls[0] != "first" || calls[1] != "second" {
		t.Errorf("calls = %v, want [first second]", calls)
	}
}

type stub struct{ dec Decision }

func (s stub) Authorize(context.Context, Request) Decision { return s.dec }

type recorder struct {
	name  string
	dec   Decision
	calls *[]string
}

func (r recorder) Authorize(context.Context, Request) Decision {
	*r.calls = append(*r.calls, r.name)
	return r.dec
}
