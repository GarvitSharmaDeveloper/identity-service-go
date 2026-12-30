package session

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionsExpire(t *testing.T) {
	now := time.Now()
	sessions := NewSessions()
	sessions.entries.now = func() time.Time { return now }

	sessions.Put(Session{ID: "short", Subject: "alice", ExpiresAt: now.Add(time.Minute)})
	sessions.Put(Session{ID: "long", Subject: "bob", ExpiresAt: now.Add(time.Hour)})

	cases := []struct {
		name      string
		advance   time.Duration
		id        string
		wantFound bool
	}{
		{name: "live session", advance: 0, id: "short", wantFound: true},
		{name: "unknown ID", advance: 0, id: "nope", wantFound: false},
		{name: "one second before expiry", advance: 59 * time.Second, id: "short", wantFound: true},
		{name: "exactly at expiry", advance: time.Minute, id: "short", wantFound: false},
		{name: "longer session outlives the short one", advance: time.Minute, id: "long", wantFound: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sessions.entries.now = func() time.Time { return now.Add(tc.advance) }
			_, found := sessions.Get(tc.id)
			if found != tc.wantFound {
				t.Fatalf("Get(%q) found = %v, want %v", tc.id, found, tc.wantFound)
			}
		})
	}
}

func TestSessionsDeleteAndSweep(t *testing.T) {
	now := time.Now()
	sessions := NewSessions()
	sessions.entries.now = func() time.Time { return now }

	sessions.Put(Session{ID: "a", ExpiresAt: now.Add(time.Minute)})
	sessions.Put(Session{ID: "b", ExpiresAt: now.Add(time.Minute)})
	sessions.Put(Session{ID: "c", ExpiresAt: now.Add(time.Hour)})

	sessions.Delete("a")
	sessions.Delete("a") // deleting twice is fine
	if _, found := sessions.Get("a"); found {
		t.Fatal("deleted session still readable")
	}

	sessions.entries.now = func() time.Time { return now.Add(2 * time.Minute) }
	if removed := sessions.Sweep(); removed != 1 {
		t.Fatalf("Sweep removed %d entries, want 1", removed)
	}
	if got := sessions.Len(); got != 1 {
		t.Fatalf("Len = %d after sweep, want 1", got)
	}
}

func TestLoginStateIsSingleUse(t *testing.T) {
	logins := NewLoginStates()
	logins.Put("state-1", LoginState{Nonce: "n", CodeVerifier: "v", ExpiresAt: time.Now().Add(time.Minute)})

	first, ok := logins.Take("state-1")
	if !ok || first.Nonce != "n" || first.CodeVerifier != "v" {
		t.Fatalf("first Take = %+v, %v", first, ok)
	}
	if _, ok := logins.Take("state-1"); ok {
		t.Fatal("state redeemed a second time")
	}
}

func TestLoginStateExpires(t *testing.T) {
	logins := NewLoginStates()
	logins.Put("state-1", LoginState{ExpiresAt: time.Now().Add(-time.Second)})
	if _, ok := logins.Take("state-1"); ok {
		t.Fatal("expired login state was accepted")
	}
}

// Two callbacks racing with the same state: exactly one may win.
func TestLoginStateConcurrentTake(t *testing.T) {
	logins := NewLoginStates()
	logins.Put("state-1", LoginState{ExpiresAt: time.Now().Add(time.Minute)})

	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := logins.Take("state-1"); ok {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := winners.Load(); got != 1 {
		t.Fatalf("%d goroutines redeemed the same state, want 1", got)
	}
}
