// Package session keeps login state on the server. The browser only ever
// holds an opaque random ID in a cookie; tokens and claims stay here.
package session

import (
	"sync"
	"time"
)

// Session is one signed-in browser.
type Session struct {
	ID        string
	Subject   string
	Email     string
	Name      string
	IDToken   string // kept only to send as id_token_hint at logout
	CreatedAt time.Time
	ExpiresAt time.Time
}

// LoginState is what the service remembers between sending the browser to
// the provider and receiving the callback.
type LoginState struct {
	Nonce        string
	CodeVerifier string
	ReturnTo     string
	ExpiresAt    time.Time
}

// Sessions stores signed-in sessions by ID.
type Sessions struct {
	entries *expiringMap[Session]
}

// LoginStates stores pending logins by their state parameter.
type LoginStates struct {
	entries *expiringMap[LoginState]
}

// NewSessions returns an empty in-memory session store.
func NewSessions() *Sessions {
	return &Sessions{entries: newExpiringMap[Session]()}
}

// NewLoginStates returns an empty in-memory store for pending logins.
func NewLoginStates() *LoginStates {
	return &LoginStates{entries: newExpiringMap[LoginState]()}
}

// Put stores or replaces a session.
func (s *Sessions) Put(sess Session) { s.entries.put(sess.ID, sess, sess.ExpiresAt) }

// Get returns the session if it exists and has not expired.
func (s *Sessions) Get(id string) (Session, bool) { return s.entries.get(id, false) }

// Delete removes a session. Deleting an unknown ID is not an error.
func (s *Sessions) Delete(id string) { s.entries.delete(id) }

// Sweep drops expired sessions and returns how many were removed.
func (s *Sessions) Sweep() int { return s.entries.sweep() }

// Len reports the number of stored sessions, expired ones included until swept.
func (s *Sessions) Len() int { return s.entries.len() }

// Put remembers a pending login under its state value.
func (l *LoginStates) Put(state string, ls LoginState) { l.entries.put(state, ls, ls.ExpiresAt) }

// Take returns the pending login and removes it in the same step, so a
// state value can be redeemed once. A replayed callback finds nothing.
func (l *LoginStates) Take(state string) (LoginState, bool) { return l.entries.get(state, true) }

// Sweep drops expired pending logins and returns how many were removed.
func (l *LoginStates) Sweep() int { return l.entries.sweep() }

// expiringMap is a mutex-guarded map whose entries carry an expiry time.
// It is generic so sessions and pending logins share one implementation.
type expiringMap[V any] struct {
	mu      sync.Mutex
	entries map[string]expiringEntry[V]
	now     func() time.Time
}

type expiringEntry[V any] struct {
	value     V
	expiresAt time.Time
}

func newExpiringMap[V any]() *expiringMap[V] {
	return &expiringMap[V]{entries: map[string]expiringEntry[V]{}, now: time.Now}
}

func (m *expiringMap[V]) put(key string, value V, expiresAt time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries[key] = expiringEntry[V]{value: value, expiresAt: expiresAt}
}

// get returns the live entry for key. With remove set, the entry is deleted
// under the same lock, which makes read-and-delete atomic.
func (m *expiringMap[V]) get(key string, remove bool) (V, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[key]
	if !ok {
		var zero V
		return zero, false
	}
	if remove || !m.now().Before(entry.expiresAt) {
		delete(m.entries, key)
	}
	if !m.now().Before(entry.expiresAt) {
		var zero V
		return zero, false
	}
	return entry.value, true
}

func (m *expiringMap[V]) delete(key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, key)
}

func (m *expiringMap[V]) sweep() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	removed := 0
	for key, entry := range m.entries {
		if !m.now().Before(entry.expiresAt) {
			delete(m.entries, key)
			removed++
		}
	}
	return removed
}

func (m *expiringMap[V]) len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}
