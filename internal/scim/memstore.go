package scim

import (
	"context"
	"sort"
	"strings"
	"sync"
)

// MemoryStore is the in-memory Store used by tests and by the service when
// no DATABASE_URL is set. It keeps private copies of everything it stores,
// so a caller mutating a returned resource cannot corrupt stored state.
type MemoryStore struct {
	mu     sync.RWMutex
	users  map[string]*User
	groups map[string]*Group
	// byUserName and byGroupName enforce the unique, case-insensitive
	// userName and group displayName. Both map the lower-cased name to an ID.
	byUserName  map[string]string
	byGroupName map[string]string
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		users:       map[string]*User{},
		groups:      map[string]*Group{},
		byUserName:  map[string]string{},
		byGroupName: map[string]string{},
	}
}

func (s *MemoryStore) Ping(context.Context) error { return nil }
func (s *MemoryStore) Close()                     {}

func (s *MemoryStore) CreateUser(_ context.Context, u *User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(u.UserName)
	if _, taken := s.byUserName[key]; taken {
		return ErrConflict
	}
	u.Version = 1
	s.users[u.ID] = cloneUser(u)
	s.byUserName[key] = u.ID
	return nil
}

func (s *MemoryStore) GetUser(_ context.Context, id string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneUser(u), nil
}

func (s *MemoryStore) UpdateUser(_ context.Context, u *User, expectedVersion int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.users[u.ID]
	if !ok {
		return ErrNotFound
	}
	if current.Version != expectedVersion {
		return ErrVersionMismatch
	}
	oldKey, newKey := strings.ToLower(current.UserName), strings.ToLower(u.UserName)
	if owner, taken := s.byUserName[newKey]; taken && owner != u.ID {
		return ErrConflict
	}
	delete(s.byUserName, oldKey)
	s.byUserName[newKey] = u.ID
	u.Version = expectedVersion + 1
	s.users[u.ID] = cloneUser(u)
	return nil
}

func (s *MemoryStore) DeleteUser(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.users[id]
	if !ok {
		return ErrNotFound
	}
	delete(s.users, id)
	delete(s.byUserName, strings.ToLower(u.UserName))
	// Same effect as ON DELETE CASCADE on the membership table.
	for _, g := range s.groups {
		kept := g.Members[:0]
		for _, m := range g.Members {
			if m.Value != id {
				kept = append(kept, m)
			}
		}
		g.Members = kept
	}
	return nil
}

func (s *MemoryStore) ListUsers(_ context.Context, q Query) ([]*User, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*User
	for _, u := range s.users {
		if userMatches(u, q.Filter) {
			matched = append(matched, u)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })

	start, end := page(len(matched), q.StartIndex, q.Count)
	out := make([]*User, 0, end-start)
	for _, u := range matched[start:end] {
		out = append(out, cloneUser(u))
	}
	return out, len(matched), nil
}

func (s *MemoryStore) CreateGroup(_ context.Context, g *Group) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(g.DisplayName)
	if _, taken := s.byGroupName[key]; taken {
		return ErrConflict
	}
	if err := s.checkMembers(g); err != nil {
		return err
	}
	g.Version = 1
	s.groups[g.ID] = cloneGroup(g)
	s.byGroupName[key] = g.ID
	return nil
}

func (s *MemoryStore) GetGroup(_ context.Context, id string) (*Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.groups[id]
	if !ok {
		return nil, ErrNotFound
	}
	return s.groupWithDisplay(g, true), nil
}

func (s *MemoryStore) UpdateGroup(_ context.Context, g *Group, expectedVersion int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.groups[g.ID]
	if !ok {
		return ErrNotFound
	}
	if current.Version != expectedVersion {
		return ErrVersionMismatch
	}
	oldKey, newKey := strings.ToLower(current.DisplayName), strings.ToLower(g.DisplayName)
	if owner, taken := s.byGroupName[newKey]; taken && owner != g.ID {
		return ErrConflict
	}
	if err := s.checkMembers(g); err != nil {
		return err
	}
	delete(s.byGroupName, oldKey)
	s.byGroupName[newKey] = g.ID
	g.Version = expectedVersion + 1
	s.groups[g.ID] = cloneGroup(g)
	return nil
}

func (s *MemoryStore) DeleteGroup(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.groups[id]
	if !ok {
		return ErrNotFound
	}
	delete(s.groups, id)
	delete(s.byGroupName, strings.ToLower(g.DisplayName))
	return nil
}

func (s *MemoryStore) ListGroups(_ context.Context, q Query, withMembers bool) ([]*Group, int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var matched []*Group
	for _, g := range s.groups {
		if groupMatches(g, q.Filter) {
			matched = append(matched, g)
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })

	start, end := page(len(matched), q.StartIndex, q.Count)
	out := make([]*Group, 0, end-start)
	for _, g := range matched[start:end] {
		out = append(out, s.groupWithDisplay(g, withMembers))
	}
	return out, len(matched), nil
}

// checkMembers rejects members that are not existing users, the rule the
// foreign key enforces in PostgreSQL.
func (s *MemoryStore) checkMembers(g *Group) error {
	for _, m := range g.Members {
		if _, ok := s.users[m.Value]; !ok {
			return ErrInvalidMember
		}
	}
	return nil
}

// groupWithDisplay copies a group and fills each member's display name
// from the current user record, the way the SQL join does.
func (s *MemoryStore) groupWithDisplay(g *Group, withMembers bool) *Group {
	out := cloneGroup(g)
	if !withMembers {
		out.Members = nil
		return out
	}
	sort.Slice(out.Members, func(i, j int) bool { return out.Members[i].Value < out.Members[j].Value })
	for i := range out.Members {
		if u, ok := s.users[out.Members[i].Value]; ok {
			out.Members[i].Display = u.UserName
		}
	}
	return out
}

// cloneUser copies a user including everything behind its pointers and slices.
func cloneUser(u *User) *User {
	c := *u
	c.Schemas = append([]string(nil), u.Schemas...)
	c.Emails = append([]MultiValue(nil), u.Emails...)
	c.PhoneNumbers = append([]MultiValue(nil), u.PhoneNumbers...)
	c.Addresses = append([]Address(nil), u.Addresses...)
	if u.Name != nil {
		name := *u.Name
		c.Name = &name
	}
	if u.Enterprise != nil {
		ent := *u.Enterprise
		if ent.Manager != nil {
			manager := *ent.Manager
			ent.Manager = &manager
		}
		c.Enterprise = &ent
	}
	if u.Meta != nil {
		meta := *u.Meta
		c.Meta = &meta
	}
	return &c
}

func cloneGroup(g *Group) *Group {
	c := *g
	c.Schemas = append([]string(nil), g.Schemas...)
	c.Members = append([]Member(nil), g.Members...)
	if g.Meta != nil {
		meta := *g.Meta
		c.Meta = &meta
	}
	return &c
}
