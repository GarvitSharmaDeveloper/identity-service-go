package scim

import (
	"context"
	"errors"
	"strings"
)

// Errors a Store returns. The handlers translate them to SCIM errors.
var (
	ErrNotFound        = errors.New("resource not found")
	ErrConflict        = errors.New("unique attribute already in use")
	ErrVersionMismatch = errors.New("resource was modified concurrently")
	ErrInvalidMember   = errors.New("group member does not exist")
)

// Query is a list request after parsing and validation.
type Query struct {
	Filter     []Condition // all must match
	StartIndex int         // 1-based, as in SCIM
	Count      int         // page size; 0 asks for the total only
}

// Store is the persistence interface. PostgreSQL implements it for real
// use and an in-memory map implements it for tests; the handler tests run
// against both, so the two cannot drift apart unnoticed.
//
// Update methods take the version the caller read. The write succeeds only
// if the stored version is still that one, and then increments it. That is
// optimistic concurrency: no lock is held between the read and the write,
// and a lost update becomes ErrVersionMismatch instead of silent data loss.
type Store interface {
	CreateUser(ctx context.Context, u *User) error
	GetUser(ctx context.Context, id string) (*User, error)
	UpdateUser(ctx context.Context, u *User, expectedVersion int64) error
	DeleteUser(ctx context.Context, id string) error
	ListUsers(ctx context.Context, q Query) (users []*User, total int, err error)

	CreateGroup(ctx context.Context, g *Group) error
	GetGroup(ctx context.Context, id string) (*Group, error)
	UpdateGroup(ctx context.Context, g *Group, expectedVersion int64) error
	DeleteGroup(ctx context.Context, id string) error
	// ListGroups skips loading members when withMembers is false, which is
	// what a client asks for with excludedAttributes=members.
	ListGroups(ctx context.Context, q Query, withMembers bool) (groups []*Group, total int, err error)

	Ping(ctx context.Context) error
	Close()
}

// Attributes a filter may name, per resource type, with the Go type the
// comparison value must have. Both stores implement exactly this set.
var (
	userFilterAttrs = map[string]string{
		"id":          "string",
		"username":    "string",
		"externalid":  "string",
		"displayname": "string",
		"active":      "bool",
	}
	groupFilterAttrs = map[string]string{
		"id":          "string",
		"displayname": "string",
		"externalid":  "string",
	}
)

// validateFilter rejects conditions on attributes the stores cannot filter by.
func validateFilter(conditions []Condition, allowed map[string]string) error {
	for _, cond := range conditions {
		want, ok := allowed[cond.Attr]
		if !ok {
			return badRequest(typeInvalidFilter, "filtering on %q is not supported", cond.Attr)
		}
		_, isString := cond.Value.(string)
		_, isBool := cond.Value.(bool)
		if (want == "string" && !isString) || (want == "bool" && !isBool) {
			return badRequest(typeInvalidFilter, "%q must be compared with a %s", cond.Attr, want)
		}
	}
	return nil
}

// userMatches evaluates a validated filter against a user in Go.
// The PostgreSQL store expresses the same rules in SQL.
func userMatches(u *User, conditions []Condition) bool {
	for _, cond := range conditions {
		ok := false
		switch cond.Attr {
		case "id":
			ok = u.ID == cond.Value
		case "username":
			// userName and displayName are caseExact=false in the core schema.
			ok = strings.EqualFold(u.UserName, cond.Value.(string))
		case "externalid":
			ok = u.ExternalID == cond.Value
		case "displayname":
			ok = strings.EqualFold(u.DisplayName, cond.Value.(string))
		case "active":
			ok = u.Active == cond.Value
		}
		if !ok {
			return false
		}
	}
	return true
}

func groupMatches(g *Group, conditions []Condition) bool {
	for _, cond := range conditions {
		ok := false
		switch cond.Attr {
		case "id":
			ok = g.ID == cond.Value
		case "displayname":
			ok = strings.EqualFold(g.DisplayName, cond.Value.(string))
		case "externalid":
			ok = g.ExternalID == cond.Value
		}
		if !ok {
			return false
		}
	}
	return true
}

// page returns the [start, end) bounds of a 1-based page over n items.
func page(n, startIndex, count int) (start, end int) {
	start = min(max(startIndex-1, 0), n)
	end = min(start+max(count, 0), n)
	return start, end
}
