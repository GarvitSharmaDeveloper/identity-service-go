package scim

import (
	"context"
	"errors"
	"regexp"
	"sync"
	"testing"
)

func newTestUser(userName string) *User {
	created := now()
	return &User{
		Schemas:  []string{SchemaUser},
		ID:       NewID(),
		UserName: userName,
		Active:   true,
		Meta:     &Meta{ResourceType: "User", Created: created, LastModified: created},
	}
}

// The contract every Store must honour, checked directly rather than
// through HTTP so a failure points at the store.
func TestStoreContract(t *testing.T) {
	ctx := context.Background()

	eachStore(t, func(t *testing.T, store Store) {
		t.Run("create assigns version 1 and get returns an equal copy", func(t *testing.T) {
			u := newTestUser("contract-create@example.com")
			u.Name = &Name{GivenName: "Con", FamilyName: "Tract"}
			u.Emails = []MultiValue{{Value: "contract-create@example.com", Type: "work", Primary: true}}
			if err := store.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			if u.Version != 1 {
				t.Fatalf("Version = %d after create, want 1", u.Version)
			}
			got, err := store.GetUser(ctx, u.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.UserName != u.UserName || got.Name.FamilyName != "Tract" || len(got.Emails) != 1 || !got.Emails[0].Primary {
				t.Fatalf("stored user differs: %+v", got)
			}
			if !got.Meta.Created.Equal(u.Meta.Created) || got.Meta.ResourceType != "User" {
				t.Fatalf("meta = %+v, want created %v", got.Meta, u.Meta.Created)
			}
		})

		t.Run("returned values are copies", func(t *testing.T) {
			u := newTestUser("contract-copy@example.com")
			u.Name = &Name{GivenName: "Original"}
			if err := store.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			// Mutating what the caller holds must not reach the store.
			u.Name.GivenName = "Mutated after create"
			first, _ := store.GetUser(ctx, u.ID)
			first.Name.GivenName = "Mutated after get"
			second, _ := store.GetUser(ctx, u.ID)
			if second.Name.GivenName != "Original" {
				t.Fatalf("stored name = %q: the store shares memory with its callers", second.Name.GivenName)
			}
		})

		t.Run("userName is unique without regard to case", func(t *testing.T) {
			if err := store.CreateUser(ctx, newTestUser("Contract-Unique@example.com")); err != nil {
				t.Fatal(err)
			}
			err := store.CreateUser(ctx, newTestUser("contract-unique@EXAMPLE.com"))
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("error = %v, want ErrConflict", err)
			}
		})

		t.Run("update checks the version", func(t *testing.T) {
			u := newTestUser("contract-version@example.com")
			if err := store.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			u.Title = "first"
			if err := store.UpdateUser(ctx, u, 1); err != nil {
				t.Fatal(err)
			}
			if u.Version != 2 {
				t.Fatalf("Version = %d after one update, want 2", u.Version)
			}
			u.Title = "stale write"
			if err := store.UpdateUser(ctx, u, 1); !errors.Is(err, ErrVersionMismatch) {
				t.Fatalf("stale update: error = %v, want ErrVersionMismatch", err)
			}
			got, _ := store.GetUser(ctx, u.ID)
			if got.Title != "first" || got.Version != 2 {
				t.Fatalf("after a refused update: title %q, version %d", got.Title, got.Version)
			}
		})

		t.Run("update can rename and frees the old userName", func(t *testing.T) {
			u := newTestUser("contract-old-name@example.com")
			if err := store.CreateUser(ctx, u); err != nil {
				t.Fatal(err)
			}
			u.UserName = "contract-new-name@example.com"
			if err := store.UpdateUser(ctx, u, 1); err != nil {
				t.Fatal(err)
			}
			if err := store.CreateUser(ctx, newTestUser("contract-old-name@example.com")); err != nil {
				t.Fatalf("old userName not released: %v", err)
			}
			if err := store.CreateUser(ctx, newTestUser("contract-new-name@example.com")); !errors.Is(err, ErrConflict) {
				t.Fatalf("new userName not reserved: error = %v", err)
			}
		})

		t.Run("update to a taken userName conflicts", func(t *testing.T) {
			a, b := newTestUser("contract-a@example.com"), newTestUser("contract-b@example.com")
			if err := store.CreateUser(ctx, a); err != nil {
				t.Fatal(err)
			}
			if err := store.CreateUser(ctx, b); err != nil {
				t.Fatal(err)
			}
			b.UserName = "CONTRACT-A@example.com"
			if err := store.UpdateUser(ctx, b, 1); !errors.Is(err, ErrConflict) {
				t.Fatalf("error = %v, want ErrConflict", err)
			}
		})

		t.Run("missing resources", func(t *testing.T) {
			ghost := newTestUser("contract-ghost@example.com")
			if _, err := store.GetUser(ctx, ghost.ID); !errors.Is(err, ErrNotFound) {
				t.Errorf("GetUser: error = %v, want ErrNotFound", err)
			}
			if err := store.UpdateUser(ctx, ghost, 1); !errors.Is(err, ErrNotFound) {
				t.Errorf("UpdateUser: error = %v, want ErrNotFound", err)
			}
			if err := store.DeleteUser(ctx, ghost.ID); !errors.Is(err, ErrNotFound) {
				t.Errorf("DeleteUser: error = %v, want ErrNotFound", err)
			}
			if _, err := store.GetGroup(ctx, "no-such-group"); !errors.Is(err, ErrNotFound) {
				t.Errorf("GetGroup: error = %v, want ErrNotFound", err)
			}
			if err := store.DeleteGroup(ctx, "no-such-group"); !errors.Is(err, ErrNotFound) {
				t.Errorf("DeleteGroup: error = %v, want ErrNotFound", err)
			}
		})

		t.Run("group members must exist", func(t *testing.T) {
			created := now()
			g := &Group{
				Schemas:     []string{SchemaGroup},
				ID:          NewID(),
				DisplayName: "Contract",
				Members:     []Member{{Value: "no-such-user"}},
				Meta:        &Meta{ResourceType: "Group", Created: created, LastModified: created},
			}
			if err := store.CreateGroup(ctx, g); !errors.Is(err, ErrInvalidMember) {
				t.Fatalf("error = %v, want ErrInvalidMember", err)
			}
			// The failed create must not leave an empty group behind.
			if _, err := store.GetGroup(ctx, g.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("group exists after a failed create: %v", err)
			}
		})

		if err := store.Ping(ctx); err != nil {
			t.Errorf("Ping: %v", err)
		}
	})
}

func TestNewID(t *testing.T) {
	// 8-4-4-4-12 hex digits, version nibble 7, variant bits 10.
	pattern := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

	seen := map[string]bool{}
	for i := 0; i < 10000; i++ {
		id := NewID()
		if !pattern.MatchString(id) {
			t.Fatalf("NewID() = %q is not a version 7 UUID", id)
		}
		if seen[id] {
			t.Fatalf("NewID() returned %q twice", id)
		}
		seen[id] = true
	}

}

// IDs must be strictly increasing even when many are made in the same
// millisecond: "ORDER BY id" is the pagination order.
func TestNewIDIsMonotonic(t *testing.T) {
	previous := NewID()
	for i := 0; i < 50000; i++ {
		id := NewID()
		if id <= previous {
			t.Fatalf("ID %d (%s) does not sort after its predecessor (%s)", i, id, previous)
		}
		previous = id
	}
}

func TestNewIDConcurrent(t *testing.T) {
	const goroutines, perGoroutine = 8, 2000
	results := make(chan string, goroutines*perGoroutine)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				results <- NewID()
			}
		}()
	}
	wg.Wait()
	close(results)

	seen := map[string]bool{}
	for id := range results {
		if seen[id] {
			t.Fatalf("NewID() returned %q to two goroutines", id)
		}
		seen[id] = true
	}
}

func TestETagMatches(t *testing.T) {
	cases := []struct {
		header  string
		version int64
		want    bool
	}{
		{`W/"3"`, 3, true},
		{`"3"`, 3, true},
		{`3`, 3, true},
		{`*`, 3, true},
		{`W/"2", W/"3"`, 3, true},
		{` W/"3" `, 3, true},
		{`W/"2"`, 3, false},
		{`W/"33"`, 3, false},
		{`W/"2", W/"4"`, 3, false},
		{`garbage`, 3, false},
		{``, 3, false},
	}
	for _, tc := range cases {
		if got := etagMatches(tc.header, tc.version); got != tc.want {
			t.Errorf("etagMatches(%q, %d) = %v, want %v", tc.header, tc.version, got, tc.want)
		}
	}
}
