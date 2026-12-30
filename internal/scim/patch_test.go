package scim

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

const enterpriseURN = SchemaEnterpriseUser

// parseJSON decodes a JSON literal used as a test fixture.
func parseJSON(t *testing.T, raw string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("bad fixture %s: %v", raw, err)
	}
	return doc
}

func parseOps(t *testing.T, raw string) []PatchOperation {
	t.Helper()
	var ops []PatchOperation
	if err := json.Unmarshal([]byte(raw), &ops); err != nil {
		t.Fatalf("bad operations %s: %v", raw, err)
	}
	return ops
}

const userDoc = `{
	"userName": "alice@example.com",
	"active": true,
	"title": "Engineer",
	"name": {"givenName": "Alice", "familyName": "Smith"},
	"emails": [
		{"value": "alice@example.com", "type": "work", "primary": true},
		{"value": "alice@home.example", "type": "home"}
	]
}`

const groupDoc = `{
	"displayName": "Engineering",
	"members": [{"value": "u1"}, {"value": "u2"}, {"value": "u3"}]
}`

func TestApplyPatch(t *testing.T) {
	cases := []struct {
		name string
		doc  string
		ops  string
		want string // the document afterwards
	}{
		// --- shapes real identity providers send ---
		{
			name: "Okta deactivation: replace without a path",
			doc:  userDoc,
			ops:  `[{"op": "replace", "value": {"active": false}}]`,
			want: `{"userName": "alice@example.com", "active": false, "title": "Engineer",
				"name": {"givenName": "Alice", "familyName": "Smith"},
				"emails": [{"value": "alice@example.com", "type": "work", "primary": true}, {"value": "alice@home.example", "type": "home"}]}`,
		},
		{
			name: "Entra ID deactivation: capitalised op and a string boolean",
			doc:  `{"userName": "a", "active": true}`,
			ops:  `[{"op": "Replace", "path": "active", "value": "False"}]`,
			want: `{"userName": "a", "active": false}`,
		},
		{
			name: "Entra ID: replace through a filter that matches nothing creates the element",
			doc:  `{"userName": "a"}`,
			ops:  `[{"op": "Add", "path": "emails[type eq \"work\"].value", "value": "a@example.com"}]`,
			want: `{"userName": "a", "emails": [{"type": "work", "value": "a@example.com"}]}`,
		},
		{
			name: "Entra ID: enterprise attribute addressed by URN path",
			doc:  `{"userName": "a"}`,
			ops:  `[{"op": "Add", "path": "` + enterpriseURN + `:department", "value": "Platform"}]`,
			want: `{"userName": "a", "` + enterpriseURN + `": {"department": "Platform"}}`,
		},
		{
			name: "Entra ID: manager sent as a bare ID string",
			doc:  `{"userName": "a"}`,
			ops:  `[{"op": "Add", "path": "` + enterpriseURN + `:manager", "value": "u-manager"}]`,
			want: `{"userName": "a", "` + enterpriseURN + `": {"manager": {"value": "u-manager"}}}`,
		},
		{
			name: "Entra ID: no path, full paths as keys of the value",
			doc:  `{"userName": "a", "name": {"givenName": "A"}}`,
			ops: `[{"op": "Replace", "value": {"name.familyName": "Smith", "title": "Lead",
				"` + enterpriseURN + `:employeeNumber": "E42"}}]`,
			want: `{"userName": "a", "name": {"givenName": "A", "familyName": "Smith"}, "title": "Lead",
				"` + enterpriseURN + `": {"employeeNumber": "E42"}}`,
		},
		{
			name: "Entra ID legacy: remove members listed in the value",
			doc:  groupDoc,
			ops:  `[{"op": "Remove", "path": "members", "value": [{"value": "u2"}]}]`,
			want: `{"displayName": "Engineering", "members": [{"value": "u1"}, {"value": "u3"}]}`,
		},

		// --- RFC 7644 section 3.5.2 ---
		{
			name: "replace a simple attribute",
			doc:  userDoc,
			ops:  `[{"op": "replace", "path": "title", "value": "Staff Engineer"}]`,
			want: `{"userName": "alice@example.com", "active": true, "title": "Staff Engineer",
				"name": {"givenName": "Alice", "familyName": "Smith"},
				"emails": [{"value": "alice@example.com", "type": "work", "primary": true}, {"value": "alice@home.example", "type": "home"}]}`,
		},
		{
			name: "attribute names in paths are case-insensitive",
			doc:  `{"userName": "a", "title": "x"}`,
			ops:  `[{"op": "replace", "path": "USERNAME", "value": "b"}, {"op": "replace", "path": "Title", "value": "y"}]`,
			want: `{"userName": "b", "title": "y"}`,
		},
		{
			name: "replace a sub-attribute",
			doc:  `{"userName": "a", "name": {"givenName": "Alice", "familyName": "Smith"}}`,
			ops:  `[{"op": "replace", "path": "name.familyName", "value": "Jones"}]`,
			want: `{"userName": "a", "name": {"givenName": "Alice", "familyName": "Jones"}}`,
		},
		{
			name: "sub-attribute of a complex attribute that does not exist yet",
			doc:  `{"userName": "a"}`,
			ops:  `[{"op": "add", "path": "name.givenName", "value": "Alice"}]`,
			want: `{"userName": "a", "name": {"givenName": "Alice"}}`,
		},
		{
			name: "add merges into a complex attribute",
			doc:  `{"userName": "a", "name": {"givenName": "Alice"}}`,
			ops:  `[{"op": "add", "path": "name", "value": {"familyName": "Smith"}}]`,
			want: `{"userName": "a", "name": {"givenName": "Alice", "familyName": "Smith"}}`,
		},
		{
			name: "replace swaps a complex attribute wholesale",
			doc:  `{"userName": "a", "name": {"givenName": "Alice"}}`,
			ops:  `[{"op": "replace", "path": "name", "value": {"familyName": "Smith"}}]`,
			want: `{"userName": "a", "name": {"familyName": "Smith"}}`,
		},
		{
			name: "add appends to a multi-valued attribute",
			doc:  `{"userName": "a", "emails": [{"value": "a@x.example", "type": "work"}]}`,
			ops:  `[{"op": "add", "path": "emails", "value": [{"value": "a@y.example", "type": "home"}]}]`,
			want: `{"userName": "a", "emails": [{"value": "a@x.example", "type": "work"}, {"value": "a@y.example", "type": "home"}]}`,
		},
		{
			name: "replace swaps a multi-valued attribute wholesale",
			doc:  `{"userName": "a", "emails": [{"value": "a@x.example", "type": "work"}]}`,
			ops:  `[{"op": "replace", "path": "emails", "value": [{"value": "a@y.example", "type": "home"}]}]`,
			want: `{"userName": "a", "emails": [{"value": "a@y.example", "type": "home"}]}`,
		},
		{
			name: "replace one element selected by a filter",
			doc:  userDoc,
			ops:  `[{"op": "replace", "path": "emails[type eq \"home\"].value", "value": "new@home.example"}]`,
			want: `{"userName": "alice@example.com", "active": true, "title": "Engineer",
				"name": {"givenName": "Alice", "familyName": "Smith"},
				"emails": [{"value": "alice@example.com", "type": "work", "primary": true}, {"value": "new@home.example", "type": "home"}]}`,
		},
		{
			name: "filter on a boolean sub-attribute",
			doc:  userDoc,
			ops:  `[{"op": "replace", "path": "emails[primary eq true].value", "value": "primary@example.com"}]`,
			want: `{"userName": "alice@example.com", "active": true, "title": "Engineer",
				"name": {"givenName": "Alice", "familyName": "Smith"},
				"emails": [{"value": "primary@example.com", "type": "work", "primary": true}, {"value": "alice@home.example", "type": "home"}]}`,
		},
		{
			name: "remove a simple attribute",
			doc:  `{"userName": "a", "title": "Engineer"}`,
			ops:  `[{"op": "remove", "path": "title"}]`,
			want: `{"userName": "a"}`,
		},
		{
			name: "remove a sub-attribute",
			doc:  `{"userName": "a", "name": {"givenName": "Alice", "familyName": "Smith"}}`,
			ops:  `[{"op": "remove", "path": "name.givenName"}]`,
			want: `{"userName": "a", "name": {"familyName": "Smith"}}`,
		},
		{
			name: "remove one element selected by a filter",
			doc:  `{"userName": "a", "emails": [{"value": "w", "type": "work"}, {"value": "h", "type": "home"}]}`,
			ops:  `[{"op": "remove", "path": "emails[type eq \"work\"]"}]`,
			want: `{"userName": "a", "emails": [{"value": "h", "type": "home"}]}`,
		},
		{
			name: "removing the last element removes the attribute",
			doc:  `{"userName": "a", "emails": [{"value": "w", "type": "work"}]}`,
			ops:  `[{"op": "remove", "path": "emails[type eq \"work\"]"}]`,
			want: `{"userName": "a"}`,
		},
		{
			name: "remove something that is already absent succeeds",
			doc:  `{"userName": "a"}`,
			ops:  `[{"op": "remove", "path": "title"}, {"op": "remove", "path": "emails[type eq \"work\"]"}, {"op": "remove", "path": "name.givenName"}]`,
			want: `{"userName": "a"}`,
		},
		{
			name: "remove the whole enterprise extension",
			doc:  `{"userName": "a", "` + enterpriseURN + `": {"department": "Platform"}}`,
			ops:  `[{"op": "remove", "path": "` + enterpriseURN + `"}]`,
			want: `{"userName": "a"}`,
		},
		{
			name: "core URN prefix on a path is accepted",
			doc:  `{"userName": "a"}`,
			ops:  `[{"op": "replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:title", "value": "Lead"}]`,
			want: `{"userName": "a", "title": "Lead"}`,
		},
		{
			name: "operations apply in order",
			doc:  `{"userName": "a"}`,
			ops:  `[{"op": "add", "path": "title", "value": "one"}, {"op": "replace", "path": "title", "value": "two"}]`,
			want: `{"userName": "a", "title": "two"}`,
		},
		{
			name: "unknown attribute is carried in the document and dropped on decode",
			doc:  `{"userName": "a"}`,
			ops:  `[{"op": "replace", "value": {"password": "hunter2"}}]`,
			want: `{"userName": "a", "password": "hunter2"}`,
		},

		// --- group membership ---
		{
			name: "add members",
			doc:  groupDoc,
			ops:  `[{"op": "add", "path": "members", "value": [{"value": "u4"}, {"value": "u5"}]}]`,
			want: `{"displayName": "Engineering", "members": [{"value": "u1"}, {"value": "u2"}, {"value": "u3"}, {"value": "u4"}, {"value": "u5"}]}`,
		},
		{
			name: "adding an existing member is a no-op",
			doc:  groupDoc,
			ops:  `[{"op": "add", "path": "members", "value": [{"value": "u2"}]}]`,
			want: groupDoc,
		},
		{
			name: "add members to a group that has none",
			doc:  `{"displayName": "Empty"}`,
			ops:  `[{"op": "add", "path": "members", "value": [{"value": "u1"}]}]`,
			want: `{"displayName": "Empty", "members": [{"value": "u1"}]}`,
		},
		{
			name: "remove one member by filter",
			doc:  groupDoc,
			ops:  `[{"op": "remove", "path": "members[value eq \"u2\"]"}]`,
			want: `{"displayName": "Engineering", "members": [{"value": "u1"}, {"value": "u3"}]}`,
		},
		{
			name: "remove all members",
			doc:  groupDoc,
			ops:  `[{"op": "remove", "path": "members"}]`,
			want: `{"displayName": "Engineering"}`,
		},
		{
			name: "replace the member list",
			doc:  groupDoc,
			ops:  `[{"op": "replace", "path": "members", "value": [{"value": "u9"}]}]`,
			want: `{"displayName": "Engineering", "members": [{"value": "u9"}]}`,
		},
		{
			name: "Okta group rename: replace without a path",
			doc:  groupDoc,
			ops:  `[{"op": "replace", "value": {"displayName": "Platform Engineering"}}]`,
			want: `{"displayName": "Platform Engineering", "members": [{"value": "u1"}, {"value": "u2"}, {"value": "u3"}]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := parseJSON(t, tc.doc)
			if err := ApplyPatch(doc, parseOps(t, tc.ops)); err != nil {
				t.Fatalf("ApplyPatch: %v", err)
			}
			if want := parseJSON(t, tc.want); !reflect.DeepEqual(doc, want) {
				got, _ := json.MarshalIndent(doc, "", "  ")
				t.Fatalf("document after patch:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

func TestApplyPatchRejects(t *testing.T) {
	cases := []struct {
		name     string
		ops      string
		wantType string
	}{
		{"no operations", `[]`, typeInvalidSyntax},
		{"unknown op", `[{"op": "move", "path": "title", "value": "x"}]`, typeInvalidSyntax},
		{"missing op", `[{"path": "title", "value": "x"}]`, typeInvalidSyntax},
		{"remove without a path", `[{"op": "remove"}]`, typeNoTarget},
		{"replace without a path and a non-object value", `[{"op": "replace", "value": "x"}]`, typeInvalidSyntax},
		{"add with a path and no value", `[{"op": "add", "path": "title"}]`, typeInvalidValue},
		{"unbalanced bracket", `[{"op": "replace", "path": "emails[type eq \"work\".value", "value": "x"}]`, typeInvalidPath},
		{"bad filter inside a path", `[{"op": "replace", "path": "emails[type co \"work\"].value", "value": "x"}]`, typeInvalidPath},
		{"junk after the bracket", `[{"op": "replace", "path": "emails[type eq \"work\"]value", "value": "x"}]`, typeInvalidPath},
		{"path with illegal characters", `[{"op": "replace", "path": "ti tle", "value": "x"}]`, typeInvalidPath},
		{"empty path segment", `[{"op": "replace", "path": "name.", "value": "x"}]`, typeInvalidPath},
		{"filtered path without sub-attribute needs an object", `[{"op": "replace", "path": "emails[type eq \"work\"]", "value": "x"}]`, typeInvalidValue},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ApplyPatch(parseJSON(t, userDoc), parseOps(t, tc.ops))
			var scimErr *Error
			if !errors.As(err, &scimErr) {
				t.Fatalf("error = %v, want a SCIM error", err)
			}
			if scimErr.Status != 400 || scimErr.ScimType != tc.wantType {
				t.Fatalf("error = %d %s, want 400 %s", scimErr.Status, scimErr.ScimType, tc.wantType)
			}
		})
	}
}

func TestCanonicalNamesCoverEveryJSONField(t *testing.T) {
	for _, name := range []string{"userName", "externalId", "displayName", "givenName", "familyName",
		"phoneNumbers", "streetAddress", "postalCode", "employeeNumber", "manager", "members", "$ref"} {
		if got := canonicalName(name); got != name {
			t.Errorf("canonicalName(%q) = %q", name, got)
		}
	}
	if got := canonicalName("USERNAME"); got != "userName" {
		t.Errorf("canonicalName(USERNAME) = %q, want userName", got)
	}
	if got := canonicalName("notAnAttribute"); got != "notAnAttribute" {
		t.Errorf("unknown names must pass through unchanged, got %q", got)
	}
}
