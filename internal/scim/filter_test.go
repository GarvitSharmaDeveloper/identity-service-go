package scim

import (
	"errors"
	"reflect"
	"testing"
)

func TestParseFilter(t *testing.T) {
	cases := []struct {
		name   string
		filter string
		want   []Condition
	}{
		{
			name:   "the lookup Okta and Entra ID send before creating a user",
			filter: `userName eq "alice@example.com"`,
			want:   []Condition{{Attr: "username", Value: "alice@example.com"}},
		},
		{
			name:   "externalId",
			filter: `externalId eq "00u1abcd"`,
			want:   []Condition{{Attr: "externalid", Value: "00u1abcd"}},
		},
		{
			name:   "attribute names and operators are case-insensitive",
			filter: `USERNAME EQ "alice"`,
			want:   []Condition{{Attr: "username", Value: "alice"}},
		},
		{
			name:   "two conditions joined by and",
			filter: `userName eq "alice" and active eq true`,
			want:   []Condition{{Attr: "username", Value: "alice"}, {Attr: "active", Value: true}},
		},
		{
			name:   "three conditions",
			filter: `userName eq "a" AND externalId eq "b" and active eq false`,
			want:   []Condition{{Attr: "username", Value: "a"}, {Attr: "externalid", Value: "b"}, {Attr: "active", Value: false}},
		},
		{
			name:   "core schema URN prefix",
			filter: `urn:ietf:params:scim:schemas:core:2.0:User:userName eq "alice"`,
			want:   []Condition{{Attr: "username", Value: "alice"}},
		},
		{
			name:   "sub-attribute path",
			filter: `name.familyName eq "Smith"`,
			want:   []Condition{{Attr: "name.familyname", Value: "Smith"}},
		},
		{
			name:   "escaped quote inside the value",
			filter: `displayName eq "Alice \"Al\" Smith"`,
			want:   []Condition{{Attr: "displayname", Value: `Alice "Al" Smith`}},
		},
		{
			name:   "the word and inside a string is not a joiner",
			filter: `displayName eq "salt and pepper"`,
			want:   []Condition{{Attr: "displayname", Value: "salt and pepper"}},
		},
		{
			name:   "SQL metacharacters stay inside the value",
			filter: `userName eq "x' OR '1'='1"`,
			want:   []Condition{{Attr: "username", Value: "x' OR '1'='1"}},
		},
		{
			name:   "number value",
			filter: `employeeCount eq 42`,
			want:   []Condition{{Attr: "employeecount", Value: float64(42)}},
		},
		{
			name:   "extra spaces",
			filter: `  userName   eq   "alice"  `,
			want:   []Condition{{Attr: "username", Value: "alice"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseFilter(tc.filter)
			if err != nil {
				t.Fatalf("ParseFilter(%q): %v", tc.filter, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseFilter(%q) = %#v, want %#v", tc.filter, got, tc.want)
			}
		})
	}
}

func TestParseFilterRejects(t *testing.T) {
	cases := []struct {
		name   string
		filter string
	}{
		{"empty", ``},
		{"attribute only", `userName`},
		{"no value", `userName eq`},
		{"unquoted string value", `userName eq alice`},
		{"unterminated string", `userName eq "alice`},
		{"unknown operator", `userName equals "alice"`},
		{"contains is not supported", `userName co "ali"`},
		{"starts-with is not supported", `userName sw "ali"`},
		{"present is not supported", `title pr`},
		{"or is not supported", `userName eq "a" or userName eq "b"`},
		{"not is not supported", `not userName eq "a"`},
		{"grouping is not supported", `(userName eq "a")`},
		{"value path is not supported", `emails[type eq "work"]`},
		{"trailing and", `userName eq "a" and`},
		{"junk after a condition", `userName eq "a" userName eq "b"`},
		{"keyword as attribute", `and eq "a"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseFilter(tc.filter)
			var scimErr *Error
			if !errors.As(err, &scimErr) {
				t.Fatalf("ParseFilter(%q) = %#v, %v; want a SCIM error", tc.filter, got, err)
			}
			if scimErr.Status != 400 || scimErr.ScimType != typeInvalidFilter {
				t.Fatalf("error = %d %s, want 400 invalidFilter", scimErr.Status, scimErr.ScimType)
			}
		})
	}
}
