package scim

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
)

func groupBody(displayName string, memberIDs ...string) map[string]any {
	members := make([]map[string]string, 0, len(memberIDs))
	for _, id := range memberIDs {
		members = append(members, map[string]string{"value": id})
	}
	return map[string]any{"schemas": []string{SchemaGroup}, "displayName": displayName, "members": members}
}

// sameIDs compares two ID lists without regard to order.
func sameIDs(got, want []string) bool {
	got, want = append([]string(nil), got...), append([]string(nil), want...)
	sort.Strings(got)
	sort.Strings(want)
	return strings.Join(got, ",") == strings.Join(want, ",")
}

func TestGroupLifecycle(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		alice := c.createUser("alice@example.com")
		bob := c.createUser("bob@example.com")
		carol := c.createUser("carol@example.com")

		created := c.do("POST", "/Groups", groupBody("Engineering", alice, bob)).wantStatus(t, http.StatusCreated)
		id := created.str("id")
		path := "/Groups/" + id
		if got := created.header.Get("Location"); got != c.base+path {
			t.Errorf("Location = %q, want %q", got, c.base+path)
		}
		if created.header.Get("ETag") != `W/"1"` || created.str("meta", "resourceType") != "Group" {
			t.Errorf("ETag %q, resourceType %q", created.header.Get("ETag"), created.str("meta", "resourceType"))
		}
		if !sameIDs(memberIDs(created), []string{alice, bob}) {
			t.Fatalf("members = %v, want alice and bob", memberIDs(created))
		}
		// Members come back enriched: a display name, a $ref and a type.
		for _, m := range created.body["members"].([]any) {
			member := m.(map[string]any)
			if member["type"] != "User" || member["$ref"] != c.base+"/Users/"+member["value"].(string) {
				t.Errorf("member not fully rendered: %v", member)
			}
			if display, _ := member["display"].(string); !strings.HasSuffix(display, "@example.com") {
				t.Errorf("member display = %q, want the userName", display)
			}
		}

		steps := []struct {
			name string
			ops  string
			want []string
		}{
			{"add a member the way Entra ID does", `[{"op": "Add", "path": "members", "value": [{"$ref": null, "value": "` + carol + `"}]}]`, []string{alice, bob, carol}},
			{"adding the same member again changes nothing", `[{"op": "add", "path": "members", "value": [{"value": "` + carol + `"}]}]`, []string{alice, bob, carol}},
			{"remove a member by filter", `[{"op": "remove", "path": "members[value eq \"` + bob + `\"]"}]`, []string{alice, carol}},
			{"Entra ID legacy removal", `[{"op": "Remove", "path": "members", "value": [{"value": "` + alice + `"}]}]`, []string{carol}},
			{"removing an absent member is not an error", `[{"op": "remove", "path": "members[value eq \"` + alice + `\"]"}]`, []string{carol}},
			{"add and remove in one request", `[{"op": "add", "path": "members", "value": [{"value": "` + alice + `"}, {"value": "` + bob + `"}]}, {"op": "remove", "path": "members[value eq \"` + carol + `\"]"}]`, []string{alice, bob}},
			{"replace the member list", `[{"op": "replace", "path": "members", "value": [{"value": "` + carol + `"}]}]`, []string{carol}},
			{"remove every member", `[{"op": "remove", "path": "members"}]`, nil},
		}
		for _, step := range steps {
			t.Run(step.name, func(t *testing.T) {
				// A group PATCH answers 204 with the new ETag and no body.
				patched := c.do("PATCH", path, patchBody(step.ops)).wantStatus(t, http.StatusNoContent)
				if patched.raw != "" {
					t.Errorf("204 response has a body: %s", patched.raw)
				}
				fetched := c.do("GET", path, nil).wantStatus(t, http.StatusOK)
				if !sameIDs(memberIDs(fetched), step.want) {
					t.Fatalf("stored members = %v, want %v", memberIDs(fetched), step.want)
				}
				if patched.header.Get("ETag") != fetched.header.Get("ETag") {
					t.Errorf("PATCH ETag %q differs from the stored version %q", patched.header.Get("ETag"), fetched.header.Get("ETag"))
				}
			})
		}

		// Okta renames a group with a path-less replace that also carries the id.
		c.do("PATCH", path, patchBody(`[{"op": "replace", "value": {"id": "`+id+`", "displayName": "Platform"}}]`)).wantStatus(t, http.StatusNoContent)
		if got := c.do("GET", path, nil).str("displayName"); got != "Platform" {
			t.Errorf("displayName = %q after an Okta style rename", got)
		}
		// Entra ID renames with a path.
		c.do("PATCH", path, patchBody(`[{"op": "Replace", "path": "displayName", "value": "Platform Eng"}]`)).wantStatus(t, http.StatusNoContent)
		if got := c.do("GET", path, nil).str("displayName"); got != "Platform Eng" {
			t.Errorf("displayName = %q after an Entra ID style rename", got)
		}

		replaced := c.do("PUT", path, groupBody("Platform Team", alice)).wantStatus(t, http.StatusOK)
		if replaced.str("displayName") != "Platform Team" || !sameIDs(memberIDs(replaced), []string{alice}) || replaced.str("id") != id {
			t.Errorf("PUT result: %s", replaced.raw)
		}

		c.do("DELETE", path, nil).wantStatus(t, http.StatusNoContent)
		c.do("GET", path, nil).wantError(t, http.StatusNotFound, "")
		c.do("DELETE", path, nil).wantError(t, http.StatusNotFound, "")
		c.do("PATCH", path, patchBody(`[{"op": "remove", "path": "members"}]`)).wantError(t, http.StatusNotFound, "")
		// Deleting a group does not delete its members.
		c.do("GET", "/Users/"+alice, nil).wantStatus(t, http.StatusOK)
	})
}

func TestGroupRejects(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		alice := c.createUser("alice@example.com")
		id := c.do("POST", "/Groups", groupBody("Engineering", alice)).wantStatus(t, http.StatusCreated).str("id")

		creates := []struct {
			name     string
			body     any
			wantType string
		}{
			{"displayName missing", `{"schemas": ["` + SchemaGroup + `"]}`, typeInvalidValue},
			{"schemas missing", `{"displayName": "X"}`, typeInvalidSyntax},
			{"member that does not exist", groupBody("X", "no-such-user"), typeInvalidValue},
			{"member without a value", `{"schemas": ["` + SchemaGroup + `"], "displayName": "X", "members": [{"display": "ghost"}]}`, typeInvalidValue},
			{"members of the wrong type", `{"schemas": ["` + SchemaGroup + `"], "displayName": "X", "members": "alice"}`, typeInvalidValue},
			{"body is not JSON", `{{`, typeInvalidSyntax},
		}
		for _, tc := range creates {
			t.Run("create with "+tc.name, func(t *testing.T) {
				c.do("POST", "/Groups", tc.body).wantError(t, http.StatusBadRequest, tc.wantType)
			})
		}

		t.Run("PATCH adding a member that does not exist", func(t *testing.T) {
			c.do("PATCH", "/Groups/"+id, patchBody(`[{"op": "add", "path": "members", "value": [{"value": "no-such-user"}]}]`)).
				wantError(t, http.StatusBadRequest, typeInvalidValue)
			// The failed PATCH left the group as it was.
			after := c.do("GET", "/Groups/"+id, nil)
			if !sameIDs(memberIDs(after), []string{alice}) || after.header.Get("ETag") != `W/"1"` {
				t.Fatalf("group changed by a rejected PATCH: %s", after.raw)
			}
		})
		// Entra ID matches groups by displayName, so it has to be unique.
		t.Run("displayName already used by another group", func(t *testing.T) {
			other := c.do("POST", "/Groups", groupBody("Sales")).wantStatus(t, http.StatusCreated).str("id")
			c.do("POST", "/Groups", groupBody("Sales")).wantError(t, http.StatusConflict, typeUniqueness)
			c.do("POST", "/Groups", groupBody("SALES")).wantError(t, http.StatusConflict, typeUniqueness)
			c.do("PUT", "/Groups/"+id, groupBody("sales", alice)).wantError(t, http.StatusConflict, typeUniqueness)
			c.do("PATCH", "/Groups/"+id, patchBody(`[{"op": "replace", "path": "displayName", "value": "Sales"}]`)).wantError(t, http.StatusConflict, typeUniqueness)
			// A deleted group's name can be used again.
			c.do("DELETE", "/Groups/"+other, nil).wantStatus(t, http.StatusNoContent)
			again := c.do("POST", "/Groups", groupBody("Sales")).wantStatus(t, http.StatusCreated).str("id")
			c.do("DELETE", "/Groups/"+again, nil).wantStatus(t, http.StatusNoContent)
			// The refused writes left the first group alone.
			if after := c.do("GET", "/Groups/"+id, nil); after.str("displayName") != "Engineering" || after.header.Get("ETag") != `W/"1"` {
				t.Fatalf("group changed by refused writes: %s", after.raw)
			}
		})
		t.Run("PATCH removing the required displayName", func(t *testing.T) {
			c.do("PATCH", "/Groups/"+id, patchBody(`[{"op": "remove", "path": "displayName"}]`)).wantError(t, http.StatusBadRequest, typeInvalidValue)
		})
		t.Run("stale If-Match", func(t *testing.T) {
			c.do("PATCH", "/Groups/"+id, patchBody(`[{"op": "replace", "value": {"displayName": "v2"}}]`), "If-Match", `W/"1"`).wantStatus(t, http.StatusNoContent)
			c.do("PATCH", "/Groups/"+id, patchBody(`[{"op": "replace", "value": {"displayName": "v3"}}]`), "If-Match", `W/"1"`).wantError(t, http.StatusPreconditionFailed, "")
			c.do("PUT", "/Groups/"+id, groupBody("v3"), "If-Match", `W/"1"`).wantError(t, http.StatusPreconditionFailed, "")
			c.do("DELETE", "/Groups/"+id, nil, "If-Match", `W/"1"`).wantError(t, http.StatusPreconditionFailed, "")
			if got := c.do("GET", "/Groups/"+id, nil, "If-None-Match", `W/"2"`).status; got != http.StatusNotModified {
				t.Fatalf("conditional GET status = %d, want 304", got)
			}
		})

		// The rejected creates must not have left partial groups behind.
		if total := c.do("GET", "/Groups", nil).body["totalResults"]; total != float64(1) {
			t.Fatalf("totalResults = %v, want 1", total)
		}
	})
}

func TestGroupMembershipFollowsUsers(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		alice := c.createUser("alice@example.com")
		bob := c.createUser("bob@example.com")
		id := c.do("POST", "/Groups", groupBody("Engineering", alice, bob, alice)).wantStatus(t, http.StatusCreated).str("id")

		// Alice was listed twice and must appear once.
		if got := memberIDs(c.do("GET", "/Groups/"+id, nil)); !sameIDs(got, []string{alice, bob}) {
			t.Fatalf("members = %v, want alice and bob once each", got)
		}

		// Deleting a user removes them from their groups.
		c.do("DELETE", "/Users/"+alice, nil).wantStatus(t, http.StatusNoContent)
		if got := memberIDs(c.do("GET", "/Groups/"+id, nil)); !sameIDs(got, []string{bob}) {
			t.Fatalf("members = %v after deleting alice, want only bob", got)
		}

		// A renamed user shows up under the new name.
		c.do("PATCH", "/Users/"+bob, patchBody(`[{"op": "replace", "path": "userName", "value": "robert@example.com"}]`)).wantStatus(t, http.StatusOK)
		members := c.do("GET", "/Groups/"+id, nil).body["members"].([]any)
		if display := members[0].(map[string]any)["display"]; display != "robert@example.com" {
			t.Fatalf("member display = %v, want the new userName", display)
		}
	})
}

func TestListGroups(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		alice := c.createUser("alice@example.com")
		c.do("POST", "/Groups", groupBody("Engineering", alice)).wantStatus(t, http.StatusCreated)
		c.do("POST", "/Groups", `{"schemas": ["`+SchemaGroup+`"], "displayName": "Sales", "externalId": "g-sales"}`).wantStatus(t, http.StatusCreated)
		c.do("POST", "/Groups", groupBody("Support")).wantStatus(t, http.StatusCreated)

		names := func(r response) string {
			var out []string
			for _, g := range r.resources(t) {
				out = append(out, g["displayName"].(string))
			}
			return strings.Join(out, ",")
		}

		all := c.do("GET", "/Groups", nil).wantStatus(t, http.StatusOK)
		if names(all) != "Engineering,Sales,Support" || all.body["totalResults"] != float64(3) {
			t.Fatalf("list = %s (total %v)", names(all), all.body["totalResults"])
		}
		if got := len(all.resources(t)[0]["members"].([]any)); got != 1 {
			t.Errorf("list did not include members: %s", all.raw)
		}

		cases := []struct {
			name  string
			query string
			want  string
		}{
			{"filter by displayName", "?filter=" + url.QueryEscape(`displayName eq "Sales"`), "Sales"},
			{"displayName is matched without regard to case", "?filter=" + url.QueryEscape(`displayName eq "SALES"`), "Sales"},
			{"the lookup Entra ID sends", "?excludedAttributes=members&filter=" + url.QueryEscape(`displayName eq "Engineering"`), "Engineering"},
			{"filter by externalId", "?filter=" + url.QueryEscape(`externalId eq "g-sales"`), "Sales"},
			{"filter matching nothing", "?filter=" + url.QueryEscape(`displayName eq "Nope"`), ""},
			{"second page", "?startIndex=2&count=1", "Sales"},
			{"filter and page together", "?count=1&filter=" + url.QueryEscape(`displayName eq "Support"`), "Support"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := names(c.do("GET", "/Groups"+tc.query, nil).wantStatus(t, http.StatusOK)); got != tc.want {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
			})
		}

		t.Run("excludedAttributes=members", func(t *testing.T) {
			list := c.do("GET", "/Groups?excludedAttributes=members", nil).wantStatus(t, http.StatusOK)
			if strings.Contains(list.raw, `"members"`) {
				t.Errorf("list still contains members: %s", list.raw)
			}
			id := list.resources(t)[0]["id"].(string)
			if one := c.do("GET", "/Groups/"+id+"?excludedAttributes=members", nil); strings.Contains(one.raw, `"members"`) {
				t.Errorf("single group still contains members: %s", one.raw)
			}
		})

		c.do("GET", "/Groups?filter="+url.QueryEscape(`userName eq "alice"`), nil).wantError(t, http.StatusBadRequest, typeInvalidFilter)
	})
}

// An identity provider pushing a group sends member additions in parallel,
// without If-Match. None may be lost.
func TestConcurrentMemberAddsAllApply(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		var users []string
		for i := 0; i < patchAttempts; i++ {
			users = append(users, c.createUser(fmt.Sprintf("user%d@example.com", i)))
		}
		id := c.do("POST", "/Groups", groupBody("Engineering")).wantStatus(t, http.StatusCreated).str("id")

		var wg sync.WaitGroup
		for _, user := range users {
			wg.Add(1)
			go func(user string) {
				defer wg.Done()
				body := patchBody(`[{"op": "add", "path": "members", "value": [{"value": "` + user + `"}]}]`)
				if status := c.do("PATCH", "/Groups/"+id, body).status; status != http.StatusNoContent {
					t.Errorf("adding %s: status %d", user, status)
				}
			}(user)
		}
		wg.Wait()

		if got := memberIDs(c.do("GET", "/Groups/"+id, nil)); !sameIDs(got, users) {
			t.Fatalf("group has %d members after %d parallel adds: a write was lost", len(got), len(users))
		}
	})
}
