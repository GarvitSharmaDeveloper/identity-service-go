package scim

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUserLifecycle(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)

		created := c.do("POST", "/Users", `{
			"schemas": ["`+SchemaUser+`", "`+SchemaEnterpriseUser+`"],
			"externalId": "00u1",
			"userName": "alice@example.com",
			"name": {"givenName": "Alice", "familyName": "Smith"},
			"emails": [{"value": "alice@example.com", "type": "work", "primary": true}],
			"password": "must-never-come-back",
			"`+SchemaEnterpriseUser+`": {"department": "Platform", "manager": {"value": "boss-1"}}
		}`).wantStatus(t, http.StatusCreated)

		id := created.str("id")
		if id == "" {
			t.Fatal("created user has no id")
		}
		location := c.base + "/Users/" + id
		if got := created.header.Get("Location"); got != location {
			t.Errorf("Location header = %q, want %q", got, location)
		}
		if got := created.str("meta", "location"); got != location {
			t.Errorf("meta.location = %q, want %q", got, location)
		}
		if got := created.header.Get("Content-Type"); got != ContentType {
			t.Errorf("Content-Type = %q, want %q", got, ContentType)
		}
		if got := created.str("meta", "resourceType"); got != "User" {
			t.Errorf("meta.resourceType = %q", got)
		}
		if _, err := time.Parse(time.RFC3339, created.str("meta", "created")); err != nil {
			t.Errorf("meta.created = %q is not an RFC 3339 timestamp", created.str("meta", "created"))
		}
		if created.body["active"] != true {
			t.Errorf("active = %v, want true by default", created.body["active"])
		}
		if strings.Contains(created.raw, "must-never-come-back") || strings.Contains(created.raw, "password") {
			t.Error("the password was echoed back")
		}
		if got := created.str(SchemaEnterpriseUser, "manager", "$ref"); got != c.base+"/Users/boss-1" {
			t.Errorf("manager $ref = %q", got)
		}

		fetched := c.do("GET", "/Users/"+id, nil).wantStatus(t, http.StatusOK)
		if fetched.str("userName") != "alice@example.com" || fetched.str("name", "familyName") != "Smith" ||
			fetched.str(SchemaEnterpriseUser, "department") != "Platform" || fetched.str("externalId") != "00u1" {
			t.Errorf("fetched user differs from what was created: %s", fetched.raw)
		}
		if fetched.str("meta", "created") != created.str("meta", "created") {
			t.Errorf("meta.created changed between create and read")
		}
		if strings.Contains(fetched.raw, "must-never-come-back") {
			t.Error("the password was stored and returned")
		}

		replaced := c.do("PUT", "/Users/"+id, `{
			"schemas": ["`+SchemaUser+`"],
			"id": "client-supplied-id-must-be-ignored",
			"userName": "alice.smith@example.com",
			"title": "Staff Engineer",
			"active": false
		}`).wantStatus(t, http.StatusOK)
		if replaced.str("id") != id {
			t.Errorf("PUT changed the id to %q", replaced.str("id"))
		}
		if replaced.str("meta", "created") != created.str("meta", "created") {
			t.Error("PUT changed meta.created")
		}
		if replaced.str("userName") != "alice.smith@example.com" || replaced.body["active"] != false {
			t.Errorf("PUT result: %s", replaced.raw)
		}
		// PUT replaces: attributes left out of the body are gone.
		for _, gone := range []string{"name", "emails", "externalId", SchemaEnterpriseUser} {
			if _, present := replaced.body[gone]; present {
				t.Errorf("PUT kept %q although the new representation omits it", gone)
			}
		}

		patched := c.do("PATCH", "/Users/"+id,
			patchBody(`[{"op": "replace", "value": {"active": true}}, {"op": "add", "path": "name.givenName", "value": "Alice"}]`)).
			wantStatus(t, http.StatusOK)
		if patched.body["active"] != true || patched.str("name", "givenName") != "Alice" || patched.str("title") != "Staff Engineer" {
			t.Errorf("PATCH result: %s", patched.raw)
		}

		c.do("DELETE", "/Users/"+id, nil).wantStatus(t, http.StatusNoContent)
		c.do("GET", "/Users/"+id, nil).wantError(t, http.StatusNotFound, "")
		c.do("DELETE", "/Users/"+id, nil).wantError(t, http.StatusNotFound, "")
		c.do("PUT", "/Users/"+id, userBody("x")).wantError(t, http.StatusNotFound, "")
		c.do("PATCH", "/Users/"+id, patchBody(`[{"op": "replace", "value": {"active": false}}]`)).wantError(t, http.StatusNotFound, "")
	})
}

func TestCreateUserRejects(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		c.createUser("taken@example.com")

		cases := []struct {
			name       string
			body       string
			wantStatus int
			wantType   string
		}{
			{"body is not JSON", `{"schemas": [`, 400, typeInvalidSyntax},
			{"empty body", ``, 400, typeInvalidSyntax},
			{"schemas missing", `{"userName": "a@example.com"}`, 400, typeInvalidSyntax},
			{"wrong schema", `{"schemas": ["` + SchemaGroup + `"], "userName": "a@example.com"}`, 400, typeInvalidSyntax},
			{"userName missing", `{"schemas": ["` + SchemaUser + `"]}`, 400, typeInvalidValue},
			{"userName blank", `{"schemas": ["` + SchemaUser + `"], "userName": "   "}`, 400, typeInvalidValue},
			{"userName of the wrong type", `{"schemas": ["` + SchemaUser + `"], "userName": 42}`, 400, typeInvalidValue},
			{"emails of the wrong type", `{"schemas": ["` + SchemaUser + `"], "userName": "a@example.com", "emails": "a@example.com"}`, 400, typeInvalidValue},
			{"active of the wrong type", `{"schemas": ["` + SchemaUser + `"], "userName": "a@example.com", "active": "yes"}`, 400, typeInvalidValue},
			{"userName already in use", `{"schemas": ["` + SchemaUser + `"], "userName": "taken@example.com"}`, 409, typeUniqueness},
			{"userName in use with different case", `{"schemas": ["` + SchemaUser + `"], "userName": "TAKEN@Example.com"}`, 409, typeUniqueness},
			{"body over the size limit", `{"schemas": ["` + SchemaUser + `"], "userName": "` + strings.Repeat("a", maxBodyBytes) + `"}`, 413, ""},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				c.do("POST", "/Users", tc.body).wantError(t, tc.wantStatus, tc.wantType)
			})
		}

		// None of the rejected requests may have left a user behind.
		list := c.do("GET", "/Users", nil).wantStatus(t, http.StatusOK)
		if total := list.body["totalResults"]; total != float64(1) {
			t.Fatalf("totalResults = %v after rejected creates, want 1", total)
		}
	})
}

func TestBearerTokenAuth(t *testing.T) {
	c := newClient(t, NewMemoryStore())

	cases := []struct {
		name          string
		authorization string
		wantStatus    int
	}{
		{"correct token", "Bearer " + testToken, http.StatusOK},
		{"scheme is case-insensitive", "bearer " + testToken, http.StatusOK},
		{"no header", "", http.StatusUnauthorized},
		{"wrong token", "Bearer wrong-token-0123456789abcdef0000", http.StatusUnauthorized},
		{"prefix of the token", "Bearer " + testToken[:len(testToken)-1], http.StatusUnauthorized},
		{"token with a suffix", "Bearer " + testToken + "x", http.StatusUnauthorized},
		{"empty token", "Bearer ", http.StatusUnauthorized},
		{"Basic scheme", "Basic " + testToken, http.StatusUnauthorized},
		{"token without a scheme", testToken, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c.token = "" // set the header by hand below
			var headers []string
			if tc.authorization != "" {
				headers = []string{"Authorization", tc.authorization}
			}
			// Every endpoint is behind the token, discovery included.
			for _, path := range []string{"/Users", "/Groups", "/ServiceProviderConfig"} {
				resp := c.do("GET", path, nil, headers...)
				if tc.wantStatus == http.StatusOK {
					resp.wantStatus(t, http.StatusOK)
					continue
				}
				resp.wantError(t, http.StatusUnauthorized, "")
				if got := resp.header.Get("WWW-Authenticate"); !strings.HasPrefix(got, "Bearer") {
					t.Errorf("WWW-Authenticate = %q, want a Bearer challenge", got)
				}
			}
		})
	}
}

func TestListUsersFilter(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		alice := c.createUser("alice@example.com", "externalId", "ext-alice", "displayName", "Alice Smith")
		c.createUser("bob@example.com", "externalId", "ext-bob", "displayName", "Bob O'Brien")
		carol := c.createUser("carol@example.com", "externalId", "ext-carol")
		c.do("PATCH", "/Users/"+carol, patchBody(`[{"op": "replace", "value": {"active": false}}]`)).wantStatus(t, http.StatusOK)

		cases := []struct {
			name   string
			filter string
			want   []string // expected userNames, in order
		}{
			{"userName eq", `userName eq "alice@example.com"`, []string{"alice@example.com"}},
			{"userName is matched without regard to case", `userName eq "ALICE@EXAMPLE.COM"`, []string{"alice@example.com"}},
			{"externalId eq", `externalId eq "ext-bob"`, []string{"bob@example.com"}},
			{"externalId is case-sensitive", `externalId eq "EXT-BOB"`, nil},
			{"id eq", `id eq "` + alice + `"`, []string{"alice@example.com"}},
			{"displayName with an apostrophe", `displayName eq "Bob O'Brien"`, []string{"bob@example.com"}},
			{"displayName is matched without regard to case", `displayName eq "alice SMITH"`, []string{"alice@example.com"}},
			{"active eq false", `active eq false`, []string{"carol@example.com"}},
			{"active eq true", `active eq true`, []string{"alice@example.com", "bob@example.com"}},
			{"and, both true", `userName eq "alice@example.com" and externalId eq "ext-alice"`, []string{"alice@example.com"}},
			{"and, second false", `userName eq "alice@example.com" and externalId eq "ext-bob"`, nil},
			{"and with a boolean", `userName eq "carol@example.com" and active eq true`, nil},
			{"no such user", `userName eq "nobody@example.com"`, nil},
			{"URN-qualified attribute", `urn:ietf:params:scim:schemas:core:2.0:User:userName eq "bob@example.com"`, []string{"bob@example.com"}},
			{"SQL injection attempt is just a value", `userName eq "x' OR '1'='1"`, nil},
			{"SQL comment attempt is just a value", `userName eq "alice@example.com'; DROP TABLE scim_users; --"`, nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resp := c.do("GET", "/Users?filter="+url.QueryEscape(tc.filter), nil).wantStatus(t, http.StatusOK)
				var got []string
				for _, u := range resp.resources(t) {
					got = append(got, u["userName"].(string))
				}
				if strings.Join(got, ",") != strings.Join(tc.want, ",") {
					t.Fatalf("filter %s matched %v, want %v", tc.filter, got, tc.want)
				}
				if total := resp.body["totalResults"]; total != float64(len(tc.want)) {
					t.Errorf("totalResults = %v, want %d", total, len(tc.want))
				}
				schemas, _ := resp.body["schemas"].([]any)
				if len(schemas) != 1 || schemas[0] != SchemaListResponse {
					t.Errorf("schemas = %v", resp.body["schemas"])
				}
				// An empty result must be "Resources": [], which clients
				// iterate over, not null.
				if len(tc.want) == 0 && !strings.Contains(resp.raw, `"Resources":[]`) {
					t.Errorf("empty result is not an empty array: %s", resp.raw)
				}
			})
		}

		rejected := []struct {
			name   string
			filter string
		}{
			{"unsupported operator", `userName co "alice"`},
			{"or", `userName eq "a" or userName eq "b"`},
			{"grouping", `(userName eq "a")`},
			{"value path", `emails[type eq "work"]`},
			{"attribute that cannot be filtered", `title eq "Engineer"`},
			{"unknown attribute", `shoeSize eq "42"`},
			{"boolean attribute compared with a string", `active eq "true"`},
			{"string attribute compared with a boolean", `userName eq true`},
			{"unterminated string", `userName eq "alice`},
			{"missing value", `userName eq`},
		}
		for _, tc := range rejected {
			t.Run("rejects "+tc.name, func(t *testing.T) {
				c.do("GET", "/Users?filter="+url.QueryEscape(tc.filter), nil).wantError(t, http.StatusBadRequest, typeInvalidFilter)
			})
		}

		// The injection attempts above must not have changed anything.
		if total := c.do("GET", "/Users", nil).body["totalResults"]; total != float64(3) {
			t.Fatalf("totalResults = %v after the filter tests, want 3", total)
		}
	})
}

func TestListUsersPagination(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		const total = 25
		var createdOrder []string
		for i := 0; i < total; i++ {
			createdOrder = append(createdOrder, c.createUser(fmt.Sprintf("user%02d@example.com", i)))
		}

		cases := []struct {
			name          string
			query         string
			wantItems     int
			wantStartIdx  int
			wantFirstUser int // index into createdOrder, -1 when no items
		}{
			{"defaults", "", 25, 1, 0},
			{"first page", "?startIndex=1&count=10", 10, 1, 0},
			{"second page", "?startIndex=11&count=10", 10, 11, 10},
			{"last, short page", "?startIndex=21&count=10", 5, 21, 20},
			{"startIndex past the end", "?startIndex=26&count=10", 0, 26, -1},
			{"startIndex 0 is treated as 1", "?startIndex=0&count=3", 3, 1, 0},
			{"negative startIndex is treated as 1", "?startIndex=-5&count=3", 3, 1, 0},
			{"count 0 returns only the total", "?count=0", 0, 1, -1},
			{"negative count is treated as 0", "?count=-1", 0, 1, -1},
			{"count above the maximum is capped", "?count=100000", 25, 1, 0},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				resp := c.do("GET", "/Users"+tc.query, nil).wantStatus(t, http.StatusOK)
				items := resp.resources(t)
				if len(items) != tc.wantItems {
					t.Fatalf("got %d resources, want %d", len(items), tc.wantItems)
				}
				if got := resp.body["totalResults"]; got != float64(total) {
					t.Errorf("totalResults = %v, want %d regardless of the page", got, total)
				}
				if got := resp.body["itemsPerPage"]; got != float64(tc.wantItems) {
					t.Errorf("itemsPerPage = %v, want %d", got, tc.wantItems)
				}
				if got := resp.body["startIndex"]; got != float64(tc.wantStartIdx) {
					t.Errorf("startIndex = %v, want %d", got, tc.wantStartIdx)
				}
				if tc.wantFirstUser >= 0 && items[0]["id"] != createdOrder[tc.wantFirstUser] {
					t.Errorf("first resource is %v, want the user created at position %d", items[0]["userName"], tc.wantFirstUser)
				}
			})
		}

		t.Run("pages are disjoint, complete and in creation order", func(t *testing.T) {
			var walked []string
			for start := 1; start <= total; start += 7 {
				resp := c.do("GET", fmt.Sprintf("/Users?startIndex=%d&count=7", start), nil).wantStatus(t, http.StatusOK)
				for _, u := range resp.resources(t) {
					walked = append(walked, u["id"].(string))
				}
			}
			if strings.Join(walked, ",") != strings.Join(createdOrder, ",") {
				t.Fatalf("walking the pages gave %d users in a different order than they were created", len(walked))
			}
		})

		for _, bad := range []string{"?count=ten", "?startIndex=first"} {
			t.Run("rejects "+bad, func(t *testing.T) {
				c.do("GET", "/Users"+bad, nil).wantError(t, http.StatusBadRequest, typeInvalidValue)
			})
		}
	})
}

func TestUserETags(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		created := c.do("POST", "/Users", userBody("alice@example.com")).wantStatus(t, http.StatusCreated)
		id := created.str("id")
		path := "/Users/" + id

		v1 := created.header.Get("ETag")
		if v1 != `W/"1"` {
			t.Fatalf("ETag of a new user = %q, want W/\"1\"", v1)
		}
		if created.str("meta", "version") != v1 {
			t.Errorf("meta.version = %q, ETag header = %q; they must agree", created.str("meta", "version"), v1)
		}

		// Conditional GET.
		notModified := c.do("GET", path, nil, "If-None-Match", v1)
		if notModified.status != http.StatusNotModified || notModified.raw != "" {
			t.Fatalf("GET with a matching If-None-Match: status %d, body %q; want 304 and no body", notModified.status, notModified.raw)
		}
		c.do("GET", path, nil, "If-None-Match", `W/"999"`).wantStatus(t, http.StatusOK)

		// A write with the current version succeeds and moves the version on.
		patch := patchBody(`[{"op": "replace", "path": "title", "value": "Engineer"}]`)
		patched := c.do("PATCH", path, patch, "If-Match", v1).wantStatus(t, http.StatusOK)
		v2 := patched.header.Get("ETag")
		if v2 != `W/"2"` {
			t.Fatalf("ETag after one update = %q, want W/\"2\"", v2)
		}

		// The old version is now stale for every kind of write.
		c.do("PATCH", path, patch, "If-Match", v1).wantError(t, http.StatusPreconditionFailed, "")
		c.do("PUT", path, userBody("alice@example.com"), "If-Match", v1).wantError(t, http.StatusPreconditionFailed, "")
		c.do("DELETE", path, nil, "If-Match", v1).wantError(t, http.StatusPreconditionFailed, "")

		// None of the refused writes changed anything.
		current := c.do("GET", path, nil).wantStatus(t, http.StatusOK)
		if current.header.Get("ETag") != v2 || current.str("title") != "Engineer" {
			t.Fatalf("resource changed by refused writes: ETag %q, body %s", current.header.Get("ETag"), current.raw)
		}

		// Accepted forms of the header.
		c.do("PUT", path, userBody("alice@example.com"), "If-Match", `"2"`).wantStatus(t, http.StatusOK) // strong form
		c.do("PATCH", path, patch, "If-Match", `W/"1", W/"3"`).wantStatus(t, http.StatusOK)              // list
		c.do("PATCH", path, patch, "If-Match", `*`).wantStatus(t, http.StatusOK)                         // any version
		c.do("DELETE", path, nil, "If-Match", `W/"5"`).wantStatus(t, http.StatusNoContent)
	})
}

// Several writers hold the same version; only one may win.
func TestConcurrentConditionalWritesHaveOneWinner(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		id := c.createUser("alice@example.com")

		const writers = 8
		statuses := make([]int, writers)
		var wg sync.WaitGroup
		for i := 0; i < writers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				body := patchBody(fmt.Sprintf(`[{"op": "replace", "path": "title", "value": "writer-%d"}]`, i))
				statuses[i] = c.do("PATCH", "/Users/"+id, body, "If-Match", `W/"1"`).status
			}(i)
		}
		wg.Wait()

		won, refused := 0, 0
		for _, status := range statuses {
			switch status {
			case http.StatusOK:
				won++
			case http.StatusPreconditionFailed:
				refused++
			}
		}
		if won != 1 || refused != writers-1 {
			t.Fatalf("statuses %v: want exactly one 200 and %d 412s", statuses, writers-1)
		}
		if got := c.do("GET", "/Users/"+id, nil).header.Get("ETag"); got != `W/"2"` {
			t.Fatalf("ETag = %q after one winning write, want W/\"2\"", got)
		}
	})
}

// Writers that send no If-Match are retried on the fresh copy, so parallel
// PATCHes to different attributes all land.
func TestConcurrentUnconditionalPatchesAllApply(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		id := c.createUser("alice@example.com")

		attrs := []string{"title", "nickName", "userType", "locale", "timezone"}
		if len(attrs) > patchAttempts {
			t.Fatalf("test uses %d writers but the handler only retries %d times", len(attrs), patchAttempts)
		}
		var wg sync.WaitGroup
		for _, attr := range attrs {
			wg.Add(1)
			go func(attr string) {
				defer wg.Done()
				body := patchBody(fmt.Sprintf(`[{"op": "replace", "path": %q, "value": "set-%s"}]`, attr, attr))
				if status := c.do("PATCH", "/Users/"+id, body).status; status != http.StatusOK {
					t.Errorf("PATCH %s: status %d", attr, status)
				}
			}(attr)
		}
		wg.Wait()

		final := c.do("GET", "/Users/"+id, nil).wantStatus(t, http.StatusOK)
		for _, attr := range attrs {
			if got := final.str(attr); got != "set-"+attr {
				t.Errorf("%s = %q: an update was lost", attr, got)
			}
		}
		if got := final.header.Get("ETag"); got != fmt.Sprintf(`W/"%d"`, len(attrs)+1) {
			t.Errorf("ETag = %q, want version %d", got, len(attrs)+1)
		}
	})
}

func TestPatchUserOverHTTP(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		c.createUser("taken@example.com")
		id := c.createUser("alice@example.com")
		path := "/Users/" + id

		t.Run("Entra ID style sequence", func(t *testing.T) {
			resp := c.do("PATCH", path, patchBody(`[
				{"op": "Add", "path": "emails[type eq \"work\"].value", "value": "alice@corp.example"},
				{"op": "Add", "path": "name.givenName", "value": "Alice"},
				{"op": "Add", "path": "`+SchemaEnterpriseUser+`:department", "value": "Platform"},
				{"op": "Replace", "path": "active", "value": "False"}
			]`)).wantStatus(t, http.StatusOK)

			if resp.body["active"] != false || resp.str("name", "givenName") != "Alice" ||
				resp.str(SchemaEnterpriseUser, "department") != "Platform" {
				t.Fatalf("patched user: %s", resp.raw)
			}
			emails, _ := resp.body["emails"].([]any)
			if len(emails) != 1 || emails[0].(map[string]any)["value"] != "alice@corp.example" {
				t.Fatalf("emails = %v", resp.body["emails"])
			}
			// The extension appeared, so its URN must be listed.
			if !strings.Contains(resp.raw, `"schemas":["`+SchemaUser+`","`+SchemaEnterpriseUser+`"]`) {
				t.Errorf("schemas not updated for the extension: %s", resp.raw)
			}
			// And the change is durable, not just in the response.
			if again := c.do("GET", path, nil); again.str(SchemaEnterpriseUser, "department") != "Platform" {
				t.Errorf("patch was not stored: %s", again.raw)
			}
		})

		t.Run("read-only attributes are ignored", func(t *testing.T) {
			resp := c.do("PATCH", path, patchBody(`[{"op": "replace", "value": {"id": "hijacked", "meta": {"created": "1999-01-01T00:00:00Z"}}}]`)).
				wantStatus(t, http.StatusOK)
			if resp.str("id") != id || strings.HasPrefix(resp.str("meta", "created"), "1999") {
				t.Fatalf("PATCH changed a read-only attribute: %s", resp.raw)
			}
		})

		rejected := []struct {
			name       string
			body       string
			wantStatus int
			wantType   string
		}{
			{"PatchOp schema missing", `{"Operations": [{"op": "replace", "path": "title", "value": "x"}]}`, 400, typeInvalidSyntax},
			{"no operations", patchBody(`[]`), 400, typeInvalidSyntax},
			{"unknown op", patchBody(`[{"op": "upsert", "path": "title", "value": "x"}]`), 400, typeInvalidSyntax},
			{"remove without a path", patchBody(`[{"op": "remove"}]`), 400, typeNoTarget},
			{"invalid path", patchBody(`[{"op": "replace", "path": "emails[type eq", "value": "x"}]`), 400, typeInvalidPath},
			{"value of the wrong type", patchBody(`[{"op": "replace", "path": "active", "value": "maybe"}]`), 400, typeInvalidValue},
			{"list where a string belongs", patchBody(`[{"op": "replace", "path": "title", "value": ["a", "b"]}]`), 400, typeInvalidValue},
			{"removing the required userName", patchBody(`[{"op": "remove", "path": "userName"}]`), 400, typeInvalidValue},
			{"userName that is taken", patchBody(`[{"op": "replace", "path": "userName", "value": "Taken@example.com"}]`), 409, typeUniqueness},
			{"body is not JSON", `{"schemas": `, 400, typeInvalidSyntax},
		}
		before := c.do("GET", path, nil)
		for _, tc := range rejected {
			t.Run("rejects "+tc.name, func(t *testing.T) {
				c.do("PATCH", path, tc.body).wantError(t, tc.wantStatus, tc.wantType)
			})
		}
		// A rejected PATCH is all-or-nothing: nothing was applied.
		after := c.do("GET", path, nil)
		if after.header.Get("ETag") != before.header.Get("ETag") || after.raw != before.raw {
			t.Fatalf("a rejected PATCH changed the user:\nbefore %s\nafter  %s", before.raw, after.raw)
		}

		t.Run("failed operation rolls back earlier operations in the same request", func(t *testing.T) {
			c.do("PATCH", path, patchBody(`[
				{"op": "replace", "path": "title", "value": "should not stick"},
				{"op": "replace", "path": "active", "value": "maybe"}
			]`)).wantError(t, 400, typeInvalidValue)
			if got := c.do("GET", path, nil).str("title"); got != "" {
				t.Fatalf("title = %q: the first operation was applied although the request failed", got)
			}
		})
	})
}

func TestReplaceUserRejects(t *testing.T) {
	eachStore(t, func(t *testing.T, store Store) {
		c := newClient(t, store)
		c.createUser("taken@example.com")
		id := c.createUser("alice@example.com")

		c.do("PUT", "/Users/"+id, userBody("taken@example.com")).wantError(t, http.StatusConflict, typeUniqueness)
		c.do("PUT", "/Users/"+id, `{"schemas": ["`+SchemaUser+`"]}`).wantError(t, http.StatusBadRequest, typeInvalidValue)
		c.do("PUT", "/Users/"+id, `not json`).wantError(t, http.StatusBadRequest, typeInvalidSyntax)

		// Replacing a user with its own userName is not a conflict.
		c.do("PUT", "/Users/"+id, userBody("ALICE@example.com")).wantStatus(t, http.StatusOK)
	})
}

func TestDiscoveryEndpoints(t *testing.T) {
	c := newClient(t, NewMemoryStore())

	config := c.do("GET", "/ServiceProviderConfig", nil).wantStatus(t, http.StatusOK)
	for feature, want := range map[string]bool{"patch": true, "filter": true, "etag": true, "bulk": false, "sort": false, "changePassword": false} {
		got := config.body[feature].(map[string]any)["supported"]
		if got != want {
			t.Errorf("ServiceProviderConfig %s.supported = %v, want %v", feature, got, want)
		}
	}

	types := c.do("GET", "/ResourceTypes", nil).wantStatus(t, http.StatusOK)
	if got := len(types.resources(t)); got != 2 {
		t.Errorf("ResourceTypes lists %d types, want 2", got)
	}
	if got := c.do("GET", "/ResourceTypes/User", nil).wantStatus(t, http.StatusOK).str("schema"); got != SchemaUser {
		t.Errorf("ResourceTypes/User schema = %q", got)
	}
	c.do("GET", "/ResourceTypes/Device", nil).wantError(t, http.StatusNotFound, "")

	schemas := c.do("GET", "/Schemas", nil).wantStatus(t, http.StatusOK)
	if got := len(schemas.resources(t)); got != 3 {
		t.Errorf("Schemas lists %d schemas, want 3", got)
	}
	for _, urn := range []string{SchemaUser, SchemaGroup, SchemaEnterpriseUser} {
		if got := c.do("GET", "/Schemas/"+urn, nil).wantStatus(t, http.StatusOK).str("id"); got != urn {
			t.Errorf("Schemas/%s id = %q", urn, got)
		}
	}
	c.do("GET", "/Schemas/urn:example:nope", nil).wantError(t, http.StatusNotFound, "")

	// Paths outside the API still answer with a SCIM error body.
	c.do("GET", "/Devices", nil).wantError(t, http.StatusNotFound, "")
	c.do("POST", "/Bulk", `{}`).wantError(t, http.StatusNotFound, "")
}
