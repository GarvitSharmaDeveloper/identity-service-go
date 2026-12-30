package main

import (
	"bytes"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
)

const (
	scimUserSchema     = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimEnterpriseURN  = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	scimPatchOpSchema  = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	measuredReads      = 20_000
	measuredFilters    = 10_000
	measuredPatches    = 10_000
	measuredCreates    = 2_000
	randomSeed         = 20261220 // fixed, so every run touches the same users
	bulkProvisionUsers = 10_000
)

// scimBench drives the SCIM API and remembers the users it created.
type scimBench struct {
	client      *http.Client
	base        string
	token       string
	concurrency int
	ids         []string // ids[i] is the user named userName(i)
}

func userName(i int) string { return fmt.Sprintf("user%06d@bench.example", i) }

// userJSON is the kind of user an identity provider sends: core
// attributes, one email and the enterprise extension.
func userJSON(i int) []byte {
	return []byte(fmt.Sprintf(`{
  "schemas": [%q, %q],
  "externalId": "00u%09d",
  "userName": %q,
  "name": {"givenName": "User", "familyName": "Number%06d"},
  "displayName": "User Number%06d",
  "emails": [{"value": %q, "type": "work", "primary": true}],
  "active": true,
  %q: {"department": "Dept%02d", "employeeNumber": "E%06d"}
}`, scimUserSchema, scimEnterpriseURN, i, userName(i), i, i, userName(i), scimEnterpriseURN, i%40, i))
}

func (b *scimBench) request(method, path string, body []byte) (*http.Request, error) {
	req, err := http.NewRequest(method, b.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+b.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	return req, nil
}

// create POSTs users [from, to) and records their IDs.
func (b *scimBench) create(name, description string, from, to int) (Result, error) {
	if len(b.ids) < to {
		b.ids = append(b.ids, make([]string, to-len(b.ids))...)
	}
	return measure(name, description, to-from, b.concurrency, func(i int) error {
		index := from + i
		req, err := b.request(http.MethodPost, "/Users", userJSON(index))
		if err != nil {
			return err
		}
		var created struct {
			ID string `json:"id"`
		}
		if err := expectStatus(b.client, req, http.StatusCreated, &created); err != nil {
			return err
		}
		// Each index is written by exactly one worker, so no lock is needed.
		b.ids[index] = created.ID
		return nil
	})
}

// measureAt runs the read, filter, PATCH and create steps with exactly
// loaded users in the database when it starts.
func (b *scimBench) measureAt(loaded int) ([]Result, error) {
	label := fmt.Sprintf("%dk", loaded/1000)
	// The same pseudo-random sequence of users for every run.
	rng := rand.New(rand.NewSource(randomSeed))
	pick := func(n int) []int {
		picks := make([]int, n)
		for i := range picks {
			picks[i] = rng.Intn(loaded)
		}
		return picks
	}
	var results []Result

	reads := pick(measuredReads)
	read, err := measure("scim_read_"+label,
		fmt.Sprintf("GET /Users/{id}, random users, %d users loaded", loaded),
		measuredReads, b.concurrency, func(i int) error {
			req, err := b.request(http.MethodGet, "/Users/"+b.ids[reads[i]], nil)
			if err != nil {
				return err
			}
			return expectStatus(b.client, req, http.StatusOK, nil)
		})
	if err != nil {
		return nil, err
	}
	printResult(read)
	results = append(results, read)

	filters := pick(measuredFilters)
	filter, err := measure("scim_filter_"+label,
		fmt.Sprintf(`GET /Users?filter=userName eq "...", random users, %d users loaded`, loaded),
		measuredFilters, b.concurrency, func(i int) error {
			query := url.Values{"filter": {fmt.Sprintf("userName eq %q", userName(filters[i]))}}
			req, err := b.request(http.MethodGet, "/Users?"+query.Encode(), nil)
			if err != nil {
				return err
			}
			var list struct {
				TotalResults int `json:"totalResults"`
			}
			if err := expectStatus(b.client, req, http.StatusOK, &list); err != nil {
				return err
			}
			if list.TotalResults != 1 {
				return fmt.Errorf("filter for %s matched %d users, want 1", userName(filters[i]), list.TotalResults)
			}
			return nil
		})
	if err != nil {
		return nil, err
	}
	printResult(filter)
	results = append(results, filter)

	patches := pick(measuredPatches)
	patch, err := measure("scim_patch_"+label,
		fmt.Sprintf("PATCH /Users/{id} toggling active (the deactivate call), random users, %d users loaded", loaded),
		measuredPatches, b.concurrency, func(i int) error {
			body := fmt.Sprintf(`{"schemas": [%q], "Operations": [{"op": "replace", "value": {"active": %t}}]}`,
				scimPatchOpSchema, i%2 == 0)
			req, err := b.request(http.MethodPatch, "/Users/"+b.ids[patches[i]], []byte(body))
			if err != nil {
				return err
			}
			return expectStatus(b.client, req, http.StatusOK, nil)
		})
	if err != nil {
		return nil, err
	}
	printResult(patch)
	results = append(results, patch)

	create, err := b.create("scim_create_"+label,
		fmt.Sprintf("POST /Users, %d users loaded at the start", loaded), loaded, loaded+measuredCreates)
	if err != nil {
		return nil, err
	}
	printResult(create)
	return append(results, create), nil
}

func benchSCIM(client *http.Client, opts options) ([]Result, error) {
	b := &scimBench{client: client, base: opts.appURL + "/scim/v2", token: opts.scimToken, concurrency: opts.concurrency}

	// The run must start from an empty database, or "N users loaded" is wrong.
	req, err := b.request(http.MethodGet, "/Users?count=0", nil)
	if err != nil {
		return nil, err
	}
	var list struct {
		TotalResults int `json:"totalResults"`
	}
	if err := expectStatus(client, req, http.StatusOK, &list); err != nil {
		return nil, err
	}
	if list.TotalResults != 0 {
		return nil, fmt.Errorf("the database already holds %d users; the benchmark needs an empty one", list.TotalResults)
	}

	var results []Result
	loaded := 0
	for _, size := range opts.sizes {
		// The first 10,000 creates are themselves a measurement: the time
		// an identity provider's initial sync of 10,000 users would take.
		if loaded == 0 && size >= bulkProvisionUsers {
			bulk, err := b.create("scim_bulk_provision_10k",
				"Provision 10,000 users into an empty database, one POST /Users each", 0, bulkProvisionUsers)
			if err != nil {
				return nil, err
			}
			printResult(bulk)
			results = append(results, bulk)
			loaded = bulkProvisionUsers
		}
		if loaded < size {
			fmt.Printf("  loading users %d..%d (not measured)\n", loaded, size)
			if _, err := b.create("load", "", loaded, size); err != nil {
				return nil, err
			}
			loaded = size
		}
		measured, err := b.measureAt(loaded)
		if err != nil {
			return nil, err
		}
		results = append(results, measured...)
		loaded += measuredCreates
	}
	return results, nil
}
