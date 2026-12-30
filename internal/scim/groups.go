package scim

import (
	"errors"
	"net/http"
	"strings"
)

func (h *Handler) createGroup(w http.ResponseWriter, r *http.Request) {
	g := &Group{}
	if err := decodeBody(w, r, g); err != nil {
		h.fail(w, r, err)
		return
	}
	if err := validateGroup(g); err != nil {
		h.fail(w, r, err)
		return
	}

	g.ID = NewID()
	created := now()
	g.Meta = &Meta{ResourceType: "Group", Created: created, LastModified: created}

	if err := h.store.CreateGroup(r.Context(), g); err != nil {
		h.fail(w, r, err)
		return
	}
	h.respondWithGroup(w, r, http.StatusCreated, g.ID)
}

func (h *Handler) getGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g, err := h.store.GetGroup(r.Context(), id)
	if err != nil {
		h.fail(w, r, groupError(err, id))
		return
	}
	w.Header().Set("ETag", etag(g.Version))
	if match := r.Header.Get("If-None-Match"); match != "" && etagMatches(match, g.Version) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if excludesMembers(r) {
		g.Members = nil
	}
	h.renderGroup(g)
	h.writeJSON(w, http.StatusOK, g)
}

func (h *Handler) listGroups(w http.ResponseWriter, r *http.Request) {
	q, err := parseQuery(r, groupFilterAttrs)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	groups, total, err := h.store.ListGroups(r.Context(), q, !excludesMembers(r))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	for _, g := range groups {
		h.renderGroup(g)
	}
	h.writeJSON(w, http.StatusOK, ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   q.StartIndex,
		ItemsPerPage: len(groups),
		Resources:    groups,
	})
}

func (h *Handler) replaceGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	replacement := &Group{}
	if err := decodeBody(w, r, replacement); err != nil {
		h.fail(w, r, err)
		return
	}
	if err := validateGroup(replacement); err != nil {
		h.fail(w, r, err)
		return
	}

	current, err := h.store.GetGroup(r.Context(), id)
	if err != nil {
		h.fail(w, r, groupError(err, id))
		return
	}
	if err := checkIfMatch(r, current.Version); err != nil {
		h.fail(w, r, err)
		return
	}

	replacement.ID = current.ID
	replacement.Meta = &Meta{ResourceType: "Group", Created: current.Meta.Created, LastModified: now()}
	if err := h.store.UpdateGroup(r.Context(), replacement, current.Version); err != nil {
		h.fail(w, r, groupError(err, id))
		return
	}
	h.respondWithGroup(w, r, http.StatusOK, id)
}

func (h *Handler) patchGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req PatchRequest
	if err := decodeBody(w, r, &req); err != nil {
		h.fail(w, r, err)
		return
	}
	if !hasSchema(req.Schemas, SchemaPatchOp) {
		h.fail(w, r, badRequest(typeInvalidSyntax, "schemas must contain %s", SchemaPatchOp))
		return
	}

	// Same retry rule as patchUser. It matters more here: an identity
	// provider pushing a group sends member additions in parallel.
	var err error
	for attempt := 0; attempt < patchAttempts; attempt++ {
		var version int64
		if version, err = h.patchGroupOnce(r, id, req.Operations); err == nil {
			// 204, not the patched group. RFC 7644 allows either, and
			// Microsoft's guidance for Entra ID asks for 204: echoing every
			// member of a large group after each single-member change is
			// wasted work on both sides. Okta accepts 204 as well.
			w.Header().Set("ETag", etag(version))
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if !errors.Is(err, ErrVersionMismatch) || r.Header.Get("If-Match") != "" {
			break
		}
	}
	h.fail(w, r, groupError(err, id))
}

// patchGroupOnce makes one read-modify-write attempt and returns the new version.
func (h *Handler) patchGroupOnce(r *http.Request, id string, ops []PatchOperation) (int64, error) {
	current, err := h.store.GetGroup(r.Context(), id)
	if err != nil {
		return 0, err
	}
	if err := checkIfMatch(r, current.Version); err != nil {
		return 0, err
	}

	doc, err := toDocument(current)
	if err != nil {
		return 0, err
	}
	if err := ApplyPatch(doc, ops); err != nil {
		return 0, err
	}
	patched := &Group{}
	if err := fromDocument(doc, patched); err != nil {
		return 0, err
	}
	// The schemas list describes the resource type; PATCH cannot change it.
	patched.Schemas = []string{SchemaGroup}
	if err := validateGroup(patched); err != nil {
		return 0, err
	}

	patched.ID = current.ID
	patched.Meta = &Meta{ResourceType: "Group", Created: current.Meta.Created, LastModified: now()}
	if err := h.store.UpdateGroup(r.Context(), patched, current.Version); err != nil {
		return 0, err
	}
	return patched.Version, nil
}

func (h *Handler) deleteGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if r.Header.Get("If-Match") != "" {
		current, err := h.store.GetGroup(r.Context(), id)
		if err != nil {
			h.fail(w, r, groupError(err, id))
			return
		}
		if err := checkIfMatch(r, current.Version); err != nil {
			h.fail(w, r, err)
			return
		}
	}
	if err := h.store.DeleteGroup(r.Context(), id); err != nil {
		h.fail(w, r, groupError(err, id))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// respondWithGroup re-reads the group after a write. The stored copy has
// what the request body does not: member display names and the new version.
func (h *Handler) respondWithGroup(w http.ResponseWriter, r *http.Request, status int, id string) {
	g, err := h.store.GetGroup(r.Context(), id)
	if err != nil {
		h.fail(w, r, groupError(err, id))
		return
	}
	h.renderGroup(g)
	if status == http.StatusCreated {
		w.Header().Set("Location", g.Meta.Location)
	}
	w.Header().Set("ETag", g.Meta.Version)
	h.writeJSON(w, status, g)
}

func validateGroup(g *Group) error {
	if !hasSchema(g.Schemas, SchemaGroup) {
		return badRequest(typeInvalidSyntax, "schemas must contain %s", SchemaGroup)
	}
	g.DisplayName = strings.TrimSpace(g.DisplayName)
	if g.DisplayName == "" {
		return badRequest(typeInvalidValue, "displayName is required")
	}
	g.Schemas = []string{SchemaGroup}

	// Keep one entry per member ID so the same user listed twice in a
	// request does not trip the primary key on the membership table.
	seen := map[string]bool{}
	members := g.Members[:0]
	for _, m := range g.Members {
		if m.Value == "" {
			return badRequest(typeInvalidValue, "every member needs a value")
		}
		if !seen[m.Value] {
			seen[m.Value] = true
			members = append(members, m)
		}
	}
	g.Members = members
	return nil
}

func (h *Handler) renderGroup(g *Group) {
	g.Meta.Location = h.baseURL + "/Groups/" + g.ID
	g.Meta.Version = etag(g.Version)
	for i := range g.Members {
		g.Members[i].Ref = h.baseURL + "/Users/" + g.Members[i].Value
		g.Members[i].Type = "User"
	}
}

func groupError(err error, id string) error {
	if errors.Is(err, ErrNotFound) {
		return notFound("Group", id)
	}
	return err
}
