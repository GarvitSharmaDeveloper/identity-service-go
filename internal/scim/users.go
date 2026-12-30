package scim

import (
	"errors"
	"net/http"
	"strings"
)

func (h *Handler) createUser(w http.ResponseWriter, r *http.Request) {
	// Unmarshal leaves fields that are absent from the JSON untouched, so
	// presetting Active makes "active" default to true, as SCIM clients expect.
	u := &User{Active: true}
	if err := decodeBody(w, r, u); err != nil {
		h.fail(w, r, err)
		return
	}
	if err := validateUser(u); err != nil {
		h.fail(w, r, err)
		return
	}

	u.ID = NewID()
	created := now()
	u.Meta = &Meta{ResourceType: "User", Created: created, LastModified: created}

	if err := h.store.CreateUser(r.Context(), u); err != nil {
		h.fail(w, r, err)
		return
	}
	h.renderUser(u)
	w.Header().Set("Location", u.Meta.Location)
	w.Header().Set("ETag", u.Meta.Version)
	h.writeJSON(w, http.StatusCreated, u)
}

func (h *Handler) getUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	u, err := h.store.GetUser(r.Context(), id)
	if err != nil {
		h.fail(w, r, userError(err, id))
		return
	}
	w.Header().Set("ETag", etag(u.Version))
	if match := r.Header.Get("If-None-Match"); match != "" && etagMatches(match, u.Version) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.renderUser(u)
	h.writeJSON(w, http.StatusOK, u)
}

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request) {
	q, err := parseQuery(r, userFilterAttrs)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	users, total, err := h.store.ListUsers(r.Context(), q)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	for _, u := range users {
		h.renderUser(u)
	}
	h.writeJSON(w, http.StatusOK, ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: total,
		StartIndex:   q.StartIndex,
		ItemsPerPage: len(users),
		Resources:    users,
	})
}

func (h *Handler) replaceUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	replacement := &User{Active: true}
	if err := decodeBody(w, r, replacement); err != nil {
		h.fail(w, r, err)
		return
	}
	if err := validateUser(replacement); err != nil {
		h.fail(w, r, err)
		return
	}

	current, err := h.store.GetUser(r.Context(), id)
	if err != nil {
		h.fail(w, r, userError(err, id))
		return
	}
	if err := checkIfMatch(r, current.Version); err != nil {
		h.fail(w, r, err)
		return
	}

	// id and meta.created are read-only: whatever the body says, they keep
	// their stored values.
	replacement.ID = current.ID
	replacement.Meta = &Meta{ResourceType: "User", Created: current.Meta.Created, LastModified: now()}

	if err := h.store.UpdateUser(r.Context(), replacement, current.Version); err != nil {
		h.fail(w, r, userError(err, id))
		return
	}
	h.renderUser(replacement)
	w.Header().Set("ETag", replacement.Meta.Version)
	h.writeJSON(w, http.StatusOK, replacement)
}

func (h *Handler) patchUser(w http.ResponseWriter, r *http.Request) {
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

	// Read, modify, write with a version check. When the client sent no
	// If-Match and another writer changed the user in between, start over
	// on the fresh copy instead of failing a request that had no
	// precondition. With If-Match, a mismatch is the client's answer.
	var err error
	for attempt := 0; attempt < patchAttempts; attempt++ {
		var patched *User
		patched, err = h.patchUserOnce(r, id, req.Operations)
		if err == nil {
			h.renderUser(patched)
			w.Header().Set("ETag", patched.Meta.Version)
			h.writeJSON(w, http.StatusOK, patched)
			return
		}
		if !errors.Is(err, ErrVersionMismatch) || r.Header.Get("If-Match") != "" {
			break
		}
	}
	h.fail(w, r, userError(err, id))
}

func (h *Handler) patchUserOnce(r *http.Request, id string, ops []PatchOperation) (*User, error) {
	current, err := h.store.GetUser(r.Context(), id)
	if err != nil {
		return nil, err
	}
	if err := checkIfMatch(r, current.Version); err != nil {
		return nil, err
	}

	doc, err := toDocument(current)
	if err != nil {
		return nil, err
	}
	if err := ApplyPatch(doc, ops); err != nil {
		return nil, err
	}
	patched := &User{}
	if err := fromDocument(doc, patched); err != nil {
		return nil, err
	}
	// The schemas list describes the resource type; PATCH cannot change it.
	// validateUser adds the extension URN back when the extension is present.
	patched.Schemas = []string{SchemaUser}
	if err := validateUser(patched); err != nil {
		return nil, err
	}

	patched.ID = current.ID
	patched.Meta = &Meta{ResourceType: "User", Created: current.Meta.Created, LastModified: now()}
	if err := h.store.UpdateUser(r.Context(), patched, current.Version); err != nil {
		return nil, err
	}
	return patched, nil
}

func (h *Handler) deleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if r.Header.Get("If-Match") != "" {
		current, err := h.store.GetUser(r.Context(), id)
		if err != nil {
			h.fail(w, r, userError(err, id))
			return
		}
		if err := checkIfMatch(r, current.Version); err != nil {
			h.fail(w, r, err)
			return
		}
	}
	if err := h.store.DeleteUser(r.Context(), id); err != nil {
		h.fail(w, r, userError(err, id))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// validateUser checks what the schema marks as required and normalises the
// schemas list.
func validateUser(u *User) error {
	if !hasSchema(u.Schemas, SchemaUser) {
		return badRequest(typeInvalidSyntax, "schemas must contain %s", SchemaUser)
	}
	u.UserName = strings.TrimSpace(u.UserName)
	if u.UserName == "" {
		return badRequest(typeInvalidValue, "userName is required")
	}
	// An extension with nothing in it is noise; drop it so the schemas
	// list only names schemas the resource really carries.
	if u.Enterprise != nil && *u.Enterprise == (EnterpriseUser{}) {
		u.Enterprise = nil
	}
	u.Schemas = []string{SchemaUser}
	if u.Enterprise != nil {
		u.Schemas = append(u.Schemas, SchemaEnterpriseUser)
	}
	return nil
}

// renderUser fills the attributes that depend on where the service is
// reachable and on the stored version.
func (h *Handler) renderUser(u *User) {
	u.Meta.Location = h.baseURL + "/Users/" + u.ID
	u.Meta.Version = etag(u.Version)
	if u.Enterprise != nil && u.Enterprise.Manager != nil && u.Enterprise.Manager.Value != "" {
		u.Enterprise.Manager.Ref = h.baseURL + "/Users/" + u.Enterprise.Manager.Value
	}
}

func userError(err error, id string) error {
	if errors.Is(err, ErrNotFound) {
		return notFound("User", id)
	}
	return err
}
