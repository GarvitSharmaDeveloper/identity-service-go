package web

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/oidc"
	"github.com/GarvitSharmaDeveloper/identity-service-go/internal/scim"
)

// The routes in this file sit behind requireBearer, so the verified claims
// are always present in the request context.

// whoami echoes what the service learned from the caller's access token.
func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value(claimsKey).(*oidc.Claims)
	writeJSON(w, http.StatusOK, map[string]any{
		"sub":        claims.Subject,
		"issuer":     claims.Issuer,
		"audience":   claims.Audience,
		"scopes":     claims.AllScopes(),
		"expires_at": claims.ExpiresAt.Time.UTC().Format(time.RFC3339),
	})
}

// directoryEntry is the read-only view of a provisioned user that the API
// exposes. It is deliberately narrower than the SCIM resource.
type directoryEntry struct {
	ID          string `json:"id"`
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
	Active      bool   `json:"active"`
}

func toDirectoryEntry(u *scim.User) directoryEntry {
	entry := directoryEntry{ID: u.ID, UserName: u.UserName, DisplayName: u.DisplayName, Active: u.Active}
	for _, e := range u.Emails {
		if entry.Email == "" || e.Primary {
			entry.Email = e.Value
		}
	}
	return entry
}

// directoryUsers lists the users the identity provider has provisioned
// through SCIM. It needs the directory.read scope.
func (s *Server) directoryUsers(w http.ResponseWriter, r *http.Request) {
	q := scim.Query{StartIndex: 1, Count: 50}
	if raw := r.URL.Query().Get("offset"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			oauthError(w, http.StatusBadRequest, "invalid_request", "offset must be a non-negative integer")
			return
		}
		q.StartIndex = n + 1
	}
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			oauthError(w, http.StatusBadRequest, "invalid_request", "limit must be between 1 and 200")
			return
		}
		q.Count = n
	}

	users, total, err := s.store.ListUsers(r.Context(), q)
	if err != nil {
		s.log.Error("list directory users", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "internal error")
		return
	}
	entries := make([]directoryEntry, 0, len(users))
	for _, u := range users {
		entries = append(entries, toDirectoryEntry(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "users": entries})
}

func (s *Server) directoryUser(w http.ResponseWriter, r *http.Request) {
	u, err := s.store.GetUser(r.Context(), r.PathValue("id"))
	if errors.Is(err, scim.ErrNotFound) {
		oauthError(w, http.StatusNotFound, "not_found", "no such user")
		return
	}
	if err != nil {
		s.log.Error("get directory user", "error", err)
		oauthError(w, http.StatusInternalServerError, "server_error", "internal error")
		return
	}
	writeJSON(w, http.StatusOK, toDirectoryEntry(u))
}
