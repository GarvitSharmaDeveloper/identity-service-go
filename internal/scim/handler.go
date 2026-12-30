package scim

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPageSize = 100
	maxPageSize     = 200
	maxBodyBytes    = 1 << 20
	// patchAttempts bounds the read-modify-write retry loop used when a
	// client did not send If-Match and another writer got in between. A
	// writer only has to retry when someone else succeeded in the meantime,
	// so up to this many concurrent writers on one resource all succeed.
	patchAttempts = 5
)

// Handler serves the SCIM API under BasePath.
type Handler struct {
	store     Store
	baseURL   string // absolute URL of the SCIM root, used for meta.location
	tokenHash [sha256.Size]byte
	log       *slog.Logger
	mux       *http.ServeMux
}

// BasePath is where the SCIM API is mounted.
const BasePath = "/scim/v2"

// NewHandler builds the SCIM handler. publicURL is the externally visible
// base URL of the service, without the SCIM path.
func NewHandler(store Store, publicURL, bearerToken string, log *slog.Logger) *Handler {
	h := &Handler{
		store:     store,
		baseURL:   strings.TrimRight(publicURL, "/") + BasePath,
		tokenHash: sha256.Sum256([]byte(bearerToken)),
		log:       log,
		mux:       http.NewServeMux(),
	}

	h.mux.HandleFunc("GET "+BasePath+"/ServiceProviderConfig", h.serviceProviderConfig)
	h.mux.HandleFunc("GET "+BasePath+"/ResourceTypes", h.resourceTypes)
	h.mux.HandleFunc("GET "+BasePath+"/ResourceTypes/{name}", h.resourceType)
	h.mux.HandleFunc("GET "+BasePath+"/Schemas", h.schemas)
	h.mux.HandleFunc("GET "+BasePath+"/Schemas/{urn}", h.schema)

	h.mux.HandleFunc("POST "+BasePath+"/Users", h.createUser)
	h.mux.HandleFunc("GET "+BasePath+"/Users", h.listUsers)
	h.mux.HandleFunc("GET "+BasePath+"/Users/{id}", h.getUser)
	h.mux.HandleFunc("PUT "+BasePath+"/Users/{id}", h.replaceUser)
	h.mux.HandleFunc("PATCH "+BasePath+"/Users/{id}", h.patchUser)
	h.mux.HandleFunc("DELETE "+BasePath+"/Users/{id}", h.deleteUser)

	h.mux.HandleFunc("POST "+BasePath+"/Groups", h.createGroup)
	h.mux.HandleFunc("GET "+BasePath+"/Groups", h.listGroups)
	h.mux.HandleFunc("GET "+BasePath+"/Groups/{id}", h.getGroup)
	h.mux.HandleFunc("PUT "+BasePath+"/Groups/{id}", h.replaceGroup)
	h.mux.HandleFunc("PATCH "+BasePath+"/Groups/{id}", h.patchGroup)
	h.mux.HandleFunc("DELETE "+BasePath+"/Groups/{id}", h.deleteGroup)

	// Everything else under the SCIM root still gets a SCIM error body,
	// not the mux's plain-text 404.
	h.mux.HandleFunc(BasePath+"/", func(w http.ResponseWriter, r *http.Request) {
		h.fail(w, r, &Error{Status: http.StatusNotFound, Detail: "no SCIM endpoint at " + r.Method + " " + r.URL.Path})
	})
	return h
}

// ServeHTTP authenticates the request and dispatches it.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		h.fail(w, r, &Error{Status: http.StatusUnauthorized, Detail: "missing or invalid bearer token"})
		return
	}
	h.mux.ServeHTTP(w, r)
}

// authorized checks the static bearer token the identity provider's SCIM
// connector is configured with.
func (h *Handler) authorized(r *http.Request) bool {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return false
	}
	// Hash first so both inputs have the same length, then compare in
	// constant time. A plain == leaks how many leading bytes matched.
	got := sha256.Sum256([]byte(strings.TrimSpace(token)))
	return subtle.ConstantTimeCompare(got[:], h.tokenHash[:]) == 1
}

// --- request helpers ---

// decodeBody reads a JSON body into dst and maps decoding problems onto
// the SCIM error types.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) error {
	body := http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(body).Decode(dst); err != nil {
		var typeErr *json.UnmarshalTypeError
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &typeErr):
			return badRequest(typeInvalidValue, "attribute %q has the wrong type", typeErr.Field)
		case errors.As(err, &tooLarge):
			return &Error{Status: http.StatusRequestEntityTooLarge, Detail: "request body too large"}
		default:
			return badRequest(typeInvalidSyntax, "request body is not valid JSON")
		}
	}
	return nil
}

// parseQuery reads filter, startIndex and count (RFC 7644 section 3.4.2).
func parseQuery(r *http.Request, filterable map[string]string) (Query, error) {
	q := Query{StartIndex: 1, Count: defaultPageSize}
	params := r.URL.Query()

	if filter := params.Get("filter"); filter != "" {
		conditions, err := ParseFilter(filter)
		if err != nil {
			return q, err
		}
		if err := validateFilter(conditions, filterable); err != nil {
			return q, err
		}
		q.Filter = conditions
	}

	if raw := params.Get("startIndex"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return q, badRequest(typeInvalidValue, "startIndex must be an integer")
		}
		// The RFC says a value below 1 is interpreted as 1, not rejected.
		q.StartIndex = max(n, 1)
	}
	if raw := params.Get("count"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return q, badRequest(typeInvalidValue, "count must be an integer")
		}
		q.Count = min(max(n, 0), maxPageSize)
	}
	return q, nil
}

func excludesMembers(r *http.Request) bool {
	for _, attr := range strings.Split(r.URL.Query().Get("excludedAttributes"), ",") {
		if strings.EqualFold(strings.TrimSpace(attr), "members") {
			return true
		}
	}
	return false
}

// checkIfMatch enforces an If-Match precondition when the client sent one.
func checkIfMatch(r *http.Request, version int64) error {
	header := r.Header.Get("If-Match")
	if header != "" && !etagMatches(header, version) {
		return &Error{Status: http.StatusPreconditionFailed, Detail: "If-Match does not match the current version " + etag(version)}
	}
	return nil
}

func hasSchema(schemas []string, want string) bool {
	for _, s := range schemas {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}

// now is the timestamp for meta.created and meta.lastModified. PostgreSQL
// keeps microseconds; truncating here means a resource reads back with
// exactly the time that was written.
func now() time.Time {
	return time.Now().UTC().Truncate(time.Millisecond)
}

// --- response helpers ---

func (h *Handler) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", ContentType)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.log.Warn("scim: write response", "error", err)
	}
}

// fail renders any error as a SCIM error response.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	var scimErr *Error
	switch {
	case errors.As(err, &scimErr):
	case errors.Is(err, ErrConflict):
		detail := "userName is already in use"
		if strings.Contains(r.URL.Path, "/Groups") {
			detail = "displayName is already in use by another group"
		}
		scimErr = &Error{Status: http.StatusConflict, ScimType: typeUniqueness, Detail: detail}
	case errors.Is(err, ErrInvalidMember):
		scimErr = badRequest(typeInvalidValue, "members must reference existing users")
	case errors.Is(err, ErrVersionMismatch):
		// 412 answers a failed If-Match. Without that header the client
		// set no precondition, so losing the race is a plain conflict.
		status := http.StatusConflict
		if r.Header.Get("If-Match") != "" {
			status = http.StatusPreconditionFailed
		}
		scimErr = &Error{Status: status, Detail: "resource was modified by another request; fetch it again and retry"}
	default:
		// Internal detail goes to the log, never to the client.
		h.log.Error("scim: request failed", "method", r.Method, "path", r.URL.Path, "error", err)
		scimErr = &Error{Status: http.StatusInternalServerError, Detail: "internal error"}
	}
	h.writeJSON(w, scimErr.Status, scimErr)
}
