package scim

import (
	"net/http"
	"strings"
)

// The three discovery endpoints of RFC 7644 section 4. A client reads them
// to learn what this server supports instead of assuming.

func (h *Handler) serviceProviderConfig(w http.ResponseWriter, _ *http.Request) {
	h.writeJSON(w, http.StatusOK, map[string]any{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "https://datatracker.ietf.org/doc/html/rfc7644",
		"patch":            map[string]any{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": maxPageSize},
		"changePassword":   map[string]any{"supported": false},
		"sort":             map[string]any{"supported": false},
		"etag":             map[string]any{"supported": true},
		"authenticationSchemes": []map[string]any{{
			"type":        "oauthbearertoken",
			"name":        "OAuth Bearer Token",
			"description": "Authentication scheme using the OAuth Bearer Token Standard",
			"specUri":     "https://www.rfc-editor.org/rfc/rfc6750",
			"primary":     true,
		}},
		"meta": map[string]any{
			"resourceType": "ServiceProviderConfig",
			"location":     h.baseURL + "/ServiceProviderConfig",
		},
	})
}

func (h *Handler) resourceTypeDocs() []map[string]any {
	return []map[string]any{
		{
			"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":          "User",
			"name":        "User",
			"endpoint":    "/Users",
			"description": "User Account",
			"schema":      SchemaUser,
			"schemaExtensions": []map[string]any{
				{"schema": SchemaEnterpriseUser, "required": false},
			},
			"meta": map[string]any{"resourceType": "ResourceType", "location": h.baseURL + "/ResourceTypes/User"},
		},
		{
			"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"},
			"id":          "Group",
			"name":        "Group",
			"endpoint":    "/Groups",
			"description": "Group",
			"schema":      SchemaGroup,
			"meta":        map[string]any{"resourceType": "ResourceType", "location": h.baseURL + "/ResourceTypes/Group"},
		},
	}
}

func (h *Handler) resourceTypes(w http.ResponseWriter, _ *http.Request) {
	docs := h.resourceTypeDocs()
	h.writeJSON(w, http.StatusOK, ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: len(docs),
		StartIndex:   1,
		ItemsPerPage: len(docs),
		Resources:    docs,
	})
}

func (h *Handler) resourceType(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	for _, doc := range h.resourceTypeDocs() {
		if strings.EqualFold(doc["id"].(string), name) {
			h.writeJSON(w, http.StatusOK, doc)
			return
		}
	}
	h.fail(w, r, notFound("ResourceType", name))
}

func (h *Handler) schemas(w http.ResponseWriter, _ *http.Request) {
	docs := h.schemaDocs()
	h.writeJSON(w, http.StatusOK, ListResponse{
		Schemas:      []string{SchemaListResponse},
		TotalResults: len(docs),
		StartIndex:   1,
		ItemsPerPage: len(docs),
		Resources:    docs,
	})
}

func (h *Handler) schema(w http.ResponseWriter, r *http.Request) {
	urn := r.PathValue("urn")
	for _, doc := range h.schemaDocs() {
		if strings.EqualFold(doc.ID, urn) {
			h.writeJSON(w, http.StatusOK, doc)
			return
		}
	}
	h.fail(w, r, notFound("Schema", urn))
}

// schemaDoc is a schema definition (RFC 7643 section 7).
type schemaDoc struct {
	Schemas     []string          `json:"schemas"`
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Attributes  []schemaAttribute `json:"attributes"`
	Meta        map[string]string `json:"meta"`
}

type schemaAttribute struct {
	Name          string            `json:"name"`
	Type          string            `json:"type"`
	MultiValued   bool              `json:"multiValued"`
	Required      bool              `json:"required"`
	CaseExact     bool              `json:"caseExact"`
	Mutability    string            `json:"mutability"`
	Returned      string            `json:"returned"`
	Uniqueness    string            `json:"uniqueness"`
	SubAttributes []schemaAttribute `json:"subAttributes,omitempty"`
}

// attr describes a single-valued, optional, read-write attribute, which is
// what most attributes are. The few exceptions adjust the returned value.
func attr(name, typ string, sub ...schemaAttribute) schemaAttribute {
	return schemaAttribute{
		Name:          name,
		Type:          typ,
		Mutability:    "readWrite",
		Returned:      "default",
		Uniqueness:    "none",
		SubAttributes: sub,
	}
}

func multi(a schemaAttribute) schemaAttribute {
	a.MultiValued = true
	return a
}

func (h *Handler) schemaDocs() []schemaDoc {
	userName := attr("userName", "string")
	userName.Required = true
	userName.Uniqueness = "server"

	displayName := attr("displayName", "string")
	displayName.Required = true

	multiValue := []schemaAttribute{
		attr("value", "string"), attr("type", "string"), attr("primary", "boolean"), attr("display", "string"),
	}
	memberRef := attr("$ref", "reference")
	memberRef.Mutability = "immutable"

	doc := func(id, name, description string, attrs ...schemaAttribute) schemaDoc {
		return schemaDoc{
			Schemas:     []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"},
			ID:          id,
			Name:        name,
			Description: description,
			Attributes:  attrs,
			Meta:        map[string]string{"resourceType": "Schema", "location": h.baseURL + "/Schemas/" + id},
		}
	}

	return []schemaDoc{
		doc(SchemaUser, "User", "User Account",
			userName,
			attr("externalId", "string"),
			attr("name", "complex",
				attr("formatted", "string"), attr("familyName", "string"),
				attr("givenName", "string"), attr("middleName", "string")),
			attr("displayName", "string"),
			attr("nickName", "string"),
			attr("title", "string"),
			attr("userType", "string"),
			attr("preferredLanguage", "string"),
			attr("locale", "string"),
			attr("timezone", "string"),
			attr("active", "boolean"),
			multi(attr("emails", "complex", multiValue...)),
			multi(attr("phoneNumbers", "complex", multiValue...)),
			multi(attr("addresses", "complex",
				attr("type", "string"), attr("formatted", "string"), attr("streetAddress", "string"),
				attr("locality", "string"), attr("region", "string"), attr("postalCode", "string"),
				attr("country", "string"), attr("primary", "boolean"))),
		),
		doc(SchemaGroup, "Group", "Group",
			displayName,
			attr("externalId", "string"),
			multi(attr("members", "complex",
				attr("value", "string"), memberRef, attr("display", "string"), attr("type", "string"))),
		),
		doc(SchemaEnterpriseUser, "EnterpriseUser", "Enterprise User",
			attr("employeeNumber", "string"),
			attr("costCenter", "string"),
			attr("organization", "string"),
			attr("division", "string"),
			attr("department", "string"),
			attr("manager", "complex",
				attr("value", "string"), attr("$ref", "reference"), attr("displayName", "string")),
		),
	}
}
