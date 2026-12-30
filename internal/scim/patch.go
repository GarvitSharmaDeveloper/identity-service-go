package scim

import (
	"encoding/json"
	"reflect"
	"regexp"
	"strings"
)

// PATCH is applied to the resource as a generic JSON document
// (map[string]any) instead of to the typed struct. A path such as
// emails[type eq "work"].value then needs no per-attribute code: walk the
// map, change it, and decode the result back into the struct, which also
// type-checks whatever the client sent.

// ApplyPatch applies the operations to doc in order. doc is modified in
// place; on error it may be half-changed, so callers work on a copy and
// discard it.
func ApplyPatch(doc map[string]any, ops []PatchOperation) error {
	if len(ops) == 0 {
		return badRequest(typeInvalidSyntax, "PATCH needs at least one operation")
	}
	for _, op := range ops {
		if err := applyOperation(doc, op); err != nil {
			return err
		}
	}
	return nil
}

func applyOperation(doc map[string]any, op PatchOperation) error {
	// Entra ID sends "Add", "Replace" and "Remove" with a capital letter.
	kind := strings.ToLower(op.Op)
	if kind != "add" && kind != "replace" && kind != "remove" {
		return badRequest(typeInvalidSyntax, "unknown PATCH op %q", op.Op)
	}

	if op.Path == "" {
		if kind == "remove" {
			return badRequest(typeNoTarget, "remove needs a path")
		}
		// Without a path the value is an object of attributes to set. This
		// is the shape Okta uses: {"op":"replace","value":{"active":false}}.
		// Entra ID also puts full paths in the keys, so each key is parsed
		// as a path.
		attrs, ok := op.Value.(map[string]any)
		if !ok {
			return badRequest(typeInvalidSyntax, "%s without a path needs an object value", kind)
		}
		for key, value := range attrs {
			path, err := parsePath(key)
			if err != nil {
				return err
			}
			if err := setAtPath(doc, path, kind, value); err != nil {
				return err
			}
		}
		return nil
	}

	path, err := parsePath(op.Path)
	if err != nil {
		return err
	}
	if kind == "remove" {
		return removeAtPath(doc, path, op.Value)
	}
	if op.Value == nil {
		return badRequest(typeInvalidValue, "%s at %q needs a value", kind, op.Path)
	}
	return setAtPath(doc, path, kind, op.Value)
}

// patchPath is a parsed PATCH path: [schema:]attr[filter][.sub]
type patchPath struct {
	schema string      // extension schema URN, or "" for the core schema
	attr   string      // "" when the path is just an extension URN
	filter []Condition // from attr[...], nil when absent
	sub    string
}

var attrNamePattern = regexp.MustCompile(`^[A-Za-z$][A-Za-z0-9_$-]*$`)

func parsePath(path string) (patchPath, error) {
	var p patchPath
	rest := strings.TrimSpace(path)

	// A leading URN selects the schema. The core URNs are optional noise;
	// the enterprise URN moves the target into the extension object.
	lower := strings.ToLower(rest)
	switch {
	case strings.HasPrefix(lower, strings.ToLower(SchemaEnterpriseUser)):
		p.schema = SchemaEnterpriseUser
		rest = strings.TrimPrefix(rest[len(SchemaEnterpriseUser):], ":")
		if rest == "" {
			return p, nil
		}
	case strings.HasPrefix(lower, strings.ToLower(SchemaUser)+":"):
		rest = rest[len(SchemaUser)+1:]
	case strings.HasPrefix(lower, strings.ToLower(SchemaGroup)+":"):
		rest = rest[len(SchemaGroup)+1:]
	}

	if open := strings.IndexByte(rest, '['); open >= 0 {
		end := strings.LastIndexByte(rest, ']')
		if end < open {
			return p, badRequest(typeInvalidPath, "unbalanced brackets in path %q", path)
		}
		filter, err := ParseFilter(rest[open+1 : end])
		if err != nil {
			return p, badRequest(typeInvalidPath, "bad filter in path %q", path)
		}
		p.attr, p.filter = rest[:open], filter
		if tail := rest[end+1:]; tail != "" {
			if !strings.HasPrefix(tail, ".") || len(tail) == 1 {
				return p, badRequest(typeInvalidPath, "unexpected %q in path %q", tail, path)
			}
			p.sub = tail[1:]
		}
	} else {
		var hasDot bool
		p.attr, p.sub, hasDot = strings.Cut(rest, ".")
		if hasDot && p.sub == "" {
			return p, badRequest(typeInvalidPath, "path %q ends with a dot", path)
		}
	}

	if !attrNamePattern.MatchString(p.attr) || (p.sub != "" && !attrNamePattern.MatchString(p.sub)) {
		return p, badRequest(typeInvalidPath, "invalid path %q", path)
	}
	p.attr, p.sub = canonicalName(p.attr), canonicalName(p.sub)
	return p, nil
}

// setAtPath handles add and replace.
func setAtPath(doc map[string]any, p patchPath, kind string, value any) error {
	container := doc
	if p.schema != "" {
		ext, _ := doc[p.schema].(map[string]any)
		if ext == nil {
			ext = map[string]any{}
			doc[p.schema] = ext
		}
		if p.attr == "" {
			attrs, ok := value.(map[string]any)
			if !ok {
				return badRequest(typeInvalidValue, "value for %s must be an object", p.schema)
			}
			for k, v := range attrs {
				ext[canonicalName(k)] = coerce(canonicalName(k), v)
			}
			return nil
		}
		container = ext
	}

	switch {
	case p.filter == nil && p.sub == "":
		value = coerce(p.attr, value)
		if kind == "add" {
			// Adding to a multi-valued attribute appends; adding to a
			// complex attribute merges. Everything else is a plain set.
			switch existing := container[p.attr].(type) {
			case []any:
				container[p.attr] = appendValues(existing, value)
				return nil
			case map[string]any:
				if attrs, ok := value.(map[string]any); ok {
					for k, v := range attrs {
						existing[canonicalName(k)] = v
					}
					return nil
				}
			}
		}
		container[p.attr] = value

	case p.filter == nil:
		// attr.sub, for example name.givenName
		child, _ := container[p.attr].(map[string]any)
		if child == nil {
			child = map[string]any{}
			container[p.attr] = child
		}
		child[p.sub] = coerce(p.sub, value)

	default:
		// attr[filter] or attr[filter].sub, for example emails[type eq "work"].value
		items, _ := container[p.attr].([]any)
		matched := false
		for _, item := range items {
			element, ok := item.(map[string]any)
			if !ok || !matchesAll(element, p.filter) {
				continue
			}
			matched = true
			if err := setOnElement(element, p.sub, value); err != nil {
				return err
			}
		}
		if !matched {
			// Strictly, replace with a filter that selects nothing is a
			// noTarget error. Entra ID relies on the lenient reading: it
			// sends emails[type eq "work"].value for a user with no work
			// email yet and expects the element to appear. So build the
			// element from the filter and add it.
			element := map[string]any{}
			for _, cond := range p.filter {
				element[canonicalName(cond.Attr)] = cond.Value
			}
			if err := setOnElement(element, p.sub, value); err != nil {
				return err
			}
			container[p.attr] = append(items, element)
		}
	}
	return nil
}

func setOnElement(element map[string]any, sub string, value any) error {
	if sub != "" {
		element[sub] = coerce(sub, value)
		return nil
	}
	attrs, ok := value.(map[string]any)
	if !ok {
		return badRequest(typeInvalidValue, "value for a filtered path without a sub-attribute must be an object")
	}
	for k, v := range attrs {
		element[canonicalName(k)] = coerce(canonicalName(k), v)
	}
	return nil
}

// removeAtPath handles remove. Removing something that is not there is not
// an error: identity providers retry, and the second attempt must succeed.
func removeAtPath(doc map[string]any, p patchPath, value any) error {
	container := doc
	if p.schema != "" {
		if p.attr == "" {
			delete(doc, p.schema)
			return nil
		}
		ext, _ := doc[p.schema].(map[string]any)
		if ext == nil {
			return nil
		}
		container = ext
	}

	switch {
	case p.filter == nil && p.sub == "":
		// Entra ID's older PATCH dialect removes group members with
		// path "members" and the members to drop listed in the value.
		// Without this branch that request would empty the whole group.
		if targets, ok := value.([]any); ok && len(targets) > 0 {
			if items, ok := container[p.attr].([]any); ok {
				setList(container, p.attr, removeValues(items, targets))
				return nil
			}
		}
		delete(container, p.attr)

	case p.filter == nil:
		if child, ok := container[p.attr].(map[string]any); ok {
			delete(child, p.sub)
		}

	default:
		items, _ := container[p.attr].([]any)
		kept := make([]any, 0, len(items))
		for _, item := range items {
			element, ok := item.(map[string]any)
			if ok && matchesAll(element, p.filter) {
				if p.sub == "" {
					continue // drop the whole element
				}
				delete(element, p.sub)
			}
			kept = append(kept, item)
		}
		setList(container, p.attr, kept)
	}
	return nil
}

// setList stores a list, or removes the attribute when the list is empty,
// so an emptied attribute disappears from the document instead of lingering as [].
func setList(container map[string]any, attr string, items []any) {
	if len(items) == 0 {
		delete(container, attr)
		return
	}
	container[attr] = items
}

// appendValues adds one value or a list of values to a multi-valued
// attribute. An element whose "value" is already present is skipped, which
// makes "add member" idempotent.
func appendValues(existing []any, value any) []any {
	additions, ok := value.([]any)
	if !ok {
		additions = []any{value}
	}
	for _, add := range additions {
		if !containsValue(existing, add) {
			existing = append(existing, add)
		}
	}
	return existing
}

func removeValues(items, targets []any) []any {
	kept := make([]any, 0, len(items))
	for _, item := range items {
		if !containsValue(targets, item) {
			kept = append(kept, item)
		}
	}
	return kept
}

// containsValue reports whether list holds an element with the same "value"
// sub-attribute as candidate.
func containsValue(list []any, candidate any) bool {
	want, ok := valueOf(candidate)
	if !ok {
		return false
	}
	for _, item := range list {
		if got, ok := valueOf(item); ok && got == want {
			return true
		}
	}
	return false
}

func valueOf(element any) (string, bool) {
	m, ok := element.(map[string]any)
	if !ok {
		return "", false
	}
	v, ok := m["value"].(string)
	return v, ok
}

func matchesAll(element map[string]any, filter []Condition) bool {
	for _, cond := range filter {
		got, ok := element[canonicalName(cond.Attr)]
		if !ok || got != cond.Value {
			return false
		}
	}
	return true
}

// coerce repairs two well-known client quirks before the document is
// decoded back into the typed struct.
func coerce(attr string, value any) any {
	s, isString := value.(string)
	if !isString {
		return value
	}
	switch attr {
	case "active", "primary":
		// Entra ID's default PATCH dialect sends booleans as "True"/"False".
		switch strings.ToLower(s) {
		case "true":
			return true
		case "false":
			return false
		}
	case "manager":
		// Entra ID sends the manager as a bare ID string, not as an object.
		return map[string]any{"value": s}
	}
	return value
}

// canonicalNames maps a lower-cased attribute name to its spelling in the
// JSON document. SCIM attribute names are case-insensitive, but the map
// PATCH works on is not, so "username" must find "userName".
var canonicalNames = map[string]string{}

func init() {
	collectJSONNames(reflect.TypeOf(User{}))
	collectJSONNames(reflect.TypeOf(Group{}))
}

// collectJSONNames walks a struct type and records the JSON name of every
// field, descending into nested structs. Reading the names from the struct
// tags keeps this table from drifting out of step with types.go.
func collectJSONNames(t reflect.Type) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return
	}
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "" || name == "-" {
			continue
		}
		canonicalNames[strings.ToLower(name)] = name
		collectJSONNames(field.Type)
	}
}

// canonicalName returns the document spelling of an attribute name. Unknown
// names are returned unchanged; they end up in the map and are dropped when
// it is decoded into the struct, the same way PUT ignores unknown attributes.
func canonicalName(name string) string {
	if canonical, ok := canonicalNames[strings.ToLower(name)]; ok {
		return canonical
	}
	return name
}

// toDocument converts a typed resource to the generic form PATCH works on.
func toDocument(resource any) (map[string]any, error) {
	raw, err := json.Marshal(resource)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	err = json.Unmarshal(raw, &doc)
	return doc, err
}

// fromDocument decodes a patched document into the typed resource.
// A type mismatch here means the client sent a wrong-typed value.
func fromDocument(doc map[string]any, resource any) error {
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, resource); err != nil {
		return badRequest(typeInvalidValue, "patched resource is not valid: %v", err)
	}
	return nil
}
