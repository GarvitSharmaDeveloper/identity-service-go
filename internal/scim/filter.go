package scim

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Condition is one "attribute eq value" comparison from a filter.
type Condition struct {
	// Attr is the attribute path in lower case with any core schema URN
	// removed, for example "username" or "name.familyname". SCIM attribute
	// names are case-insensitive.
	Attr string
	// Value is a string, a bool or a float64.
	Value any
}

// ParseFilter parses the subset of the SCIM filter grammar (RFC 7644
// section 3.4.2.2) this server supports: one or more "attr eq value"
// comparisons joined by "and". That covers what Entra ID and Okta send
// when they look a user up before creating it.
//
// Anything else in the grammar (other operators, "or", "not", grouping,
// value paths) is recognised and rejected with invalidFilter instead of
// being silently misread.
func ParseFilter(input string) ([]Condition, error) {
	lex := &filterLexer{input: input}
	var conditions []Condition

	for {
		attr, err := lex.next()
		if err != nil {
			return nil, err
		}
		if attr.kind != tokWord || isFilterKeyword(attr.text) {
			return nil, badRequest(typeInvalidFilter, "expected an attribute name, got %q", attr.text)
		}

		op, err := lex.next()
		if err != nil {
			return nil, err
		}
		if op.kind != tokWord {
			return nil, badRequest(typeInvalidFilter, "expected an operator after %q", attr.text)
		}
		switch strings.ToLower(op.text) {
		case "eq":
		case "ne", "co", "sw", "ew", "pr", "gt", "ge", "lt", "le":
			return nil, badRequest(typeInvalidFilter, "operator %q is not supported; only \"eq\" is", op.text)
		default:
			return nil, badRequest(typeInvalidFilter, "unknown operator %q", op.text)
		}

		val, err := lex.next()
		if err != nil {
			return nil, err
		}
		value, err := filterValue(val)
		if err != nil {
			return nil, err
		}
		conditions = append(conditions, Condition{Attr: normalizeAttr(attr.text), Value: value})

		joiner, err := lex.next()
		if err != nil {
			return nil, err
		}
		if joiner.kind == tokEOF {
			return conditions, nil
		}
		if joiner.kind != tokWord || !strings.EqualFold(joiner.text, "and") {
			return nil, badRequest(typeInvalidFilter, "expected \"and\" or end of filter, got %q", joiner.text)
		}
	}
}

func filterValue(t token) (any, error) {
	switch t.kind {
	case tokString:
		return t.text, nil
	case tokWord:
		switch strings.ToLower(t.text) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		if n, err := strconv.ParseFloat(t.text, 64); err == nil {
			return n, nil
		}
	}
	return nil, badRequest(typeInvalidFilter, "expected a quoted string, number or boolean, got %q", t.text)
}

func isFilterKeyword(word string) bool {
	switch strings.ToLower(word) {
	case "and", "or", "not":
		return true
	}
	return false
}

// normalizeAttr lower-cases an attribute path and strips a core schema URN
// prefix, so "urn:ietf:params:scim:schemas:core:2.0:User:userName" and
// "USERNAME" both become "username".
func normalizeAttr(attr string) string {
	attr = strings.ToLower(attr)
	for _, urn := range []string{SchemaUser, SchemaGroup} {
		attr = strings.TrimPrefix(attr, strings.ToLower(urn)+":")
	}
	return attr
}

type tokenKind int

const (
	tokEOF tokenKind = iota
	tokWord
	tokString
)

type token struct {
	kind tokenKind
	text string
}

// filterLexer splits a filter into words and quoted strings.
type filterLexer struct {
	input string
	pos   int
}

func (l *filterLexer) next() (token, error) {
	for l.pos < len(l.input) && l.input[l.pos] == ' ' {
		l.pos++
	}
	if l.pos >= len(l.input) {
		return token{kind: tokEOF}, nil
	}

	switch c := l.input[l.pos]; c {
	case '"':
		return l.quoted()
	case '(', ')', '[', ']':
		return token{}, badRequest(typeInvalidFilter, "grouping and value paths (%q) are not supported", string(c))
	}

	start := l.pos
	for l.pos < len(l.input) && !strings.ContainsRune(` "()[]`, rune(l.input[l.pos])) {
		l.pos++
	}
	return token{kind: tokWord, text: l.input[start:l.pos]}, nil
}

// quoted reads a JSON string literal, which is what the filter grammar uses
// for string values, escapes included.
func (l *filterLexer) quoted() (token, error) {
	start := l.pos
	l.pos++ // opening quote
	for l.pos < len(l.input) {
		switch l.input[l.pos] {
		case '\\':
			l.pos += 2
			continue
		case '"':
			l.pos++
			var text string
			if err := json.Unmarshal([]byte(l.input[start:l.pos]), &text); err != nil {
				return token{}, badRequest(typeInvalidFilter, "invalid string literal %s", l.input[start:l.pos])
			}
			return token{kind: tokString, text: text}, nil
		}
		l.pos++
	}
	return token{}, badRequest(typeInvalidFilter, "unterminated string literal")
}
