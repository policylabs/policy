// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"slices"
	"strings"

	"github.com/policylabs/attestation"

	api "github.com/policylabs/policy/api/v1"
)

// Query selects entries of an index. An entry is selected when it meets
// every criterion that is set; a criterion listing several values is met by
// any one of them. The empty query selects every entry.
type Query struct {
	// Kinds selects the materials of these kinds.
	Kinds []api.MaterialKind

	// PredicateTypes selects the materials that evaluate predicates of
	// any of these types. The types are those attestations carry, and a
	// material is selected when one of the types it asks for is satisfied
	// by one of them (see attestation.PredicateType.Matches): a policy
	// asking for "results@v1" is found with "results@v1.6.7".
	PredicateTypes []attestation.PredicateType

	// ExactTypes makes PredicateTypes select only the materials naming
	// one of the types exactly as written.
	ExactTypes bool

	// Frameworks selects the materials checking controls of any of these
	// frameworks, named by their ID. Case is not significant.
	Frameworks []string

	// Controls selects the materials checking any of these controls.
	Controls []ControlFilter

	// ControlLabels selects the materials checking a control whose label
	// (FRAMEWORK-CLASS-ID, see api.Control.Label) is one of these or
	// starts with one of them, up to a separator: "OSPS-AC" selects
	// OSPS-AC-03 and "OSPS" every control of the framework, but "OSPS-A"
	// selects nothing. Case is not significant.
	ControlLabels []string

	// Text selects the materials that have all of its words in their ID,
	// name, description, path or tenet titles. Case is not significant.
	Text string

	// Signed selects, when set, the materials that are signed (true) or
	// those that are not (false).
	Signed *bool
}

// ControlFilter selects framework controls. The fields left empty match any
// value, those set are compared ignoring case.
type ControlFilter struct {
	// Framework is the ID of the framework the control belongs to.
	Framework string
	// Class is the class or family of the control in its framework.
	Class string
	// ID is the identifier of the control.
	ID string
}

// matches reports if the filter selects a control.
func (f *ControlFilter) matches(c *api.Control) bool {
	return (f.Framework == "" || strings.EqualFold(f.Framework, c.GetFramework())) &&
		(f.Class == "" || strings.EqualFold(f.Class, c.GetClass())) &&
		(f.ID == "" || strings.EqualFold(f.ID, c.GetId()))
}

// labelMatches reports if the label of a control is the one wanted or one
// under it: the wanted label followed by a separator and more.
func labelMatches(label, want string) bool {
	label = strings.ToLower(label)
	want = strings.ToLower(strings.TrimSuffix(want, "-"))
	if label == "" || want == "" {
		return false
	}
	return label == want || strings.HasPrefix(label, want+"-")
}

// Search returns the entries of the index the query selects, in the order
// of the index.
func Search(idx *api.Index, q *Query) []*api.IndexEntry {
	if q == nil {
		q = &Query{}
	}
	words := strings.Fields(strings.ToLower(q.Text))

	found := []*api.IndexEntry{}
	for _, e := range idx.GetEntries() {
		if q.selects(e, words) {
			found = append(found, e)
		}
	}
	return found
}

// selects reports if the query selects an entry. The words are those of the
// text criterion, in lowercase.
func (q *Query) selects(e *api.IndexEntry, words []string) bool {
	if len(q.Kinds) > 0 && !slices.Contains(q.Kinds, e.GetKind()) {
		return false
	}
	if q.Signed != nil && *q.Signed != e.GetSigned() {
		return false
	}
	if len(q.PredicateTypes) > 0 && !q.selectsTypes(e) {
		return false
	}
	if len(q.Frameworks) > 0 && !slices.ContainsFunc(e.GetFrameworks(), func(fw *api.FrameworkRef) bool {
		return slices.ContainsFunc(q.Frameworks, func(id string) bool {
			return strings.EqualFold(id, fw.GetId())
		})
	}) {
		return false
	}
	if len(q.Controls) > 0 && !slices.ContainsFunc(e.GetControls(), func(c *api.Control) bool {
		return slices.ContainsFunc(q.Controls, func(f ControlFilter) bool { return f.matches(c) })
	}) {
		return false
	}
	if len(q.ControlLabels) > 0 && !slices.ContainsFunc(e.GetControls(), func(c *api.Control) bool {
		return slices.ContainsFunc(q.ControlLabels, func(want string) bool { return labelMatches(c.Label(), want) })
	}) {
		return false
	}
	if len(words) > 0 {
		text := entryText(e)
		for _, w := range words {
			if !strings.Contains(text, w) {
				return false
			}
		}
	}
	return true
}

// selectsTypes reports if the entry evaluates predicates of one of the
// types of the query.
func (q *Query) selectsTypes(e *api.IndexEntry) bool {
	for _, wanted := range e.GetPredicateTypes() {
		for _, carried := range q.PredicateTypes {
			if q.ExactTypes {
				if wanted == string(carried) {
					return true
				}
				continue
			}
			if attestation.PredicateType(wanted).Matches(carried) {
				return true
			}
		}
	}
	return false
}

// entryText returns the text of an entry that is searched, in lowercase.
func entryText(e *api.IndexEntry) string {
	parts := make([]string, 0, 4+len(e.GetTenetTitles()))
	parts = append(parts, e.GetId(), e.GetName(), e.GetDescription(), e.GetPath())
	parts = append(parts, e.GetTenetTitles()...)
	return strings.ToLower(strings.Join(parts, "\n"))
}

// EntryByPath returns the entry of the material at a path of the collection
// or nil when the index has none.
func EntryByPath(idx *api.Index, path string) *api.IndexEntry {
	for _, e := range idx.GetEntries() {
		if e.GetPath() == path {
			return e
		}
	}
	return nil
}

// EntriesByID returns the entries of the materials with an ID. IDs are not
// required to be unique in a collection, so there may be more than one.
func EntriesByID(idx *api.Index, id string) []*api.IndexEntry {
	found := []*api.IndexEntry{}
	for _, e := range idx.GetEntries() {
		if e.GetId() == id {
			found = append(found, e)
		}
	}
	return found
}
