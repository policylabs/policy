// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"cmp"
	"fmt"
	"slices"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	api "github.com/policylabs/policy/api/v1"
)

// ChangeAction is what happened to an element between two versions.
type ChangeAction string

const (
	ChangeAdded   ChangeAction = "added"
	ChangeRemoved ChangeAction = "removed"
	ChangeChanged ChangeAction = "changed"
)

// ElementType is the type of the element a change is about.
type ElementType string

const (
	ElementPolicySet   ElementType = "policyset"
	ElementPolicy      ElementType = "policy"
	ElementPolicyGroup ElementType = "policygroup"
	ElementPolicyBlock ElementType = "policyblock"
)

// Change is one difference between two versions of a policy, a policy set or
// a policy group.
type Change struct {
	Action ChangeAction `json:"action"`
	Type   ElementType  `json:"type"`

	// ID and Name identify the element, as the newer version has them when
	// it is in both.
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`

	// In has the IDs of the policy group and the block the element is in,
	// outermost first. It is empty for the document itself and for what a
	// policy set holds directly.
	In []string `json:"in,omitempty"`

	// Fields are the fields that differ in a changed element, named as in
	// the policy source, those of the metadata as "meta.description".
	Fields []string `json:"fields,omitempty"`
}

// unmeaningfulMeta are the metadata fields that say something about the
// document and nothing about the policy in it: where it was read from and how
// its author counts and describes its versions.
var unmeaningfulMeta = []protoreflect.Name{originField, "version", "changelog"}

// originField is the metadata field with the origin of a document.
const originField = "origin"

// nestedElements are the fields that hold elements of their own. A change in
// one is a change of that element and not of the one that holds it.
var nestedElements = []protoreflect.Name{"policies", "groups", "blocks"}

// Compare returns what changed between two versions of a policy, a policy set
// or a policy group, in what they check and in what they say about it. It
// returns nothing when there is no such change, however the documents differ:
// the spacing and order of the source, the place it was read from, its version
// number and its changelog are not changes.
//
// The versions should be compiled. In a document that is not, a reference is
// compared as it is written: a policy that changed behind it goes unseen, and
// a reference moved to a commit where the policy is the same is a change.
//
// Policies, groups, blocks and tenets are matched by their IDs and not by
// their position. An element that was added or removed is one change, whatever
// it holds. When the versions are of different types the older was removed and
// the newer added.
//
// Both arguments are a *api.PolicySet, a *api.Policy or a *api.PolicyGroup, as
// PolicyOrSetOrGroup returns them.
func Compare(older, newer any) ([]*Change, error) {
	from, err := newElement(older)
	if err != nil {
		return nil, fmt.Errorf("older version: %w", err)
	}
	to, err := newElement(newer)
	if err != nil {
		return nil, fmt.Errorf("newer version: %w", err)
	}

	if from.kind != to.kind {
		return []*Change{from.change(ChangeRemoved, nil), to.change(ChangeAdded, nil)}, nil
	}

	var changes []*Change
	// The ID of the document is not what matched it, so it can differ.
	fields := changedFields(from.message, to.message)
	if from.id != to.id {
		fields = append([]string{"id"}, fields...)
	}
	if len(fields) > 0 {
		change := to.change(ChangeChanged, nil)
		change.Fields = fields
		changes = append(changes, change)
	}
	return append(changes, compareElements(from.children(), to.children(), nil)...), nil
}

// element is a part of a policy document that is compared on its own.
type element struct {
	kind     ElementType
	id, name string
	message  proto.Message
}

func newElement(doc any) (*element, error) {
	switch v := doc.(type) {
	case *api.PolicySet:
		if v != nil {
			return &element{ElementPolicySet, v.GetId(), v.GetMeta().GetName(), v}, nil
		}
	case *api.Policy:
		if v != nil {
			return policyElement(v), nil
		}
	case *api.PolicyGroup:
		if v != nil {
			return groupElement(v), nil
		}
	}
	return nil, fmt.Errorf("not a policy, a policy set or a policy group: %T", doc)
}

func policyElement(p *api.Policy) *element {
	return &element{ElementPolicy, p.GetId(), p.GetMeta().GetName(), p}
}

func groupElement(g *api.PolicyGroup) *element {
	return &element{ElementPolicyGroup, g.GetId(), g.GetMeta().GetName(), g}
}

// change returns a change of the element.
func (e *element) change(action ChangeAction, in []string) *Change {
	return &Change{Action: action, Type: e.kind, ID: e.id, Name: e.name, In: slices.Clone(in)}
}

// children returns the elements the element holds.
func (e *element) children() []*element {
	var ret []*element
	switch v := e.message.(type) {
	case *api.PolicySet:
		for _, p := range v.GetPolicies() {
			ret = append(ret, policyElement(p))
		}
		for _, g := range v.GetGroups() {
			ret = append(ret, groupElement(g))
		}
	case *api.PolicyGroup:
		for _, b := range v.GetBlocks() {
			ret = append(ret, &element{ElementPolicyBlock, b.GetId(), "", b})
		}
	case *api.PolicyBlock:
		for _, p := range v.GetPolicies() {
			ret = append(ret, policyElement(p))
		}
	}
	return ret
}

// elementKey matches an element to itself in another version. Nothing keeps
// an ID from repeating, or from being empty, so those that share one are
// matched in their order.
type elementKey struct {
	kind       ElementType
	id         string
	occurrence int
}

func keyElements(elements []*element) (keys []elementKey, byKey map[elementKey]*element) {
	keys = make([]elementKey, 0, len(elements))
	byKey = make(map[elementKey]*element, len(elements))
	for _, e := range elements {
		key := elementKey{kind: e.kind, id: e.id}
		for byKey[key] != nil {
			key.occurrence++
		}
		keys = append(keys, key)
		byKey[key] = e
	}
	return keys, byKey
}

// compareElements compares the elements two versions hold in the same place:
// those of the newer in their order, then those it no longer has.
func compareElements(older, newer []*element, in []string) []*Change {
	fromKeys, from := keyElements(older)
	toKeys, to := keyElements(newer)

	var changes []*Change
	for _, key := range toKeys {
		now, was := to[key], from[key]
		if was == nil {
			changes = append(changes, now.change(ChangeAdded, in))
			continue
		}
		if fields := changedFields(was.message, now.message); len(fields) > 0 {
			change := now.change(ChangeChanged, in)
			change.Fields = fields
			changes = append(changes, change)
		}
		changes = append(changes, compareElements(
			was.children(), now.children(), append(slices.Clone(in), now.id),
		)...)
	}
	for _, key := range fromKeys {
		if to[key] == nil {
			changes = append(changes, from[key].change(ChangeRemoved, in))
		}
	}
	return changes
}

// changedFields names the fields that differ between two messages of one
// type, but for the ID and the fields that hold other elements.
func changedFields(older, newer proto.Message) []string {
	from, to := older.ProtoReflect(), newer.ProtoReflect()
	var changed []string
	for i := range from.Descriptor().Fields().Len() {
		field := from.Descriptor().Fields().Get(i)
		switch {
		case field.Name() == "id", slices.Contains(nestedElements, field.Name()):
		case field.Name() == "meta":
			was, now := from.Get(field).Message(), to.Get(field).Message()
			for j := range field.Message().Fields().Len() {
				meta := field.Message().Fields().Get(j)
				if !slices.Contains(unmeaningfulMeta, meta.Name()) && !sameField(was, now, meta) {
					changed = append(changed, "meta."+meta.JSONName())
				}
			}
		case !sameField(from, to, field):
			changed = append(changed, field.JSONName())
		}
	}
	return changed
}

// sameField reports if a field says the same in two messages. One that is not
// set says the same as one set to an empty message, which is how the compiler
// leaves some.
func sameField(from, to protoreflect.Message, field protoreflect.FieldDescriptor) bool {
	was, now := from.Get(field), to.Get(field)
	if field.Message() == nil || field.IsList() || field.IsMap() {
		if field.Name() == "tenets" {
			return slices.EqualFunc(sortedTenets(was.List()), sortedTenets(now.List()), func(a, b *api.Tenet) bool {
				return proto.Equal(a, b)
			})
		}
		return was.Equal(now)
	}
	if proto.Size(was.Message().Interface()) == 0 && proto.Size(now.Message().Interface()) == 0 {
		return true
	}
	return was.Equal(now)
}

// sortedTenets returns the tenets of a list ordered by ID. The compiler does
// not keep the order of those a reference adds to the policy it names.
func sortedTenets(list protoreflect.List) []*api.Tenet {
	tenets := make([]*api.Tenet, 0, list.Len())
	for i := range list.Len() {
		if tenet, ok := list.Get(i).Message().Interface().(*api.Tenet); ok {
			tenets = append(tenets, tenet)
		}
	}
	slices.SortStableFunc(tenets, func(a, b *api.Tenet) int { return cmp.Compare(a.GetId(), b.GetId()) })
	return tenets
}
