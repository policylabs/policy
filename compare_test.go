// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/stretchr/testify/require"

	api "github.com/policylabs/policy/api/v1"
)

func parseAny(t *testing.T, data string) any {
	t.Helper()
	set, pcy, grp, err := NewCompiler().Compile([]byte(data))
	require.NoError(t, err)
	return PolicyOrSetOrGroup(set, pcy, grp)
}

func TestCompare(t *testing.T) {
	t.Parallel()
	const (
		leaf  = `{"id": "a", "meta": {"description": "A"}, "tenets": [{"id": "1", "code": "true"}, {"id": "2", "code": "false"}]}`
		other = `{"id": "b", "meta": {"name": "Bee"}, "tenets": [{"id": "1", "code": "true"}]}`
		set   = `{"id": "s", "policies": [` + leaf + `,` + other + `]}`
		group = `{"id": "g", "blocks": [{"id": "x", "policies": [` + leaf + `]}]}`
	)
	for name, tc := range map[string]struct {
		older, newer string
		expect       []*Change
	}{
		"same": {leaf, leaf, nil},
		"spacing, comments and order": {
			leaf, `{
				# The same policy
				tenets: [{"id": "2", "code": "false"}, {"code": "true", "id": "1"}]
				meta: {"description": "A"}
				id: "a"
			}`, nil,
		},
		"version, changelog and origin": {
			leaf, `{"id": "a", "meta": {"description": "A", "version": 2, "changelog": [{"message": "new"}], "origin": {"uri": "https://example.com/a"}},
				"tenets": [{"id": "1", "code": "true"}, {"id": "2", "code": "false"}]}`, nil,
		},
		"an empty common block": {set, `{"id": "s", "common": {}, "policies": [` + leaf + `,` + other + `]}`, nil},
		"the policies of a set in another order": {
			set, `{"id": "s", "policies": [` + other + `,` + leaf + `]}`, nil,
		},
		"a policy": {
			leaf, `{"id": "z", "meta": {"description": "B", "assertMode": "OR", "expiration": "2030-01-01T00:00:00Z"},
				"context": {"v": {"type": "string"}}, "tenets": [{"id": "1", "code": "true"}]}`,
			[]*Change{{
				Action: ChangeChanged, Type: ElementPolicy, ID: "z",
				Fields: []string{"id", "meta.description", "meta.assertMode", "meta.expiration", "context", "tenets"},
			}},
		},
		"the policies of a set": {
			set, `{"id": "s", "meta": {"description": "S"}, "policies": [{"id": "c", "tenets": [{"code": "true"}]}, {"id": "a", "tenets": [{"id": "1", "code": "true"}, {"id": "2", "code": "false"}]}]}`,
			[]*Change{
				{Action: ChangeChanged, Type: ElementPolicySet, ID: "s", Fields: []string{"meta.description"}},
				{Action: ChangeAdded, Type: ElementPolicy, ID: "c"},
				{Action: ChangeChanged, Type: ElementPolicy, ID: "a", Fields: []string{"meta.description"}},
				{Action: ChangeRemoved, Type: ElementPolicy, ID: "b", Name: "Bee"},
			},
		},
		"inside a group of a set": {
			`{"id": "s", "groups": [` + group + `]}`,
			`{"id": "s", "groups": [{"id": "g", "blocks": [{"id": "x", "policies": [` + other + `]}, {"id": "y", "policies": [` + leaf + `]}]}]}`,
			[]*Change{
				{Action: ChangeAdded, Type: ElementPolicy, ID: "b", Name: "Bee", In: []string{"g", "x"}},
				{Action: ChangeRemoved, Type: ElementPolicy, ID: "a", In: []string{"g", "x"}},
				{Action: ChangeAdded, Type: ElementPolicyBlock, ID: "y", In: []string{"g"}},
			},
		},
		"another type": {
			leaf, set, []*Change{
				{Action: ChangeRemoved, Type: ElementPolicy, ID: "a"},
				{Action: ChangeAdded, Type: ElementPolicySet, ID: "s"},
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			changes, err := Compare(parseAny(t, tc.older), parseAny(t, tc.newer))
			require.NoError(t, err)
			require.Equal(t, tc.expect, changes)
		})
	}
}

// Policies that share an ID are matched in their order.
func TestCompareRepeatedIDs(t *testing.T) {
	t.Parallel()
	policies := func(descriptions ...string) *api.PolicySet {
		set := &api.PolicySet{}
		for _, d := range descriptions {
			set.Policies = append(set.Policies, &api.Policy{Meta: &api.Meta{Description: d}})
		}
		return set
	}
	changes, err := Compare(policies("a", "b"), policies("a", "c", "d"))
	require.NoError(t, err)
	require.Equal(t, []*Change{
		{Action: ChangeChanged, Type: ElementPolicy, Fields: []string{"meta.description"}},
		{Action: ChangeAdded, Type: ElementPolicy},
	}, changes)
}

func TestCompareNotAPolicy(t *testing.T) {
	t.Parallel()
	var none *api.Policy
	for _, doc := range []any{nil, none, "policy", &api.Tenet{}} {
		_, err := Compare(doc, &api.Policy{})
		require.Error(t, err)
		_, err = Compare(&api.Policy{}, doc)
		require.Error(t, err)
	}
}
