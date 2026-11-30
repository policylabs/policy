// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/policy/predicate"
)

// The statement a signer wraps material in carries the kind's predicate
// type, for all three kinds.
func TestSignerStatementPerKind(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data string
		want string
	}{
		{"policy", `{"id": "p", "meta": {"description": "a policy"}, "tenets": [{"id": "t1", "code": "true"}]}`, string(predicate.PolicyPredicateType)},
		{"policyset", `{"id": "s", "meta": {"description": "a set"}, "policies": [{"id": "p", "tenets": [{"id": "t1", "code": "true"}]}]}`, string(predicate.PolicySetPredicateType)},
		{"policygroup", `{"id": "g", "meta": {"description": "a group"}, "blocks": [{"id": "b", "policies": [{"id": "p", "tenets": [{"id": "t1", "code": "true"}]}]}]}`, string(predicate.PolicyGroupPredicateType)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			statement, err := NewSigner().Statement([]byte(tc.data))
			require.NoError(t, err)
			require.Equal(t, tc.want, string(statement.GetPredicateType()))
			require.NotNil(t, statement.GetPredicate())
		})
	}
	_, err := NewSigner().Statement([]byte(`{"not": "policy material"}`))
	require.Error(t, err)
}

// The statement a signer builds must be one a parser reads back. Material
// with an expiration carries a timestamp, which the predicate wrappers must
// write as an RFC 3339 string: written as an object, the signed statement
// can be parsed by nothing, the library's own parser included.
func TestSignerStatementReadsBack(t *testing.T) {
	t.Parallel()
	const expiration = "2026-12-29T00:00:00Z"
	for _, tc := range []struct {
		name string
		data string
	}{
		{"policy", `{"id": "p", "meta": {"expiration": "` + expiration + `"}, "tenets": [{"id": "t1", "code": "true"}]}`},
		{"policyset", `{"id": "s", "meta": {"expiration": "` + expiration + `"}, "policies": [{"id": "p", "tenets": [{"id": "t1", "code": "true"}]}]}`},
		{"policygroup", `{"id": "g", "meta": {"expiration": "` + expiration + `"}, "blocks": [{"id": "b", "policies": [{"id": "p", "tenets": [{"id": "t1", "code": "true"}]}]}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			statement, err := NewSigner().Statement([]byte(tc.data))
			require.NoError(t, err)
			data, err := statement.ToJson()
			require.NoError(t, err)

			var got struct {
				Predicate struct {
					Meta struct {
						Expiration any `json:"expiration"`
					} `json:"meta"`
				} `json:"predicate"`
			}
			require.NoError(t, json.Unmarshal(data, &got))
			require.Equal(t, expiration, got.Predicate.Meta.Expiration, "the expiration must be written as a string")

			// And the predicate alone parses as its kind again.
			predicateJSON, err := json.Marshal(statement.GetPredicate())
			require.NoError(t, err)
			set, pcy, grp, _, err := NewParser().ParseVerifyPolicyOrSetOrGroup(predicateJSON)
			require.NoError(t, err)
			require.NotNil(t, PolicyOrSetOrGroup(set, pcy, grp))
		})
	}
}
