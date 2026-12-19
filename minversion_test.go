// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Data that does not parse tells, with the error, the AMPEL it asks for.
func TestParseErrorCarriesMinAmpelVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		data string
		// version is the one the error carries, empty when it carries none.
		version string
	}{
		{
			name:    "policy-with-a-field-of-the-future",
			data:    `{"id": "p", "meta": {"min_ampel_version": "v9.1"}, "tenets": [{"code": "true", "mood": "good"}]}`,
			version: "v9.1",
		},
		{
			name:    "camel-case-name",
			data:    `{"id": "p", "meta": {"minAmpelVersion": "v9.1.0"}, "future": true}`,
			version: "v9.1.0",
		},
		{
			name: "hjson",
			data: `{
				id: p
				meta: { min_ampel_version: "v9.2" }
				future: true
			}`,
			version: "v9.2",
		},
		{
			// The latest version anything in the set asks for
			name: "set-with-a-policy-of-the-future",
			data: `{"id": "s", "meta": {"min_ampel_version": "v9.0"}, "policies": [
				{"id": "a", "meta": {"min_ampel_version": "v9.3"}, "future": true},
				{"id": "b", "meta": {"min_ampel_version": "v9.1"}}
			]}`,
			version: "v9.3",
		},
		{
			name: "group-with-a-policy-of-the-future",
			data: `{"id": "g", "blocks": [{"policies": [
				{"id": "a", "meta": {"min_ampel_version": "v9.4"}, "chain": [{"future": {}}]}
			]}]}`,
			version: "v9.4",
		},
		{
			// A field with a value of another kind is also the future
			name:    "known-field-of-another-type",
			data:    `{"id": "p", "meta": {"min_ampel_version": "v9.5", "enforce": {"mode": "ON"}}}`,
			version: "v9.5",
		},
		{
			name: "no-version",
			data: `{"id": "p", "future": true}`,
		},
		{
			// What is not a version asks for nothing
			name: "not-a-version",
			data: `{"id": "p", "meta": {"min_ampel_version": "soon"}, "future": true}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, _, _, _, err := NewParser().ParseVerifyPolicyOrSetOrGroup([]byte(tc.data))
			require.Error(t, err)

			var needs *MinVersionError
			if tc.version == "" {
				require.NotErrorAs(t, err, &needs)
				return
			}
			require.ErrorAs(t, err, &needs)
			require.Equal(t, tc.version, needs.Version)
			require.ErrorContains(t, err, "asks for AMPEL "+tc.version+" or later")
			require.Error(t, needs.Unwrap())
		})
	}
}

// The parsers of one kind tell the version too.
func TestKindParsersCarryMinAmpelVersion(t *testing.T) {
	t.Parallel()
	const future = `{"id": "x", "meta": {"min_ampel_version": "v9.1"}, "future": true}`
	var needs *MinVersionError

	_, err := NewParser().ParsePolicy([]byte(future))
	require.ErrorAs(t, err, &needs)
	require.Equal(t, "v9.1", needs.Version)

	_, err = NewParser().ParsePolicySet([]byte(future))
	require.ErrorAs(t, err, &needs)

	_, err = NewParser().ParsePolicyGroup([]byte(future))
	require.ErrorAs(t, err, &needs)
}

// Material that parses has no such error, whatever it asks for: checking
// the version is for whoever evaluates it.
func TestParsesWithAMinAmpelVersion(t *testing.T) {
	t.Parallel()
	set, pcy, grp, _, err := NewParser().ParseVerifyPolicyOrSetOrGroup(
		[]byte(`{"id": "p", "meta": {"min_ampel_version": "v9.1"}, "tenets": [{"code": "true"}]}`),
	)
	require.NoError(t, err)
	require.Nil(t, set)
	require.Nil(t, grp)
	require.Equal(t, "v9.1", pcy.RequiredAmpelVersion())
}

func TestDeclaredMinAmpelVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, data, want string }{
		{"not-json", `{id: p`, ""},
		{"no-meta", `{"id": "p"}`, ""},
		{"meta-is-not-an-object", `{"meta": "v9.1"}`, ""},
		{"version-is-not-a-string", `{"meta": {"min_ampel_version": 9}}`, ""},
		{"outside-meta", `{"min_ampel_version": "v9.1"}`, ""},
		{"top", `{"meta": {"min_ampel_version": "v9.1"}}`, "v9.1"},
		{"nested", `{"groups": [{"blocks": [{"policies": [{"meta": {"minAmpelVersion": "v9.2"}}]}]}]}`, "v9.2"},
	} {
		require.Equal(t, tc.want, declaredMinAmpelVersion([]byte(tc.data)), tc.name)
	}
}

// The version is also told when it is a referenced policy that does not
// parse: the error of compiling what references it still carries it.
func TestCompileErrorCarriesMinAmpelVersion(t *testing.T) {
	t.Parallel()
	policySet, _, err := NewParser().ParseVerifyPolicySet([]byte(`{
		"id": "test-set",
		"policies": [{"source": {"location": {"uri": "https://example.com/remote-policy.json"}}}]
	}`))
	require.NoError(t, err)

	store := newRefStore()
	ref := policySet.Policies[0].Source
	ref.Location.Content = []byte(`{"id": "remote", "meta": {"min_ampel_version": "v9.1"}, "future": true}`)
	_, _, _, storeErr := store.StoreReferenceWithReturn(ref)

	compiler := &Compiler{Options: defaultCompilerOpts, Store: store, impl: &defaultCompilerImpl{}}
	_, compileErr := compiler.CompileSet(policySet)

	// The reference fails where it is parsed: when it is stored or when
	// the set is compiled.
	err = storeErr
	if err == nil {
		err = compileErr
	}
	require.Error(t, err)
	var needs *MinVersionError
	require.ErrorAs(t, err, &needs)
	require.Equal(t, "v9.1", needs.Version)
}
