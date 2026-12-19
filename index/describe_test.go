// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/policy"
	api "github.com/policylabs/policy/api/v1"
)

// A material at hand is described as the builder describes those of a
// collection, without the path and the location only a collection gives.
func TestDescribe(t *testing.T) {
	t.Parallel()
	dir := writeCollection(t, map[string]string{
		"sbom/author.hjson":  sbomPolicy,
		"vex/present.hjson":  vexPolicy,
		"sets/sbom-set.json": sbomSet,
	})
	compiler := policy.NewCompiler()

	t.Run("policy", func(t *testing.T) {
		t.Parallel()
		set, pcy, grp, ver, err := compiler.CompileVerifyFile(filepath.Join(dir, "sbom", "author.hjson"))
		require.NoError(t, err)

		entry, err := Describe(set, pcy, grp, ver)
		require.NoError(t, err)
		require.Equal(t, api.MaterialKind_MATERIAL_KIND_POLICY, entry.GetKind())
		require.Equal(t, "sbom-has-author", entry.GetId())
		require.Equal(t, "SBOM has an author", entry.GetName())
		require.Equal(t, "Checks the SBOM names its author.", entry.GetDescription())
		require.EqualValues(t, 2, entry.GetVersion())
		require.Equal(t, []string{"https://cyclonedx.org/bom", "https://spdx.dev/Document"}, entry.GetPredicateTypes())
		require.Equal(t, []string{"https://slsa.dev/provenance/v1"}, entry.GetChainTypes())
		require.Equal(t, []string{"Author is set"}, entry.GetTenetTitles())
		require.True(t, entry.GetContext()["author"].GetRequired())
		require.Len(t, entry.GetControls(), 1)
		require.True(t, entry.GetPinsIdentities())
		require.False(t, entry.GetSigned())
		require.Empty(t, entry.GetPath())
		require.Nil(t, entry.GetLocation())
	})

	t.Run("set", func(t *testing.T) {
		t.Parallel()
		set, pcy, grp, ver, err := compiler.CompileVerifyFile(filepath.Join(dir, "sets", "sbom-set.json"))
		require.NoError(t, err)

		entry, err := Describe(set, pcy, grp, ver)
		require.NoError(t, err)
		require.Equal(t, api.MaterialKind_MATERIAL_KIND_POLICY_SET, entry.GetKind())
		require.Equal(t, "sbom-set", entry.GetId())
		// What the policies of the set evaluate and need
		require.Equal(t, []string{
			"https://cyclonedx.org/bom", "https://example.com/inline/v1",
			"https://openvex.dev/ns/v0.2.0", "https://spdx.dev/Document",
		}, entry.GetPredicateTypes())
		require.Contains(t, entry.GetContext(), "author")
		require.Contains(t, entry.GetContext(), "strict")
		require.Len(t, entry.GetFrameworks(), 1)
	})

	t.Run("nothing", func(t *testing.T) {
		t.Parallel()
		_, err := Describe(nil, nil, nil, nil)
		require.ErrorIs(t, err, ErrNoMaterial)
	})
}

// The types the alternatives of a chain link read are chain types too:
// any of them is evidence the material can start from.
func TestDescribeChainAlternatives(t *testing.T) {
	t.Parallel()
	dir := writeCollection(t, map[string]string{
		"chained.json": `{
			"id": "chained",
			"chain": [{
				"predicate": {"type": "https://example.com/provenance/v1", "selector": "predicate.data.repo"},
				"alternatives": [
					{"predicate": {"type": "https://spdx.dev/Document", "selector": "predicate.data.name"}},
					{"predicate": {"type": "https://example.com/provenance/v1", "selector": "predicate.data.other"}}
				]
			}],
			"tenets": [{"code": "true", "predicates": {"types": ["https://example.com/settings"]}}]
		}`,
	})
	set, pcy, grp, ver, err := policy.NewCompiler().CompileVerifyFile(filepath.Join(dir, "chained.json"))
	require.NoError(t, err)
	require.Len(t, pcy.GetChain()[0].GetAlternatives(), 2)
	require.Equal(t, "predicate.data.name", pcy.GetChain()[0].GetAlternatives()[0].GetPredicate().GetSelector())

	entry, err := Describe(set, pcy, grp, ver)
	require.NoError(t, err)
	require.Equal(
		t, []string{"https://example.com/provenance/v1", "https://spdx.dev/Document"}, entry.GetChainTypes(),
	)
}
