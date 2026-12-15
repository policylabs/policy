// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"testing"

	"github.com/policylabs/attestation"
	"github.com/stretchr/testify/require"

	api "github.com/policylabs/policy/api/v1"
)

const (
	typeOSV      = "https://ossf.github.io/osv-schema/results"
	typeSLSA     = "https://slsa.dev/provenance/v1"
	typeSPDX     = "https://spdx.dev/Document"
	pathOSV      = "osv/no-vulns.json"
	pathBuilder  = "slsa/builder-id.json"
	pathSLSASet  = "sets/slsa/build-1.json"
	pathBaseline = "groups/osps/vm-05.json"
)

func searchIndex() *api.Index {
	return &api.Index{Entries: []*api.IndexEntry{
		{
			Path:           pathBaseline,
			Kind:           api.MaterialKind_MATERIAL_KIND_POLICY_GROUP,
			Id:             "OSPS-VM-05",
			Name:           "Known vulnerabilities are addressed",
			PredicateTypes: []string{typeOSV + "@v1"},
			Controls:       []*api.Control{{Framework: "OSPS", Class: "VM", Id: "05"}},
			Frameworks:     []*api.FrameworkRef{{Id: "OSPS"}},
		},
		{
			Path:           pathOSV,
			Kind:           api.MaterialKind_MATERIAL_KIND_POLICY,
			Id:             "no-vulns",
			Name:           "No vulnerabilities",
			Description:    "Fails when the OSV scan reports findings.",
			PredicateTypes: []string{typeOSV + "@v1", typeOSV + "@v1.6.7"},
			TenetTitles:    []string{"Scan is clean"},
			Signed:         true,
		},
		{
			Path:           pathSLSASet,
			Kind:           api.MaterialKind_MATERIAL_KIND_POLICY_SET,
			Id:             "slsa-build-1",
			Name:           "SLSA Build Level 1",
			PredicateTypes: []string{typeSLSA},
			Controls:       []*api.Control{{Framework: "SLSA", Class: "BUILD", Id: "LEVEL_1"}},
			Frameworks:     []*api.FrameworkRef{{Id: "SLSA"}},
		},
		{
			Path:           pathBuilder,
			Kind:           api.MaterialKind_MATERIAL_KIND_POLICY,
			Id:             "slsa-builder-id",
			Name:           "Builder identity",
			Description:    "Checks the builder in the SLSA provenance.",
			PredicateTypes: []string{typeSLSA, typeSPDX},
			Controls:       []*api.Control{{Framework: "SLSA", Class: "BUILD", Id: "LEVEL_1"}},
			Frameworks:     []*api.FrameworkRef{{Id: "SLSA"}},
		},
	}}
}

func TestSearch(t *testing.T) {
	t.Parallel()
	idx := searchIndex()
	yes, no := true, false
	types := func(types ...string) []attestation.PredicateType {
		list := make([]attestation.PredicateType, 0, len(types))
		for _, t := range types {
			list = append(list, attestation.PredicateType(t))
		}
		return list
	}

	for _, tc := range []struct {
		name   string
		query  *Query
		expect []string
	}{
		{"nil", nil, []string{pathBaseline, pathOSV, pathSLSASet, pathBuilder}},
		{"empty", &Query{}, []string{pathBaseline, pathOSV, pathSLSASet, pathBuilder}},
		{"kind", &Query{Kinds: []api.MaterialKind{api.MaterialKind_MATERIAL_KIND_POLICY}}, []string{pathOSV, pathBuilder}},
		{
			"kinds",
			&Query{Kinds: []api.MaterialKind{api.MaterialKind_MATERIAL_KIND_POLICY_SET, api.MaterialKind_MATERIAL_KIND_POLICY_GROUP}},
			[]string{pathBaseline, pathSLSASet},
		},
		{"label", &Query{ControlLabels: []string{"OSPS-VM-05"}}, []string{pathBaseline}},
		{"label-case", &Query{ControlLabels: []string{"osps-vm-05"}}, []string{pathBaseline}},
		{"label-class", &Query{ControlLabels: []string{"OSPS-VM"}}, []string{pathBaseline}},
		{"label-framework", &Query{ControlLabels: []string{"SLSA"}}, []string{pathSLSASet, pathBuilder}},
		{"label-trailing-separator", &Query{ControlLabels: []string{"OSPS-VM-"}}, []string{pathBaseline}},
		{"label-any-of", &Query{ControlLabels: []string{"OSPS-VM", "SLSA-BUILD-LEVEL_1"}}, []string{pathBaseline, pathSLSASet, pathBuilder}},
		// A label matches whole components only
		{"label-partial-component", &Query{ControlLabels: []string{"OSPS-V"}}, []string{}},
		{"label-other", &Query{ControlLabels: []string{"OSPS-VM-06"}}, []string{}},
		{"label-empty", &Query{ControlLabels: []string{""}}, []string{}},
		{"label-and-kind", &Query{ControlLabels: []string{"SLSA"}, Kinds: []api.MaterialKind{api.MaterialKind_MATERIAL_KIND_POLICY}}, []string{pathBuilder}},
		{"type", &Query{PredicateTypes: types(typeSLSA)}, []string{pathSLSASet, pathBuilder}},
		{"type-any-of", &Query{PredicateTypes: types(typeSPDX, typeOSV+"@v1")}, []string{pathBaseline, pathOSV, pathBuilder}},
		// The attestation carries a more precise version than asked for
		{"type-versioned", &Query{PredicateTypes: types(typeOSV + "@v1.6.7")}, []string{pathBaseline, pathOSV}},
		{"type-other-minor", &Query{PredicateTypes: types(typeOSV + "@v1.7.0")}, []string{pathBaseline, pathOSV}},
		{"type-separator", &Query{PredicateTypes: types(typeOSV + "/v1.6.7")}, []string{pathBaseline, pathOSV}},
		{"type-other-major", &Query{PredicateTypes: types(typeOSV + "@v2")}, []string{}},
		{"type-unversioned", &Query{PredicateTypes: types(typeOSV)}, []string{}},
		{"type-exact", &Query{PredicateTypes: types(typeOSV + "@v1.6.7"), ExactTypes: true}, []string{pathOSV}},
		{"type-exact-none", &Query{PredicateTypes: types(typeOSV + "@v1.6"), ExactTypes: true}, []string{}},
		{"framework", &Query{Frameworks: []string{"slsa"}}, []string{pathSLSASet, pathBuilder}},
		{"frameworks", &Query{Frameworks: []string{"SLSA", "OSPS"}}, []string{pathBaseline, pathSLSASet, pathBuilder}},
		{"framework-unknown", &Query{Frameworks: []string{"NIST"}}, []string{}},
		{"control", &Query{Controls: []ControlFilter{{Framework: "osps", Class: "vm", ID: "05"}}}, []string{pathBaseline}},
		{"control-class", &Query{Controls: []ControlFilter{{Class: "BUILD"}}}, []string{pathSLSASet, pathBuilder}},
		{"control-other-id", &Query{Controls: []ControlFilter{{Framework: "OSPS", ID: "06"}}}, []string{}},
		{"text-name", &Query{Text: "vulnerabilities"}, []string{pathBaseline, pathOSV}},
		{"text-description", &Query{Text: "PROVENANCE"}, []string{pathBuilder}},
		{"text-id", &Query{Text: "osps-vm"}, []string{pathBaseline}},
		{"text-path", &Query{Text: "sets/"}, []string{pathSLSASet}},
		{"text-tenet-title", &Query{Text: "clean"}, []string{pathOSV}},
		{"text-all-words", &Query{Text: "slsa builder"}, []string{pathBuilder}},
		{"text-no-match", &Query{Text: "slsa vulnerabilities"}, []string{}},
		{"signed", &Query{Signed: &yes}, []string{pathOSV}},
		{"unsigned", &Query{Signed: &no}, []string{pathBaseline, pathSLSASet, pathBuilder}},
		{
			"combined",
			&Query{
				Kinds:          []api.MaterialKind{api.MaterialKind_MATERIAL_KIND_POLICY},
				PredicateTypes: types(typeSLSA),
				Frameworks:     []string{"SLSA"},
				Text:           "builder",
			},
			[]string{pathBuilder},
		},
		{
			"combined-no-match",
			&Query{Kinds: []api.MaterialKind{api.MaterialKind_MATERIAL_KIND_POLICY_SET}, PredicateTypes: types(typeSPDX)},
			[]string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			found := Search(idx, tc.query)
			paths := make([]string, 0, len(found))
			for _, e := range found {
				paths = append(paths, e.GetPath())
			}
			require.Equal(t, tc.expect, paths)
		})
	}
}

func TestSearchNilIndex(t *testing.T) {
	t.Parallel()
	require.Empty(t, Search(nil, &Query{Text: "slsa"}))
	require.Nil(t, EntryByPath(nil, pathOSV))
	require.Empty(t, EntriesByID(nil, "no-vulns"))
}

func TestEntryLookups(t *testing.T) {
	t.Parallel()
	idx := searchIndex()
	idx.Entries = append(idx.Entries, &api.IndexEntry{Path: "copy/no-vulns.json", Id: "no-vulns"})

	require.Equal(t, "no-vulns", EntryByPath(idx, pathOSV).GetId())
	require.Nil(t, EntryByPath(idx, "missing.json"))

	found := EntriesByID(idx, "no-vulns")
	require.Len(t, found, 2)
	require.Equal(t, pathOSV, found[0].GetPath())
	require.Equal(t, "copy/no-vulns.json", found[1].GetPath())
	require.Empty(t, EntriesByID(idx, "missing"))
}
