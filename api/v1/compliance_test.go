// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"encoding/json"
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func fwRef(id, name, uri string) *FrameworkRef {
	ref := &FrameworkRef{Id: id, Name: name}
	if uri != "" {
		ref.Definition = &intoto.ResourceDescriptor{Uri: uri}
	}
	return ref
}

func ctlResult(policyID, status string, controls ...*Control) *Result {
	return &Result{
		Status: status,
		Policy: &PolicyRef{Id: policyID},
		Meta:   &Meta{Controls: controls},
	}
}

func TestControlStatusRollup(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		statuses []string
		expect   string
	}{
		{"all-pass", []string{StatusPASS, StatusPASS}, StatusPASS},
		{"any-fail-fails", []string{StatusPASS, StatusFAIL, StatusPASS}, StatusFAIL},
		{"fail-beats-softfail", []string{StatusSOFTFAIL, StatusFAIL}, StatusFAIL},
		{"softfail-beats-pass", []string{StatusPASS, StatusSOFTFAIL}, StatusSOFTFAIL},
		{"skip-ignored", []string{StatusSKIP, StatusPASS, StatusSKIP}, StatusPASS},
		{"all-skipped", []string{StatusSKIP, StatusSKIP}, StatusSKIP},
		{"unknown-ignored", []string{"", "BOGUS", StatusPASS}, StatusPASS},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rs := &ResultSet{}
			for _, status := range tc.statuses {
				rs.Results = append(rs.Results, ctlResult(
					"p", status, &Control{Framework: "SLSA", Class: "BUILD", Id: "LEVEL_1"},
				))
			}
			rs.SummarizeCompliance()
			require.Len(t, rs.GetCompliance(), 1)
			require.Len(t, rs.GetCompliance()[0].GetControls(), 1)
			require.Equal(t, tc.expect, rs.GetCompliance()[0].GetControls()[0].GetStatus())
		})
	}
}

func TestControlItems(t *testing.T) {
	t.Parallel()
	rs := &ResultSet{
		Results: []*Result{
			ctlResult("direct", StatusPASS, &Control{
				Framework: "OSPS", Class: "AC", Id: "03", Title: "the control",
			}),
			ctlResult("item-1a", StatusPASS, &Control{
				Framework: "OSPS", Class: "AC", Id: "03", Item: "01", Title: "item one",
			}),
			ctlResult("item-1b", StatusSOFTFAIL, &Control{
				Framework: "OSPS", Class: "AC", Id: "03", Item: "01",
			}),
			ctlResult("item-2", StatusFAIL, &Control{
				Framework: "OSPS", Class: "AC", Id: "03", Item: "02",
			}),
			// Same policy bound twice and a control without an id
			ctlResult("item-2", StatusFAIL,
				&Control{Framework: "OSPS", Class: "AC", Id: "03", Item: "02"},
				&Control{Framework: "OSPS", Class: "AC"},
			),
			ctlResult("other", StatusPASS, &Control{Framework: "OSPS", Class: "AC", Id: "01"}),
		},
	}
	rs.SummarizeCompliance()

	require.Len(t, rs.GetCompliance(), 1)
	controls := rs.GetCompliance()[0].GetControls()
	require.Len(t, controls, 2)

	// Controls are sorted: AC-01 first
	require.Equal(t, "01", controls[0].GetControl().GetId())
	require.Equal(t, StatusPASS, controls[0].GetStatus())
	require.Empty(t, controls[0].GetItems())
	require.Equal(t, []string{"other"}, controls[0].GetPolicies())

	// Items are a breakdown of their control, never controls of their own
	ctl := controls[1]
	require.Equal(t, "OSPS-AC-03", ctl.GetControl().Label())
	require.Empty(t, ctl.GetControl().GetItem())
	require.Equal(t, "the control", ctl.GetControl().GetTitle())
	require.Equal(t, StatusFAIL, ctl.GetStatus(), "a failed item fails the control")
	require.Equal(t, []string{"direct"}, ctl.GetPolicies())

	require.Len(t, ctl.GetItems(), 2)
	require.Equal(t, "01", ctl.GetItems()[0].GetId())
	require.Equal(t, "item one", ctl.GetItems()[0].GetTitle())
	require.Equal(t, StatusSOFTFAIL, ctl.GetItems()[0].GetStatus())
	require.Equal(t, []string{"item-1a", "item-1b"}, ctl.GetItems()[0].GetPolicies())
	require.Equal(t, "02", ctl.GetItems()[1].GetId())
	require.Equal(t, StatusFAIL, ctl.GetItems()[1].GetStatus())
	require.Equal(t, []string{"item-2"}, ctl.GetItems()[1].GetPolicies())
}

func TestFrameworkGrouping(t *testing.T) {
	t.Parallel()
	const osps = "https://example.com/osps.gemara.yaml"
	const other = "https://example.com/other.oscal.json"

	// groups returns, for each framework in the summary of the controls'
	// frameworks, the representative reference id and the control ids
	summarize := func(t *testing.T, refs []*FrameworkRef, frameworks ...string) [][]string {
		t.Helper()
		rs := &ResultSet{Meta: &PolicySetMeta{Frameworks: refs}}
		for _, fw := range frameworks {
			rs.Results = append(rs.Results, ctlResult(
				"p-"+fw, StatusPASS, &Control{Framework: fw, Id: "ctl-" + fw},
			))
		}
		rs.SummarizeCompliance()
		ret := make([][]string, 0, len(rs.GetCompliance()))
		for _, fs := range rs.GetCompliance() {
			group := []string{fs.GetFramework().GetId()}
			for _, c := range fs.GetControls() {
				group = append(group, c.GetControl().GetId())
			}
			ret = append(ret, group)
		}
		return ret
	}

	for _, tc := range []struct {
		name       string
		refs       []*FrameworkRef
		frameworks []string
		expect     [][]string
	}{
		{
			"same-uri-different-ids-merge",
			[]*FrameworkRef{fwRef("OSPS", "", osps), fwRef("baseline", "", osps)},
			[]string{"OSPS", "baseline"},
			[][]string{{"OSPS", "ctl-OSPS", "ctl-baseline"}},
		},
		{
			"uri-less-joins-same-id-with-uri",
			[]*FrameworkRef{fwRef("OSPS", "", ""), fwRef("OSPS", "", osps), fwRef("baseline", "", osps)},
			[]string{"OSPS", "baseline"},
			[][]string{{"OSPS", "ctl-OSPS", "ctl-baseline"}},
		},
		{
			"uri-less-different-ids-stay-apart",
			[]*FrameworkRef{fwRef("A", "same name", ""), fwRef("B", "same name", "")},
			[]string{"A", "B"},
			[][]string{{"A", "ctl-A"}, {"B", "ctl-B"}},
		},
		{
			"same-id-two-uris-first-declared-wins",
			[]*FrameworkRef{fwRef("X", "", osps), fwRef("X", "", other)},
			[]string{"X"},
			[][]string{{"X", "ctl-X"}},
		},
		{
			"different-uris-stay-apart",
			[]*FrameworkRef{fwRef("A", "", osps), fwRef("B", "", other)},
			[]string{"A", "B"},
			[][]string{{"A", "ctl-A"}, {"B", "ctl-B"}},
		},
		{
			"id-less-reference-matched-by-name",
			[]*FrameworkRef{fwRef("", "Baseline", "")},
			[]string{"Baseline"},
			[][]string{{"", "ctl-Baseline"}},
		},
		{
			"undeclared-framework-grouped-by-id",
			nil,
			[]string{"SLSA", "SLSA", ""},
			[][]string{{"", "ctl-"}, {"SLSA", "ctl-SLSA"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, summarize(t, tc.refs, tc.frameworks...))
		})
	}

	// The summary carries the reference that has the definition, and a
	// copy of it.
	refs := []*FrameworkRef{fwRef("OSPS", "", ""), fwRef("OSPS", "Baseline", osps)}
	r := ctlResult("p", StatusPASS, &Control{Framework: "OSPS", Id: "01"})
	r.SummarizeCompliance(refs)
	require.Len(t, r.GetCompliance(), 1)
	require.Equal(t, osps, r.GetCompliance()[0].GetFramework().GetDefinition().GetUri())
	require.Equal(t, "Baseline", r.GetCompliance()[0].GetFramework().GetName())
	require.NotSame(t, refs[1], r.GetCompliance()[0].GetFramework())
}

func TestGroupCompliance(t *testing.T) {
	t.Parallel()
	ctl := func(id string) *Control {
		return &Control{Framework: "FW", Id: id}
	}
	rg := &ResultGroup{
		Status: StatusPASS,
		Group:  &PolicyGroupRef{Id: "group"},
		Meta:   &PolicyGroupMeta{Controls: []*Control{ctl("group-ctl")}},
		EvalResults: []*BlockEvalResult{
			{
				Id:     "block",
				Status: StatusPASS,
				Meta:   &PolicyBlockMeta{Controls: []*Control{ctl("block-ctl")}},
				Results: []*Result{
					ctlResult("alt-1", StatusFAIL, ctl("policy-ctl")),
					ctlResult("alt-2", StatusPASS),
				},
			},
		},
	}

	check := func(t *testing.T, compliance []*FrameworkSummary) {
		t.Helper()
		require.Len(t, compliance, 1)
		got := map[string]*ControlSummary{}
		for _, c := range compliance[0].GetControls() {
			got[c.GetControl().GetId()] = c
		}
		require.Len(t, got, 3)
		require.Equal(t, StatusPASS, got["group-ctl"].GetStatus())
		require.Equal(t, []string{"group"}, got["group-ctl"].GetPolicies())
		// A block's control takes the status of the block, where the
		// block's assert mode has already been applied.
		require.Equal(t, StatusPASS, got["block-ctl"].GetStatus())
		require.Equal(t, []string{"block"}, got["block-ctl"].GetPolicies())
		require.Equal(t, StatusFAIL, got["policy-ctl"].GetStatus())
		require.Equal(t, []string{"alt-1"}, got["policy-ctl"].GetPolicies())
	}

	rg.SummarizeCompliance(nil)
	check(t, rg.GetCompliance())

	rs := &ResultSet{Groups: []*ResultGroup{rg}}
	rs.SummarizeCompliance()
	check(t, rs.GetCompliance())
}

func TestNoControlsNoCompliance(t *testing.T) {
	t.Parallel()
	rs := &ResultSet{Results: []*Result{ctlResult("p", StatusPASS)}}
	rs.SummarizeCompliance()
	require.Nil(t, rs.GetCompliance())

	data, err := json.Marshal(rs)
	require.NoError(t, err)
	require.NotContains(t, string(data), "compliance")
}

// TestComplianceJSONRoundTrip checks the summary survives the trip results
// make: marshaled with encoding/json and read back with protojson.
func TestComplianceJSONRoundTrip(t *testing.T) {
	t.Parallel()
	now := timestamppb.Now()
	result := ctlResult("p", StatusPASS, &Control{Framework: "OSPS", Class: "AC", Id: "03", Item: "01"})
	result.DateStart, result.DateEnd = now, now
	rs := &ResultSet{
		DateStart: now,
		DateEnd:   now,
		Meta: &PolicySetMeta{Frameworks: []*FrameworkRef{
			fwRef("OSPS", "Baseline", "https://example.com/osps.gemara.yaml"),
		}},
		Results: []*Result{result},
	}
	rs.SummarizeCompliance()

	data, err := json.Marshal(rs)
	require.NoError(t, err)

	parsed := &ResultSet{}
	require.NoError(t, protojson.Unmarshal(data, parsed))
	require.Len(t, parsed.GetCompliance(), 1)
	fs := parsed.GetCompliance()[0]
	require.Equal(t, "https://example.com/osps.gemara.yaml", fs.GetFramework().GetDefinition().GetUri())
	require.Len(t, fs.GetControls(), 1)
	require.Equal(t, StatusPASS, fs.GetControls()[0].GetStatus())
	require.Len(t, fs.GetControls()[0].GetItems(), 1)
	require.Equal(t, "01", fs.GetControls()[0].GetItems()[0].GetId())
	require.Equal(t, []string{"p"}, fs.GetControls()[0].GetItems()[0].GetPolicies())
}
