// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// TestResultSetJSONRoundTrip ensures that a ResultSet marshaled with
// encoding/json (as ampel does when attesting) can be read back with
// protojson (as the predicate parsers do). Timestamps at every level must
// be rendered as RFC 3339 strings, not as {seconds, nanos} objects.
func TestResultSetJSONRoundTrip(t *testing.T) {
	t.Parallel()
	start := timestamppb.New(time.Date(2026, 9, 8, 2, 26, 26, 519000000, time.UTC))
	end := timestamppb.New(time.Date(2026, 9, 8, 2, 26, 27, 139000000, time.UTC))

	rs := &ResultSet{
		Status:    StatusFAIL,
		DateStart: start,
		DateEnd:   end,
		Results: []*Result{
			{
				Status:    StatusFAIL,
				DateStart: start,
				DateEnd:   end,
				EvalResults: []*EvalResult{
					{Status: StatusFAIL, Date: end},
				},
			},
		},
		Groups: []*ResultGroup{
			{
				Status:    StatusFAIL,
				DateStart: start,
				DateEnd:   end,
				Group:     &PolicyGroupRef{Id: "OSPS-AC-01"},
				EvalResults: []*BlockEvalResult{
					{
						Status: StatusFAIL,
						Results: []*Result{
							{Status: StatusFAIL, DateStart: start, DateEnd: end},
						},
					},
				},
				Error: &Error{Message: "Evaluation failed by blocks [#0]"},
			},
		},
	}

	data, err := json.Marshal(rs)
	require.NoError(t, err)

	// Every timestamp must have been rendered as a string
	var generic map[string]any
	require.NoError(t, json.Unmarshal(data, &generic))
	groups, ok := generic["groups"].([]any)
	require.True(t, ok)
	require.Len(t, groups, 1)
	group, ok := groups[0].(map[string]any)
	require.True(t, ok)
	require.IsType(t, "", group["date_start"])
	require.IsType(t, "", group["date_end"])

	// And protojson must be able to read the whole thing back
	parsed := &ResultSet{}
	require.NoError(t, protojson.Unmarshal(data, parsed))
	require.Len(t, parsed.GetGroups(), 1)
	require.Equal(t, start.AsTime(), parsed.GetGroups()[0].GetDateStart().AsTime())
	require.Equal(t, end.AsTime(), parsed.GetGroups()[0].GetDateEnd().AsTime())
	require.Equal(t, "OSPS-AC-01", parsed.GetGroups()[0].GetGroup().GetId())
	require.Equal(t, "Evaluation failed by blocks [#0]", parsed.GetGroups()[0].GetError().GetMessage())
	require.Equal(t, end.AsTime(), parsed.GetResults()[0].GetEvalResults()[0].GetDate().AsTime())
}

func TestResultSetAssertSkip(t *testing.T) {
	t.Parallel()
	res := func(status string) *Result { return &Result{Status: status} }
	grp := func(status string) *ResultGroup { return &ResultGroup{Status: status} }
	for _, tc := range []struct {
		name    string
		results []*Result
		groups  []*ResultGroup
		expect  string
	}{
		{"empty-set-passes", nil, nil, StatusPASS},
		{"all-pass", []*Result{res(StatusPASS), res(StatusPASS)}, nil, StatusPASS},
		{"skips-do-not-count", []*Result{res(StatusPASS), res(StatusSKIP)}, nil, StatusPASS},
		{"fail-wins-over-skip", []*Result{res(StatusSKIP), res(StatusFAIL)}, nil, StatusFAIL},
		{"softfail-passes", []*Result{res(StatusSOFTFAIL), res(StatusSKIP)}, nil, StatusPASS},
		{"all-policies-skipped", []*Result{res(StatusSKIP), res(StatusSKIP)}, nil, StatusSKIP},
		{"all-groups-skipped", nil, []*ResultGroup{grp(StatusSKIP)}, StatusSKIP},
		{"skipped-policies-passing-group", []*Result{res(StatusSKIP)}, []*ResultGroup{grp(StatusPASS)}, StatusPASS},
		{"skipped-policies-failing-group", []*Result{res(StatusSKIP)}, []*ResultGroup{grp(StatusFAIL)}, StatusFAIL},
		{"everything-skipped", []*Result{res(StatusSKIP)}, []*ResultGroup{grp(StatusSKIP)}, StatusSKIP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rs := &ResultSet{Results: tc.results, Groups: tc.groups}
			require.NoError(t, rs.Assert())
			require.Equal(t, tc.expect, rs.GetStatus())
			require.NotNil(t, rs.GetDateEnd())
		})
	}
}

// A tenet with no attestations to read is told apart from one that failed.
func TestEvalResultMissingAttestations(t *testing.T) {
	t.Parallel()
	missing := &Error{Message: MessageMissingAttestations}
	for _, tc := range []struct {
		name   string
		result *EvalResult
		expect bool
	}{
		{"missing", &EvalResult{Status: StatusFAIL, Error: missing}, true},
		{"missing-unenforced", &EvalResult{Status: StatusSOFTFAIL, Error: missing}, true},
		{"failed", &EvalResult{Status: StatusFAIL, Error: &Error{Message: "wrong builder"}}, false},
		{"failed-with-no-error", &EvalResult{Status: StatusFAIL}, false},
		{"passed", &EvalResult{Status: StatusPASS, Error: missing}, false},
		{"skipped", &EvalResult{Status: StatusSKIP, Error: missing}, false},
		{"nil", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, tc.result.MissingAttestations())
		})
	}
}

// The results have their errors in the same field, of the same type: a
// group as a policy, a block or a set.
func TestResultErrorsAreEven(t *testing.T) {
	t.Parallel()

	e := &Error{Message: "it failed", Guidance: "fix it"}
	for name, msg := range map[string]interface{ GetError() *Error }{
		"set":    &ResultSet{Error: e},
		"group":  &ResultGroup{Error: e},
		"policy": &Result{Error: e},
		"block":  &BlockEvalResult{Error: e},
		"tenet":  &EvalResult{Error: e},
	} {
		data, err := json.Marshal(msg)
		require.NoError(t, err, name)
		require.Contains(t, string(data), `"error":{"message":"it failed","guidance":"fix it"}`, name)
		require.Equal(t, "fix it", msg.GetError().GetGuidance(), name)
	}
}

func TestUpgradeLegacyResultJSON(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		data string
		// want is the upgraded JSON, empty when the data comes back as given.
		want string
	}{
		{
			name: "group",
			data: `{"status":"FAIL","Error":"Evaluation failed by blocks [#0]"}`,
			want: `{"status":"FAIL","error":{"message":"Evaluation failed by blocks [#0]"}}`,
		},
		{
			name: "groups-of-a-set",
			data: `{"status":"FAIL","groups":[{"status":"PASS"},{"status":"FAIL","Error":"it failed"}]}`,
			want: `{"status":"FAIL","groups":[{"status":"PASS"},{"status":"FAIL","error":{"message":"it failed"}}]}`,
		},
		{
			name: "empty-legacy-error-is-dropped",
			data: `{"status":"PASS","Error":""}`,
			want: `{"status":"PASS"}`,
		},
		{
			name: "current-error-is-kept",
			data: `{"status":"FAIL","Error":"old","error":{"message":"new"}}`,
			want: `{"status":"FAIL","error":{"message":"new"}}`,
		},
		{
			name: "current-results-are-untouched",
			data: `{"status":"FAIL", "error": {"message":"it failed"}}`,
		},
		{
			// The word in a value is not the field.
			name: "the-key-in-a-value-is-untouched",
			data: `{"status":"FAIL", "error": {"message":"no \"Error\" here"}}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := UpgradeLegacyResultJSON([]byte(tc.data))
			require.NoError(t, err)
			if tc.want == "" {
				require.Equal(t, tc.data, string(got), "returned as given")
				return
			}
			require.JSONEq(t, tc.want, string(got))
		})
	}

	// What is upgraded parses, the legacy form does not.
	legacy := []byte(`{"status":"FAIL","groups":[{"status":"FAIL","Error":"it failed"}]}`)
	require.Error(t, protojson.Unmarshal(legacy, &ResultSet{}))

	upgraded, err := UpgradeLegacyResultJSON(legacy)
	require.NoError(t, err)
	set := &ResultSet{}
	require.NoError(t, protojson.Unmarshal(upgraded, set))
	require.Equal(t, "it failed", set.GetGroups()[0].GetError().GetMessage())

	_, err = UpgradeLegacyResultJSON([]byte(`{"Error": `))
	require.Error(t, err)
}
