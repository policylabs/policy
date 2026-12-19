// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"testing"

	"buf.build/go/protovalidate"
	"github.com/stretchr/testify/require"
)

// The min_ampel_version of a policy, a set and a group is a semantic
// version with its v, or nothing.
func TestMinAmpelVersionIsASemanticVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		version string
		valid   bool
	}{
		{"", true},
		{"v1.6.0", true},
		{"v1.6.1-0.20261218211952-512633326f8c", true},
		{"v2.0.0-rc.1", true},
		// A version cut short stands for its first release
		{"v1.6", true},
		{"v1", true},
		{"1.6.0", false},
		{"1.6", false},
		{"v1.", false},
		{"v1.6.", false},
		// Only a whole version has a prerelease
		{"v1.6-rc.1", false},
		{"latest", false},
		{">=v1.6.0", false},
		{"v1.6.0+build", false},
		{"v01.6.0", false},
	} {
		t.Run(tc.version, func(t *testing.T) {
			t.Parallel()
			errs := []error{
				protovalidate.Validate(&Policy{Meta: &Meta{MinAmpelVersion: tc.version}}),
				protovalidate.Validate(&PolicySet{Meta: &PolicySetMeta{MinAmpelVersion: tc.version}}),
				protovalidate.Validate(&PolicyGroup{Meta: &PolicyGroupMeta{MinAmpelVersion: tc.version}}),
			}
			for _, err := range errs {
				if tc.valid {
					require.NoError(t, err)
				} else {
					require.ErrorContains(t, err, "min_ampel_version")
				}
			}
		})
	}
}

func TestLaterVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ a, b, want string }{
		{"", "", ""},
		{"v1.6.0", "", "v1.6.0"},
		{"", "v1.6.0", "v1.6.0"},
		{"v1.6.0", "v1.7.0", "v1.7.0"},
		{"v1.10.0", "v1.9.0", "v1.10.0"},
		{"v1.6.0", "v1.6.0", "v1.6.0"},
		// A version cut short is its first release
		{"v1.6", "v1.5.9", "v1.6"},
		{"v1.6", "v1.6.1", "v1.6.1"},
		{"v1.6", "v1.6.0", "v1.6"},
		{"v1.6.0", "v1.6", "v1.6.0"},
		{"v2", "v1.9.0", "v2"},
		// A prerelease comes before its release
		{"v1.6.0-rc.1", "v1.6.0", "v1.6.0"},
		// What is not a version asks for nothing
		{"latest", "v1.6.0", "v1.6.0"},
		{"v1.6.0", "1.7.0", "v1.6.0"},
		{"latest", "soon", ""},
	} {
		require.Equal(t, tc.want, LaterVersion(tc.a, tc.b), "%q and %q", tc.a, tc.b)
	}
}

// What a set or a group needs is the latest version anything in it asks for.
func TestRequiredAmpelVersion(t *testing.T) {
	t.Parallel()
	policy := func(version string) *Policy {
		return &Policy{Meta: &Meta{MinAmpelVersion: version}}
	}
	require.Empty(t, (&Policy{}).RequiredAmpelVersion())
	require.Equal(t, "v1.6.0", policy("v1.6.0").RequiredAmpelVersion())

	group := &PolicyGroup{
		Meta: &PolicyGroupMeta{MinAmpelVersion: "v1.6.0"},
		Blocks: []*PolicyBlock{
			{Policies: []*Policy{policy(""), policy("v1.7.0")}},
			{Policies: []*Policy{policy("v1.5.0")}},
		},
	}
	require.Equal(t, "v1.7.0", group.RequiredAmpelVersion())
	require.Empty(t, (&PolicyGroup{Blocks: []*PolicyBlock{{Policies: []*Policy{policy("")}}}}).RequiredAmpelVersion())

	set := &PolicySet{
		Meta:     &PolicySetMeta{MinAmpelVersion: "v1.6.0"},
		Policies: []*Policy{policy("v1.6.2")},
		Groups:   []*PolicyGroup{group},
	}
	require.Equal(t, "v1.7.0", set.RequiredAmpelVersion())

	set.Groups = nil
	require.Equal(t, "v1.6.2", set.RequiredAmpelVersion())

	// A version cut short is told as it was written
	require.Equal(t, "v1.6", policy("v1.6").RequiredAmpelVersion())
	require.Empty(t, (&PolicySet{}).RequiredAmpelVersion())
}
