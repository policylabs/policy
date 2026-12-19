// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package v1

import "golang.org/x/mod/semver"

// LaterVersion returns the later of two semantic versions written with
// their v, as the min_ampel_version of the metadata is. A version can be
// cut short: v1.6 is v1.6.0, and of two that are the same version the
// first is returned as it was written. An empty version
// asks for nothing, so the other one is returned. One that is not a
// semantic version loses to one that is: validation is what rejects it.
func LaterVersion(a, b string) string {
	switch {
	case !semver.IsValid(a):
		if semver.IsValid(b) {
			return b
		}
		return ""
	case !semver.IsValid(b):
		return a
	case semver.Compare(b, a) > 0:
		return b
	default:
		return a
	}
}

// RequiredAmpelVersion returns the oldest version of AMPEL that can
// evaluate the policy: the min_ampel_version of its metadata. Empty when
// any version will do.
func (p *Policy) RequiredAmpelVersion() string {
	return LaterVersion(p.GetMeta().GetMinAmpelVersion(), "")
}

// RequiredAmpelVersion returns the oldest version of AMPEL that can
// evaluate the group: the latest min_ampel_version among its own and those
// of the policies of its blocks. Empty when any version will do.
func (grp *PolicyGroup) RequiredAmpelVersion() string {
	version := LaterVersion(grp.GetMeta().GetMinAmpelVersion(), "")
	for _, block := range grp.GetBlocks() {
		for _, p := range block.GetPolicies() {
			version = LaterVersion(version, p.RequiredAmpelVersion())
		}
	}
	return version
}

// RequiredAmpelVersion returns the oldest version of AMPEL that can
// evaluate the policy set: the latest min_ampel_version among its own and
// those of its policies and groups. Empty when any version will do.
func (set *PolicySet) RequiredAmpelVersion() string {
	version := LaterVersion(set.GetMeta().GetMinAmpelVersion(), "")
	for _, p := range set.GetPolicies() {
		version = LaterVersion(version, p.RequiredAmpelVersion())
	}
	for _, grp := range set.GetGroups() {
		version = LaterVersion(version, grp.RequiredAmpelVersion())
	}
	return version
}
