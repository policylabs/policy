// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func leafPolicy(id, title string) string {
	return fmt.Sprintf(`{"id": %q, "tenets": [{"id": "1", "code": "true", "title": %q}]}`, id, title)
}

// sourceWith is a policy set with a policy at each of the locations, written as
// the content of a location object.
func sourceWith(locations ...string) string {
	policies := make([]string, 0, len(locations))
	for i, l := range locations {
		policies = append(policies, fmt.Sprintf("    {\"id\": \"p%d\", source: {location: {%s}}}", i, l))
	}
	return "{\n  # A set of policies\n  id: \"set\"\n  policies: [\n" + strings.Join(policies, "\n") + "\n  ]\n}\n"
}

func uri(locator string) string { return fmt.Sprintf("uri: %q", locator) }

func writeSource(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "set.hjson")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func sha256Of(t *testing.T, content string) string {
	t.Helper()
	digests, err := hashBytes([]byte(content), []string{"sha256"})
	require.NoError(t, err)
	return digests["sha256"]
}

// An update is another policy at the latest commit, not another commit.
func TestCheckUpdatesUpstream(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	community := `{"id": "community", "policies": [{"id": "x", "source": {"location": {"uri": "$/leaf.json"}}}]}`
	first := tr.commit(map[string]string{
		"leaf.json": leafPolicy("leaf", "before"), "set.json": community,
		"same.json": leafPolicy("same", "same"), "spaced.json": leafPolicy("spaced", "same"),
	})
	tr.branch("stable", first)
	tr.tag("v1", first, "An annotated tag")
	last := tr.commit(map[string]string{
		"leaf.json": leafPolicy("leaf", "after"), "spaced.json": "\n" + leafPolicy("spaced", "same") + "\n",
	})

	leafChanged := []*Change{{Action: ChangeChanged, Type: ElementPolicy, ID: "leaf", Fields: []string{"tenets"}}}
	for name, tc := range map[string]struct {
		location string
		update   bool
		changes  []*Change
	}{
		"the policy changed": {uri(tr.locator(first, "leaf.json")), true, leafChanged},
		"a policy behind a self reference changed": {
			uri(tr.locator(first, "set.json")), true,
			[]*Change{{Action: ChangeChanged, Type: ElementPolicy, ID: "x", Fields: []string{"tenets"}}},
		},
		"the repository moved":           {uri(tr.locator(first, "same.json")), false, nil},
		"the repository moved, a digest": {uri(tr.locator(first, "same.json")) + `, digest: {gitCommit: "` + first + `"}`, false, nil},
		"only the spacing changed":       {uri(tr.locator(first, "spaced.json")), false, nil},
		"at the latest commit":           {uri(tr.locator(last, "leaf.json")), false, nil},
		"at the latest commit, short":    {uri(tr.locator(last[:7], "leaf.json")), false, nil},
		"a branch, at its commit":        {uri(tr.locator("stable", "leaf.json")) + `, digest: {gitCommit: "` + first + `"}`, false, nil},
		"a tag, at its commit":           {uri(tr.locator("v1", "leaf.json")) + `, digest: {gitCommit: "` + first + `"}`, false, nil},
		"a commit in the digests":        {uri(tr.locator("", "leaf.json")) + `, digest: {gitCommit: "` + first + `"}`, true, leafChanged},
		"a digest and no commit":         {uri(tr.locator("", "leaf.json")) + `, digest: {sha256: "` + sha256Of(t, leafPolicy("leaf", "after")) + `"}`, false, nil},
		"an old digest and no commit":    {uri(tr.locator("", "leaf.json")) + `, digest: {sha256: "` + sha256Of(t, leafPolicy("leaf", "before")) + `"}`, true, nil},
		"not pinned":                     {uri(tr.locator("", "leaf.json")), true, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			source := writeSource(t, sourceWith(tc.location))
			updates, err := NewUpdater().CheckUpdates(source)
			require.NoError(t, err)
			if !tc.update {
				require.Empty(t, updates)
				return
			}
			require.Len(t, updates[source], 1)
			require.Equal(t, tc.changes, updates[source][0].Changes)
			location := updates[source][0].New.GetLocation()
			require.Contains(t, location.GetUri(), "@"+last+"#")
			require.Equal(t, last, location.GetDigest()["gitCommit"])
		})
	}
}

// A reference that cannot be checked is reported and does not keep the
// others from being updated.
func TestUpdateReportsWhatItCouldNotCheck(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	first := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "before"), "gone.json": leafPolicy("gone", "x")})
	wt, err := tr.repo.Worktree()
	require.NoError(t, err)
	_, err = wt.Remove("gone.json")
	require.NoError(t, err)
	last := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "after")})

	unchecked := []string{
		tr.locator(first, "gone.json"),
		tr.locator(first, "leaf.json") + "x",
		"https://example.invalid/policy.json",
	}
	content := sourceWith(uri(unchecked[0]), uri(tr.locator(first, "leaf.json")), uri(unchecked[1]), uri(unchecked[2]))
	source := writeSource(t, content)

	applied, err := NewUpdater().Update(source)
	var failures RefCheckErrors
	require.ErrorAs(t, err, &failures)
	locations := make([]string, 0, len(failures))
	for _, f := range failures {
		require.Equal(t, source, f.File)
		locations = append(locations, f.Ref.GetSourceURL())
	}
	require.Equal(t, unchecked, locations)
	require.Len(t, applied[source], 1)

	got, err := os.ReadFile(source)
	require.NoError(t, err)
	require.Equal(t, strings.Replace(content, tr.locator(first, "leaf.json")+`"`, tr.locator(last, "leaf.json")+`"`, 1), string(got))
}

// References that share a commit are updated on their own: one whose policy
// is the same keeps the commit it names, in its digests too.
func TestUpdateLeavesOtherReferencesAlone(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	first := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "before"), "same.json": leafPolicy("same", "same")})
	last := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "after")})

	digest := func(commit string) string { return `, digest: {"gitCommit": "` + commit + `"}` }
	same := uri(tr.locator(first, "same.json")) + digest(first)
	at := func(commit string) string { return uri(tr.locator(commit, "leaf.json")) + digest(commit) }
	source := writeSource(t, sourceWith(same, at(first), at(first)))

	applied, err := NewUpdater().Update(source)
	require.NoError(t, err)
	require.Len(t, applied[source], 2)
	got, err := os.ReadFile(source)
	require.NoError(t, err)
	require.Equal(t, sourceWith(same, at(last), at(last)), string(got))

	applied, err = NewUpdater().Update(source)
	require.NoError(t, err)
	require.Empty(t, applied, "there is nothing left to update")
}

// A reference that is only a download location stays one.
func TestUpdateDownloadLocation(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	first := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "before")})
	last := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "after")})
	at := func(commit string) string {
		return fmt.Sprintf("downloadLocation: %q", tr.locator(commit, "leaf.json"))
	}
	source := writeSource(t, sourceWith(at(first)))

	_, err := NewUpdater().Update(source)
	require.NoError(t, err)
	got, err := os.ReadFile(source)
	require.NoError(t, err)
	require.Equal(t, sourceWith(at(last)), string(got))
}

func TestPatchLocationSkipsCommentsAndLongerValues(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	first := tr.commit(map[string]string{"p.json": leafPolicy("p", "before"), "p.json5": leafPolicy("p5", "x")})
	last := tr.commit(map[string]string{"p.json": leafPolicy("p", "after")})
	source := func(commit string) string {
		return "# From " + tr.locator(first, "p.json") + "\n" +
			sourceWith(uri(tr.locator(commit, "p.json")), uri(tr.locator(first, "p.json5")))
	}
	path := writeSource(t, source(first))
	_, err := NewUpdater().Update(path)
	require.NoError(t, err)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, source(last), string(got))
}
