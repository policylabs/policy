// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/require"
)

var testCommitDate = time.Date(2026, 12, 10, 8, 30, 0, 0, time.UTC)

// testRepo is a git repository in a temporary directory.
type testRepo struct {
	t    *testing.T
	dir  string
	repo *git.Repository
}

func newTestRepo(t *testing.T) *testRepo {
	t.Helper()
	dir := t.TempDir()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	return &testRepo{t: t, dir: dir, repo: repo}
}

func (tr *testRepo) write(name, content string) {
	tr.t.Helper()
	full := filepath.Join(tr.dir, filepath.FromSlash(name))
	require.NoError(tr.t, os.MkdirAll(filepath.Dir(full), 0o700))
	require.NoError(tr.t, os.WriteFile(full, []byte(content), 0o600))
}

// commit commits every file in the worktree and returns the commit hash.
func (tr *testRepo) commit() plumbing.Hash {
	tr.t.Helper()
	wt, err := tr.repo.Worktree()
	require.NoError(tr.t, err)
	require.NoError(tr.t, wt.AddGlob("."))
	sig := &object.Signature{Name: "Test", Email: "test@example.com", When: testCommitDate}
	hash, err := wt.Commit("test commit", &git.CommitOptions{Author: sig, Committer: sig, AllowEmptyCommits: true})
	require.NoError(tr.t, err)
	return hash
}

func (tr *testRepo) setOrigin(url string) {
	tr.t.Helper()
	_, err := tr.repo.CreateRemote(&config.RemoteConfig{Name: originRemote, URLs: []string{url}})
	require.NoError(tr.t, err)
}

func (tr *testRepo) setRef(name plumbing.ReferenceName, hash plumbing.Hash) {
	tr.t.Helper()
	require.NoError(tr.t, tr.repo.Storer.SetReference(plumbing.NewHashReference(name, hash)))
}

func TestReadRevision(t *testing.T) {
	t.Parallel()

	t.Run("clean", func(t *testing.T) {
		t.Parallel()
		tr := newTestRepo(t)
		tr.write("vex/present.json", vexPolicy)
		hash := tr.commit()
		tr.setOrigin("git@github.com:example/policies.git")

		rev, err := ReadRevision(tr.dir)
		require.NoError(t, err)
		require.Equal(t, hash.String(), rev.Commit)
		require.True(t, testCommitDate.Equal(rev.Date))
		require.Equal(t, testLocator, rev.Locator)
		require.Empty(t, rev.Modified)
		require.Empty(t, rev.ModifiedMaterials())
		require.False(t, rev.DefaultBranchHead)

		source := rev.Source()
		require.Equal(t, testLocator, source.GetUri())
		require.Equal(t, hash.String(), source.GetDigest()["gitCommit"])
	})

	t.Run("no-origin", func(t *testing.T) {
		t.Parallel()
		tr := newTestRepo(t)
		tr.write("vex/present.json", vexPolicy)
		tr.commit()

		rev, err := ReadRevision(tr.dir)
		require.NoError(t, err)
		require.Empty(t, rev.Locator)
		require.False(t, rev.DefaultBranchHead)
	})

	t.Run("modified", func(t *testing.T) {
		t.Parallel()
		tr := newTestRepo(t)
		tr.write(".gitignore", "ignored.json\n")
		tr.write("vex/present.json", vexPolicy)
		tr.write("vex/removed.hjson", vexPolicy)
		tr.write("README.md", "# Policies\n")
		tr.commit()

		tr.write("vex/present.json", sbomPolicy)   // changed
		tr.write("sbom/author.hjson", sbomPolicy)  // not tracked
		tr.write("root.json", vexPolicy)           // not tracked, at the root
		tr.write("README.md", "# More policies\n") // changed, not a material
		tr.write("testdata/case.json", vexPolicy)  // not read by the builder
		tr.write("_wip/draft.hjson", vexPolicy)    // not read by the builder
		tr.write("ignored.json", vexPolicy)        // ignored by git
		require.NoError(t, os.Remove(filepath.Join(tr.dir, "vex", "removed.hjson")))

		rev, err := ReadRevision(tr.dir)
		require.NoError(t, err)
		require.Equal(t, []string{
			"README.md", "_wip/draft.hjson", "root.json", "sbom/author.hjson",
			"testdata/case.json", "vex/present.json", "vex/removed.hjson",
		}, rev.Modified)
		require.Equal(t, []string{
			"root.json", "sbom/author.hjson", "vex/present.json", "vex/removed.hjson",
		}, rev.ModifiedMaterials())
	})

	t.Run("default-branch-head", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name   string
			refs   func(first, second plumbing.Hash) map[plumbing.ReferenceName]plumbing.Hash
			expect bool
		}{
			{"at-head", func(_, second plumbing.Hash) map[plumbing.ReferenceName]plumbing.Hash {
				return map[plumbing.ReferenceName]plumbing.Hash{plumbing.NewRemoteReferenceName(originRemote, "main"): second}
			}, true},
			{"behind", func(first, _ plumbing.Hash) map[plumbing.ReferenceName]plumbing.Hash {
				return map[plumbing.ReferenceName]plumbing.Hash{plumbing.NewRemoteReferenceName(originRemote, "main"): first}
			}, false},
			{"master", func(_, second plumbing.Hash) map[plumbing.ReferenceName]plumbing.Hash {
				return map[plumbing.ReferenceName]plumbing.Hash{plumbing.NewRemoteReferenceName(originRemote, "master"): second}
			}, true},
			{"other-branch", func(_, second plumbing.Hash) map[plumbing.ReferenceName]plumbing.Hash {
				return map[plumbing.ReferenceName]plumbing.Hash{plumbing.NewRemoteReferenceName(originRemote, "feature"): second}
			}, false},
			// The remote's HEAD wins over the usual branch names
			{"remote-head-wins", func(first, second plumbing.Hash) map[plumbing.ReferenceName]plumbing.Hash {
				return map[plumbing.ReferenceName]plumbing.Hash{
					plumbing.NewRemoteHEADReferenceName(originRemote):     first,
					plumbing.NewRemoteReferenceName(originRemote, "main"): second,
				}
			}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				tr := newTestRepo(t)
				tr.write("vex/present.json", vexPolicy)
				first := tr.commit()
				tr.write("sbom/author.json", sbomPolicy)
				second := tr.commit()
				tr.setOrigin("https://github.com/example/policies")
				for name, hash := range tc.refs(first, second) {
					tr.setRef(name, hash)
				}

				rev, err := ReadRevision(tr.dir)
				require.NoError(t, err)
				require.Equal(t, second.String(), rev.Commit)
				require.Equal(t, tc.expect, rev.DefaultBranchHead)
			})
		}
	})

	t.Run("not-a-repository", func(t *testing.T) {
		t.Parallel()
		_, err := ReadRevision(t.TempDir())
		require.Error(t, err)
	})

	t.Run("not-the-root", func(t *testing.T) {
		t.Parallel()
		tr := newTestRepo(t)
		tr.write("vex/present.json", vexPolicy)
		tr.commit()
		_, err := ReadRevision(filepath.Join(tr.dir, "vex"))
		require.Error(t, err)
	})

	t.Run("no-commits", func(t *testing.T) {
		t.Parallel()
		tr := newTestRepo(t)
		_, err := ReadRevision(tr.dir)
		require.Error(t, err)
	})
}

func TestRemoteLocator(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		url     string
		expect  string
		mustErr bool
	}{
		{"https", "https://github.com/example/policies", testLocator, false},
		{"https-dot-git", "https://github.com/example/policies.git", testLocator, false},
		{"https-trailing-slash", "https://github.com/example/policies/", testLocator, false},
		{"https-credentials", "https://user:secret@github.com/example/policies.git", testLocator, false},
		{"http", "http://github.com/example/policies", testLocator, false},
		{"scp", "git@github.com:example/policies.git", testLocator, false},
		{"ssh", "ssh://git@github.com/example/policies.git", testLocator, false},
		{"ssh-port", "ssh://git@github.com:2222/example/policies.git", testLocator, false},
		{"git", "git://github.com/example/policies.git", testLocator, false},
		{"nested-path", "https://gitlab.com/group/sub/policies.git", "git+https://gitlab.com/group/sub/policies", false},
		{"file", "file:///srv/git/policies.git", "", true},
		{"local-path", "/srv/git/policies.git", "", true},
		{"no-path", "https://github.com", "", true},
		{"scp-no-path", "git@github.com:", "", true},
		{"empty", "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			locator, err := remoteLocator(tc.url)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, locator)
		})
	}
}
