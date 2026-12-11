// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	intoto "github.com/in-toto/attestation/go/v1"
)

const (
	originRemote = "origin"
	locatorHTTPS = "git+https://"
)

// defaultBranchRefs are the references read, in order, to find the head of
// the default branch of the origin remote. The first is the one a clone
// records. A checkout that fetched a single branch does not have it, so the
// usual names follow.
var defaultBranchRefs = []plumbing.ReferenceName{
	plumbing.NewRemoteHEADReferenceName(originRemote),
	plumbing.NewRemoteReferenceName(originRemote, "main"),
	plumbing.NewRemoteReferenceName(originRemote, "master"),
}

// Revision describes the revision checked out in the git repository holding
// a collection of policy materials.
type Revision struct {
	// Locator is the VCS locator of the repository, formed from the URL
	// of its origin remote and always written over https
	// (git+https://host/org/repo), whatever transport the remote uses.
	// Empty when the repository has no origin remote.
	Locator string

	// Commit is the hash of the commit checked out.
	Commit string

	// Date is the committer date of the commit.
	Date time.Time

	// Modified lists the files that differ from the commit: changed,
	// added, removed or not tracked. Paths are slash separated, relative
	// to the root of the repository, and sorted.
	//
	// The files git ignores through the repository's .gitignore files are
	// left out, those ignored only by the user's own configuration are
	// not.
	Modified []string

	// DefaultBranchHead is true when the commit is the head of the default
	// branch of the origin remote, as last fetched.
	DefaultBranchHead bool
}

// ReadRevision reads the revision checked out in the git repository whose
// root is dir. It fails when dir is not the root of a repository: the paths
// in an index are those of the repository.
func ReadRevision(dir string) (*Revision, error) {
	repo, err := git.PlainOpenWithOptions(dir, &git.PlainOpenOptions{EnableDotGitCommonDir: true})
	if err != nil {
		return nil, fmt.Errorf("opening the repository at %s: %w", dir, err)
	}

	head, err := repo.Head()
	if err != nil {
		return nil, fmt.Errorf("reading HEAD: %w", err)
	}
	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return nil, fmt.Errorf("reading commit %s: %w", head.Hash(), err)
	}

	rev := &Revision{
		Commit: head.Hash().String(),
		Date:   commit.Committer.When,
	}

	if rev.Locator, err = originLocator(repo); err != nil {
		return nil, err
	}

	for _, name := range defaultBranchRefs {
		ref, err := repo.Reference(name, true)
		if err != nil {
			continue
		}
		rev.DefaultBranchHead = ref.Hash() == head.Hash()
		break
	}

	if rev.Modified, err = modifiedFiles(repo); err != nil {
		return nil, err
	}
	return rev, nil
}

// Source returns the descriptor of the collection at the revision, as the
// index builder expects it (see Options.Source).
func (r *Revision) Source() *intoto.ResourceDescriptor {
	return Source(r.Locator, r.Commit)
}

// ModifiedMaterials returns the modified files that the index builder
// reads: those it takes as candidates when walking the collection. An index
// built while there are any does not describe the commit.
func (r *Revision) ModifiedMaterials() []string {
	materials := []string{}
	for _, p := range r.Modified {
		if ext := path.Ext(p); ext != extJSON && ext != extHJSON {
			continue
		}
		// The directory of a file at the root is "."
		inSkipped := slices.ContainsFunc(strings.Split(path.Dir(p), "/"), func(name string) bool {
			return name != "." && skipDir(name)
		})
		if !inSkipped {
			materials = append(materials, p)
		}
	}
	return materials
}

// modifiedFiles lists the files of the worktree that differ from HEAD.
func modifiedFiles(repo *git.Repository) ([]string, error) {
	wt, err := repo.Worktree()
	if err != nil {
		return nil, fmt.Errorf("opening the worktree: %w", err)
	}
	status, err := wt.Status()
	if err != nil {
		return nil, fmt.Errorf("reading the worktree status: %w", err)
	}
	modified := []string{}
	for file, s := range status {
		if s.Worktree != git.Unmodified || s.Staging != git.Unmodified {
			modified = append(modified, file)
		}
	}
	sort.Strings(modified)
	return modified, nil
}

// originLocator returns the VCS locator of the origin remote of a
// repository, or an empty string when it has none.
func originLocator(repo *git.Repository) (string, error) {
	remote, err := repo.Remote(originRemote)
	if err != nil {
		if errors.Is(err, git.ErrRemoteNotFound) {
			return "", nil
		}
		return "", fmt.Errorf("reading the origin remote: %w", err)
	}
	urls := remote.Config().URLs
	if len(urls) == 0 {
		return "", nil
	}
	return remoteLocator(urls[0])
}

// remoteLocator converts the URL of a git remote to a VCS locator over
// https. A locator names the repository for whoever reads the index, who
// may not have the access the remote was cloned with.
func remoteLocator(rawURL string) (string, error) {
	// SCP style: git@host:org/repo.git
	if !strings.Contains(rawURL, "://") {
		userHost, repoPath, ok := strings.Cut(rawURL, ":")
		_, host, hasUser := strings.Cut(userHost, "@")
		if !ok || !hasUser || host == "" || repoPath == "" {
			return "", fmt.Errorf("unable to form a locator from the remote URL %q", rawURL)
		}
		return locatorHTTPS + host + "/" + cleanRepoPath(repoPath), nil
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parsing the remote URL: %w", err)
	}
	switch u.Scheme {
	case "https", "http", "ssh", "git":
	default:
		return "", fmt.Errorf("unable to form a locator from the remote URL %q: unsupported scheme", rawURL)
	}
	if u.Hostname() == "" || cleanRepoPath(u.Path) == "" {
		return "", fmt.Errorf("unable to form a locator from the remote URL %q", rawURL)
	}
	return locatorHTTPS + u.Hostname() + "/" + cleanRepoPath(u.Path), nil
}

func cleanRepoPath(p string) string {
	return strings.TrimSuffix(strings.Trim(p, "/"), ".git")
}
