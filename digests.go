// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/carabiner-dev/hasher"
	"github.com/carabiner-dev/vcslocator"
	intoto "github.com/in-toto/attestation/go/v1"

	api "github.com/policylabs/policy/api/v1"
)

// ErrDigestMismatch is returned when a digest of a reference is not the one
// of what the reference was resolved to.
var ErrDigestMismatch = errors.New("reference digest does not match")

// verifyReferenceDigests checks the digests of a reference against the
// content it resolved to, whose sha256 is contentHash.
//
// Every digest in an algorithm computed from content is compared with the
// one of the content. A gitCommit digest is compared with the commit the
// reference is read at, see verifyReferenceCommit. Digests in the other
// algorithms of the in-toto catalog (gitTree, gitTag, dirHash) are not of
// the content of a file and cannot be checked: they are ignored here, and a
// reference with only those does not count as pinned.
func verifyReferenceDigests(ref api.RemoteReference, content []byte, contentHash string) error {
	if ref == nil || ref.GetLocation() == nil {
		return nil
	}
	if err := verifyReferenceCommit(ref); err != nil {
		return err
	}

	expected := hasher.HashSet{}
	for algo, value := range ref.GetLocation().GetDigest() {
		switch {
		case algo == string(intoto.AlgorithmSHA256):
			// Already computed, it is how the content is indexed.
			if !strings.EqualFold(value, contentHash) {
				return fmt.Errorf(
					"%w: sha256 of %q is %s, the reference expects %s",
					ErrDigestMismatch, ref.GetSourceURL(), contentHash, value,
				)
			}
		case api.IsContentDigestAlgorithm(algo):
			expected[intoto.HashAlgorithm(algo)] = value
		}
	}
	if len(expected) == 0 {
		return nil
	}

	err := hasher.New().CheckReader(bytes.NewReader(content), &expected)
	var mismatch *hasher.MismatchError
	if errors.As(err, &mismatch) {
		algo := mismatch.Algorithms[0]
		return fmt.Errorf(
			"%w: %s of %q is %s, the reference expects %s",
			ErrDigestMismatch, algo, ref.GetSourceURL(), mismatch.Computed[algo], mismatch.Expected[algo],
		)
	}
	if err != nil {
		return fmt.Errorf("checking the digests of %q: %w", ref.GetSourceURL(), err)
	}
	return nil
}

// referenceCommitDigest returns the gitCommit digest of a reference and the
// components of the VCS locator it is read from. The components are nil when
// the reference has no such digest or is not read from a VCS locator, as
// there is no commit to compare the digest with.
func referenceCommitDigest(ref api.RemoteReference) (string, *vcslocator.Components, error) {
	if ref == nil || ref.GetLocation() == nil {
		return "", nil, nil
	}
	commit, ok := ref.GetLocation().GetDigest()[string(intoto.AlgorithmGitCommit)]
	if !ok {
		return "", nil, nil
	}
	source := ref.GetSourceURL()
	if !strings.HasPrefix(source, "git+") {
		return "", nil, nil
	}

	commit = strings.ToLower(commit)
	if !fullCommitRegex.MatchString(commit) {
		return "", nil, fmt.Errorf("gitCommit digest %q of reference %q is not the full name of a commit", commit, source)
	}
	comps, err := vcslocator.Locator(source).Parse()
	if err != nil {
		return "", nil, fmt.Errorf("parsing VCS locator: %w", err)
	}
	return commit, comps, nil
}

// verifyReferenceCommit checks the gitCommit digest of a reference against
// the commit its VCS locator names, which may be abbreviated.
func verifyReferenceCommit(ref api.RemoteReference) error {
	commit, comps, err := referenceCommitDigest(ref)
	if err != nil || comps == nil || comps.Commit == "" {
		return err
	}
	if !strings.HasPrefix(commit, strings.ToLower(comps.Commit)) {
		return fmt.Errorf(
			"%w: %q is read at commit %s, the reference expects gitCommit %s",
			ErrDigestMismatch, ref.GetSourceURL(), comps.Commit, commit,
		)
	}
	return nil
}

// pinReferenceToCommitDigest makes a reference with a gitCommit digest be
// read at that commit when its VCS locator names a branch, a tag or no
// revision. The locator at the commit is recorded as the download location
// of the reference, which is where it is fetched from.
//
// A locator that names another commit is an error.
func pinReferenceToCommitDigest(ref api.RemoteReference) error {
	commit, comps, err := referenceCommitDigest(ref)
	if err != nil || comps == nil {
		return err
	}
	if comps.Commit != "" {
		return verifyReferenceCommit(ref)
	}
	ref.GetLocation().DownloadLocation = vcsLocatorAt(comps, commit, comps.SubPath)
	return nil
}
