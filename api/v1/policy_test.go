// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestPolicyRefValidate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		mustErr bool
		ref     *PolicyRef
	}{
		{
			"http-requires-hash", true,
			&PolicyRef{
				Location: &intoto.ResourceDescriptor{
					Uri: "http://example.com",
				},
			},
		},
		{
			"vcslocator-requires-hash", true,
			&PolicyRef{
				Location: &intoto.ResourceDescriptor{
					Uri: "git+http://github.com/example",
				},
			},
		},
		{
			"vcslocator-with-digest", false,
			&PolicyRef{
				Location: &intoto.ResourceDescriptor{
					Uri:    "git+http://github.com/example",
					Digest: map[string]string{"sha256": "2347962367823768"},
				},
			},
		},
		{
			"vcslocator-with-commit", false,
			&PolicyRef{
				Location: &intoto.ResourceDescriptor{
					Uri: "git+http://github.com/example@59c8563ff26810478b6ab8ff4c779b4e14385392",
				},
			},
		},
		{
			"invalid-hash-algos", true,
			&PolicyRef{
				Location: &intoto.ResourceDescriptor{
					Digest: map[string]string{"sha2000-deluxe": "59c8563ff26810478b6ab8ff4c779b4e14385392"},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.ref.Validate()
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestParseIdentitySlug(t *testing.T) {
	modeRegexp := SigstoreModeRegexp
	t.Parallel()
	for _, tt := range []struct {
		name    string
		slug    string
		mustErr bool
		expect  *sapi.Identity
	}{
		{
			"sigstore",
			"sigstore::https://token.actions.githubusercontent.com::https://github.com/slsa-framework/slsa-source-poc/.github/workflows/release.yaml@refs/tags/v0.6.1",
			false,
			&sapi.Identity{
				Sigstore: &sapi.IdentitySigstore{
					Issuer:   "https://token.actions.githubusercontent.com",
					Identity: "https://github.com/slsa-framework/slsa-source-poc/.github/workflows/release.yaml@refs/tags/v0.6.1",
				},
			},
		},
		{
			"sigstore-regexp",
			"sigstore(regexp)::https://token.actions.githubusercontent.com::https://github.com/slsa-framework/slsa-source-poc/.github/workflows/release.yaml@refs/tags/v0.6.1",
			false,
			&sapi.Identity{
				Sigstore: &sapi.IdentitySigstore{
					Mode:     &modeRegexp,
					Issuer:   "https://token.actions.githubusercontent.com",
					Identity: "https://github.com/slsa-framework/slsa-source-poc/.github/workflows/release.yaml@refs/tags/v0.6.1",
				},
			},
		},
		{
			"key",
			"key::ed25519::c6d8e2f4g7h9i1j3k5l7m9n2o4p6q8r1s3t5u7v9w2x4y6z8a1b3c5d7e9f1a3b5",
			false,
			&sapi.Identity{
				Key: &sapi.IdentityKey{
					Type: "ed25519",
					Id:   "c6d8e2f4g7h9i1j3k5l7m9n2o4p6q8r1s3t5u7v9w2x4y6z8a1b3c5d7e9f1a3b5",
				},
			},
		},
		{
			"ref",
			"ref:my-key",
			false,
			&sapi.Identity{Ref: &sapi.IdentityRef{Id: "my-key"}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			res, err := sapi.NewIdentityFromSpec(tt.slug)
			if tt.mustErr {
				require.Error(t, err)
			}
			require.NoError(t, err)
			require.True(t, proto.Equal(tt.expect, res), "want: %v got: %v", tt.expect, res)
		})
	}
}

func TestPolicyGroupRefValidate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		ref     *PolicyGroupRef
		mustErr bool
	}{
		{"no location", &PolicyGroupRef{Id: "g"}, false},
		{"url without digest", &PolicyGroupRef{Location: &intoto.ResourceDescriptor{Uri: "https://example.com/g.json"}}, true},
		{"url with digest", &PolicyGroupRef{Location: &intoto.ResourceDescriptor{Uri: "https://example.com/g.json", Digest: map[string]string{"sha256": "ab"}}}, false},
		{"locator without commit", &PolicyGroupRef{Location: &intoto.ResourceDescriptor{Uri: "git+https://github.com/org/repo#g.json"}}, true},
		{"locator with commit", &PolicyGroupRef{Location: &intoto.ResourceDescriptor{Uri: "git+https://github.com/org/repo@9a70ca49804c2b993bb6b62d51d5524f3443d6ec#g.json"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.ref.Validate()
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestValidateReferencePinned checks what makes a reference pinned: a
// digest the compiler checks and that cannot be forged, or a commit.
func TestValidateReferencePinned(t *testing.T) {
	t.Parallel()
	const (
		url      = "https://example.com/policy.json"
		branch   = "git+https://example.com/org/repo@main#policy.json"
		noRev    = "git+https://example.com/org/repo#policy.json"
		commit   = "0c1f9d8b8a2b1c3d4e5f60718293a4b5c6d7e8f9"
		pinned   = "git+https://example.com/org/repo@" + commit + "#policy.json"
		sha256   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
		commit64 = sha256
	)

	for _, tc := range []struct {
		name     string
		uri      string
		download string
		digest   map[string]string
		errText  string
	}{
		{"url-sha256", url, "", map[string]string{"sha256": sha256}, ""},
		{"url-sha512", url, "", map[string]string{"sha512": "00"}, ""},
		{"url-sha3", url, "", map[string]string{"sha3_384": "00"}, ""},
		{"url-git-blob", url, "", map[string]string{"gitBlob": commit}, ""},
		{"url-weak-and-strong", url, "", map[string]string{"md5": "00", "sha256": sha256}, ""},
		{"url-no-digest", url, "", nil, "by URL needs a digest"},
		{"url-md5", url, "", map[string]string{"md5": "00"}, "md5 digests are checked but too weak"},
		{"url-sha1", url, "", map[string]string{"sha1": commit}, "sha1 digests are checked but too weak"},
		{"url-md5-and-sha1", url, "", map[string]string{"md5": "00", "sha1": commit}, "md5, sha1 digests are checked"},
		{"url-git-tree", url, "", map[string]string{"gitTree": commit}, "gitTree digests cannot be checked"},
		{"url-dir-hash", url, "", map[string]string{"dirHash": "h1:abc"}, "dirHash digests cannot be checked"},
		// There is no commit to read a URL at
		{"url-git-commit", url, "", map[string]string{"gitCommit": commit}, "gitCommit digests cannot be checked"},
		{"url-empty-sha256", url, "", map[string]string{"sha256": ""}, "by URL needs a digest"},
		{"url-unknown-algorithm", url, "", map[string]string{"sha420": "00", "sha256": sha256}, "unknown algorithm"},

		{"locator-commit", pinned, "", nil, ""},
		{"locator-commit-weak-digest", pinned, "", map[string]string{"md5": "00"}, ""},
		{"locator-branch", branch, "", nil, "by VCS locator needs a commit"},
		{"locator-no-revision", noRev, "", nil, "by VCS locator needs a commit"},
		{"locator-branch-sha256", branch, "", map[string]string{"sha256": sha256}, ""},
		{"locator-branch-md5", branch, "", map[string]string{"md5": "00"}, "md5 digests are checked but too weak"},
		{"locator-branch-git-tree", branch, "", map[string]string{"gitTree": commit}, "gitTree digests cannot be checked"},
		// A gitCommit digest is the commit the reference is read at
		{"locator-branch-git-commit", branch, "", map[string]string{"gitCommit": commit}, ""},
		{"locator-branch-git-commit-sha256", branch, "", map[string]string{"gitCommit": commit64}, ""},
		{"locator-branch-git-commit-short", branch, "", map[string]string{"gitCommit": "0c1f9d8"}, "by VCS locator needs a commit"},

		// What counts is where the reference is read from
		{"download-location-pinned", branch, pinned, nil, ""},
		{"download-location-not-pinned", pinned, branch, nil, "by VCS locator needs a commit"},

		{"self-reference", "$/policy.json", "", nil, ""},
		{"self-reference-weak-digest", "$/policy.json", "", map[string]string{"md5": "00"}, ""},
		{"no-location", "", "", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			location := &intoto.ResourceDescriptor{Uri: tc.uri, DownloadLocation: tc.download, Digest: tc.digest}
			for name, ref := range map[string]RemoteReference{
				"policy": &PolicyRef{Location: location},
				"group":  &PolicyGroupRef{Location: location},
			} {
				err := ref.Validate()
				if tc.errText == "" {
					require.NoError(t, err, name)
					continue
				}
				require.ErrorContains(t, err, tc.errText, name)
			}
		})
	}

	t.Run("nil-location", func(t *testing.T) {
		t.Parallel()
		require.NoError(t, ValidateReference(&PolicyRef{}))
	})
}
