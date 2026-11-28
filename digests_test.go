// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"crypto/md5"  //nolint:gosec // Digests of the kind references can carry
	"crypto/sha1" //nolint:gosec // Digests of the kind references can carry
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/policy/options"
)

// refJSON returns a policy stanza referencing a uri with the digests given
// as algorithm, value pairs.
func refJSON(t *testing.T, uri string, digests ...string) string {
	t.Helper()
	require.Zero(t, len(digests)%2)
	digest := map[string]string{}
	for i := 0; i+1 < len(digests); i += 2 {
		digest[digests[i]] = digests[i+1]
	}
	location := map[string]any{"uri": uri}
	if len(digest) > 0 {
		location["digest"] = digest
	}
	data, err := json.Marshal(map[string]any{"source": map[string]any{"location": location}})
	require.NoError(t, err)
	return string(data)
}

func setOf(stanzas ...string) []byte {
	return []byte(`{"id": "set", "meta": {}, "policies": [` + strings.Join(stanzas, ",") + `]}`)
}

// TestReferenceDigests checks that every digest of a reference computed
// from content is compared with what the reference was fetched as, not
// only its sha256.
func TestReferenceDigests(t *testing.T) {
	t.Parallel()
	leaf := []byte(testPolicy("leaf"))

	// Computed here with the standard library, not with the hasher the
	// compiler checks them with.
	sum256 := sha256.Sum256(leaf)
	sum512 := sha512.Sum512(leaf)
	sum3 := sha3.Sum384(leaf)
	sumMD5 := md5.Sum(leaf) //nolint:gosec // Digests of the kind references can carry
	blob := sha1.New()      //nolint:gosec // Git names its objects with sha1
	blob.Write(fmt.Appendf(nil, "blob %d\x00", len(leaf)))
	blob.Write(leaf)

	good := map[string]string{
		"sha256":   hex.EncodeToString(sum256[:]),
		"sha512":   hex.EncodeToString(sum512[:]),
		"sha3_384": hex.EncodeToString(sum3[:]),
		"md5":      hex.EncodeToString(sumMD5[:]),
		"gitBlob":  hex.EncodeToString(blob.Sum(nil)),
	}
	wrong := func(algo string) string { return strings.Repeat("0", len(good[algo])) }

	for _, tc := range []struct {
		name     string
		digests  []string
		mismatch string
	}{
		{"no-digest", nil, ""},
		{"sha256", []string{"sha256", good["sha256"]}, ""},
		{"sha512-alone", []string{"sha512", good["sha512"]}, ""},
		{"sha3-384-alone", []string{"sha3_384", good["sha3_384"]}, ""},
		{"md5-alone", []string{"md5", good["md5"]}, ""},
		{"git-blob-alone", []string{"gitBlob", good["gitBlob"]}, ""},
		{"all", []string{
			"sha256", good["sha256"], "sha512", good["sha512"], "sha3_384", good["sha3_384"],
			"md5", good["md5"], "gitBlob", good["gitBlob"],
		}, ""},
		{"uppercase", []string{"sha512", strings.ToUpper(good["sha512"])}, ""},

		{"wrong-sha256", []string{"sha256", wrong("sha256")}, "sha256"},
		{"wrong-sha512-alone", []string{"sha512", wrong("sha512")}, "sha512"},
		{"wrong-sha3-384-alone", []string{"sha3_384", wrong("sha3_384")}, "sha3_384"},
		{"wrong-md5-alone", []string{"md5", wrong("md5")}, "md5"},
		{"wrong-git-blob-alone", []string{"gitBlob", wrong("gitBlob")}, "gitBlob"},
		// A plain sha1 of the content is not the name of its blob
		{"git-blob-is-not-sha1", []string{"gitBlob", hex.EncodeToString(sha1Of(leaf))}, "gitBlob"},
		// The sha256 matching does not excuse the others
		{"wrong-sha512-right-sha256", []string{"sha256", good["sha256"], "sha512", wrong("sha512")}, "sha512"},
		{"right-sha512-wrong-sha256", []string{"sha256", wrong("sha256"), "sha512", good["sha512"]}, "sha256"},
		// The sha384 of the content under the name of its sha3_384
		{"sha384-as-sha3-384", []string{"sha3_384", hex.EncodeToString(sha384Of(leaf))}, "sha3_384"},

		// Not of the content of a file: there is nothing to compare with
		{"git-tree-is-ignored", []string{"gitTree", wrong("md5") + "00000000"}, ""},
		{"git-commit-of-a-url-is-ignored", []string{"gitCommit", wrong("md5") + "00000000"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mem := &memFetcher{scheme: "mem", docs: map[string][]byte{
				"mem://leaf": leaf,
				"mem://set":  setOf(refJSON(t, "mem://leaf", tc.digests...)),
			}}
			set, _, _, err := NewCompiler(WithFetcher(mem)).CompileLocation("mem://set", noVerify)
			if tc.mismatch != "" {
				require.ErrorIs(t, err, ErrDigestMismatch)
				require.ErrorContains(t, err, tc.mismatch+" of")
				require.ErrorContains(t, err, "mem://leaf")
				return
			}
			require.NoError(t, err)
			require.Len(t, set.GetPolicies(), 1)
			require.Equal(t, "leaf", set.GetPolicies()[0].GetId())
		})
	}
}

func sha1Of(data []byte) []byte {
	sum := sha1.Sum(data) //nolint:gosec // Digests of the kind references can carry
	return sum[:]
}

func sha384Of(data []byte) []byte {
	sum := sha512.Sum384(data)
	return sum[:]
}

// TestReferenceDigestsOfStoredContent checks the digests of a reference to
// something the compiler already has. The content is fetched once, for the
// first reference to it, and the others are resolved from the store: what
// they expect of it has to be checked all the same.
func TestReferenceDigestsOfStoredContent(t *testing.T) {
	t.Parallel()
	leaf := []byte(testPolicy("leaf"))
	sum512 := sha512.Sum512(leaf)
	good := hex.EncodeToString(sum512[:])
	wrong := strings.Repeat("0", len(good))

	group := func(stanza string) []byte {
		return []byte(`{"id": "group", "meta": {}, "blocks": [{"id": "b1", "policies": [` + stanza + `]}]}`)
	}
	// The set references the leaf, with no digest, and a group that
	// references the leaf again. The group is read after the leaf is stored.
	root := []byte(`{"id": "set", "meta": {}, "policies": [` + refJSON(t, "mem://leaf") + `],` +
		` "groups": [{"source": {"location": {"uri": "mem://group"}}}]}`)

	for _, tc := range []struct {
		name    string
		stanza  string
		mustErr bool
	}{
		{"by-url", refJSON(t, "mem://leaf", "sha512", good), false},
		{"by-url-wrong", refJSON(t, "mem://leaf", "sha512", wrong), true},
		{"by-id", `{"source": {"id": "leaf", "location": {"uri": "mem://other", "digest": {"sha512": "` + good + `"}}}}`, false},
		{"by-id-wrong", `{"source": {"id": "leaf", "location": {"uri": "mem://other", "digest": {"sha512": "` + wrong + `"}}}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mem := &memFetcher{scheme: "mem", docs: map[string][]byte{
				"mem://leaf": leaf, "mem://set": root, "mem://group": group(tc.stanza),
			}}
			_, _, _, err := NewCompiler(WithFetcher(mem)).CompileLocation("mem://set", noVerify)
			if tc.mustErr {
				require.ErrorIs(t, err, ErrDigestMismatch)
				return
			}
			require.NoError(t, err)

			// The leaf was fetched once
			fetched := 0
			for _, locations := range mem.groups {
				for _, location := range locations {
					if location == "mem://leaf" {
						fetched++
					}
				}
			}
			require.Equal(t, 1, fetched)
		})
	}
}

// TestReferenceCommitDigest checks the gitCommit digest of a reference: it
// is the commit the reference is read at, not a digest of its content.
func TestReferenceCommitDigest(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	first := tr.commit(map[string]string{
		"policies/leaf.json": testPolicy("first"),
		"sets/self.json":     "placeholder",
	})
	second := tr.commit(map[string]string{"policies/leaf.json": testPolicy("second")})
	tr.tag("v2", second, "")
	leaf := "policies/leaf.json"

	for _, tc := range []struct {
		name     string
		uri      string
		commit   string
		marker   string
		location string
		errIs    error
		errText  string
	}{
		{"same-commit", tr.locator(first, leaf), first, "first", tr.locator(first, leaf), nil, ""},
		{"same-commit-uppercase", tr.locator(first, leaf), strings.ToUpper(first), "first", tr.locator(first, leaf), nil, ""},
		{"abbreviated-locator", tr.locator(first[:7], leaf), first, "first", tr.locator(first[:7], leaf), nil, ""},
		{"abbreviated-other-commit", tr.locator(first[:7], leaf), second, "", "", ErrDigestMismatch, "gitCommit"},
		{"other-commit", tr.locator(first, leaf), second, "", "", ErrDigestMismatch, "gitCommit"},
		// A locator naming no commit is read at the one of the digest,
		// wherever its branch or tag is now.
		{"default-branch-reads-digest", tr.locator("", leaf), first, "first", tr.locator(first, leaf), nil, ""},
		{"tag-reads-digest", tr.locator("v2", leaf), first, "first", tr.locator(first, leaf), nil, ""},
		{"no-digest-reads-branch", tr.locator("", leaf), "", "second", tr.locator("", leaf), nil, ""},
		{"not-a-commit", tr.locator(first, leaf), "abc123", "", "", nil, "not the full name of a commit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			digests := []string{}
			if tc.commit != "" {
				digests = []string{"gitCommit", tc.commit}
			}
			set, _, _, err := NewCompiler().Compile(setOf(refJSON(t, tc.uri, digests...)), noVerify)
			switch {
			case tc.errIs != nil:
				require.ErrorIs(t, err, tc.errIs)
				require.ErrorContains(t, err, tc.errText)
				return
			case tc.errText != "":
				require.ErrorContains(t, err, tc.errText)
				return
			}
			require.NoError(t, err)
			require.Len(t, set.GetPolicies(), 1)
			require.Equal(t, tc.marker, set.GetPolicies()[0].GetTenets()[0].GetTitle())
			require.Equal(t, tc.location, set.GetPolicies()[0].GetMeta().GetOrigin().GetDownloadLocation())
		})
	}

	// A self reference is read at the commit of its document. A gitCommit
	// digest on it has to name that commit.
	t.Run("self-reference", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			commit  string
			mustErr bool
		}{
			"commit-of-the-document": {second, false},
			"another-commit":         {first, true},
		} {
			data := setOf(refJSON(t, "$/policies/leaf.json", "gitCommit", tc.commit))
			set, _, _, err := NewCompiler().Compile(
				data, noVerify, options.WithLocation(tr.locator(second, "sets/self.json")),
			)
			if tc.mustErr {
				require.ErrorIs(t, err, ErrDigestMismatch, name)
				continue
			}
			require.NoError(t, err, name)
			require.Equal(t, "second", set.GetPolicies()[0].GetTenets()[0].GetTitle(), name)
		}
	})
}

// TestRequirePinnedReferencesDigests checks that a compiler requiring
// pinned references only takes as pinned a reference with a digest that is
// checked and cannot be forged. Without the requirement the same references
// compile, their digests checked.
func TestRequirePinnedReferencesDigests(t *testing.T) {
	t.Parallel()
	leaf := []byte(testPolicy("leaf"))
	sumMD5 := md5.Sum(leaf) //nolint:gosec // Digests of the kind references can carry
	sum512 := sha512.Sum512(leaf)

	for _, tc := range []struct {
		name    string
		digests []string
		pinned  bool
	}{
		{"sha512", []string{"sha512", hex.EncodeToString(sum512[:])}, true},
		{"md5", []string{"md5", hex.EncodeToString(sumMD5[:])}, false},
		{"sha1", []string{"sha1", hex.EncodeToString(sha1Of(leaf))}, false},
		{"git-tree", []string{"gitTree", hex.EncodeToString(sha1Of(leaf))}, false},
		{"git-commit-of-a-url", []string{"gitCommit", hex.EncodeToString(sha1Of(leaf))}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			docs := map[string][]byte{
				"mem://leaf": leaf,
				"mem://set":  setOf(refJSON(t, "mem://leaf", tc.digests...)),
			}

			_, _, _, err := NewCompiler(
				WithFetcher(&memFetcher{scheme: "mem", docs: docs}),
			).CompileLocation("mem://set", noVerify)
			require.NoError(t, err)

			_, _, _, err = NewCompiler(
				WithFetcher(&memFetcher{scheme: "mem", docs: docs}), WithPinnedReferences(true),
			).CompileLocation("mem://set", noVerify)
			if tc.pinned {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, "is not pinned")
		})
	}
}
