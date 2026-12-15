// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"os"
	"path/filepath"
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
)

func TestIsCommunity(t *testing.T) {
	t.Parallel()
	for reference, expect := range map[string]bool{
		CommunityReference:                      true,
		CommunityRepository:                     true,
		CommunityRepository + ":" + testCommit:  true,
		CommunityRepository + "@sha256:abc":     true,
		CommunityRepository + "-mirror:latest":  false,
		CommunityRepository + "/other:latest":   false,
		"ghcr.io/example/policies/index:latest": false,
		"mirror.example/" + CommunityRepository: false,
		"index.json":                            false,
		"":                                      false,
	} {
		require.Equal(t, expect, IsCommunity(reference), reference)
	}
}

func TestAllowedSigners(t *testing.T) {
	t.Parallel()
	other := "sigstore::https://issuer.example::releaser@example.com"
	// The index of the community policies is pinned to its publisher
	require.Equal(t, []string{CommunitySigner}, AllowedSigners(CommunityReference))
	require.Equal(t, []string{CommunitySigner}, AllowedSigners(CommunityRepository+":"+testCommit))
	// unless the caller says who signs it
	require.Equal(t, []string{other}, AllowedSigners(CommunityReference, other))
	// Nothing requires another index to be signed
	require.Nil(t, AllowedSigners("ghcr.io/example/policies/index:latest"))
	require.Nil(t, AllowedSigners("index.json"))
	require.Equal(t, []string{other}, AllowedSigners("index.json", other))
}

func TestRead(t *testing.T) {
	t.Parallel()
	idx := statedIndex()
	bare, err := MarshalJSON(idx)
	require.NoError(t, err)
	signed, signingKey := signIndex(t, idx)
	_, verification, err := Parse(signed, options.WithPublicKey(signingKey))
	require.NoError(t, err)
	spec := signerSpec(t, verification)

	dir := t.TempDir()
	bareFile := filepath.Join(dir, "index.json")
	signedFile := filepath.Join(dir, "index.signed.json")
	require.NoError(t, os.WriteFile(bareFile, bare, 0o600))
	require.NoError(t, os.WriteFile(signedFile, signed, 0o600))

	t.Run("file", func(t *testing.T) {
		t.Parallel()
		read, verification, err := Read(t.Context(), bareFile, nil)
		require.NoError(t, err)
		require.Nil(t, verification)
		require.True(t, proto.Equal(idx, read))
	})

	t.Run("file-has-to-be-signed", func(t *testing.T) {
		t.Parallel()
		_, _, err := Read(t.Context(), bareFile, &ReadOptions{Signers: []string{spec}})
		require.ErrorIs(t, err, ErrNotSigned)
		require.ErrorContains(t, err, bareFile)
	})

	t.Run("signed-file", func(t *testing.T) {
		t.Parallel()
		read, verification, err := Read(t.Context(), signedFile, &ReadOptions{
			Signers:      []string{spec},
			Verification: []options.OptFn{options.WithPublicKey(signingKey)},
		})
		require.NoError(t, err)
		require.True(t, verification.GetVerified())
		require.True(t, proto.Equal(idx, read))
	})

	t.Run("signed-by-another", func(t *testing.T) {
		t.Parallel()
		_, otherKey := signIndex(t, idx)
		_, _, err := Read(t.Context(), signedFile, &ReadOptions{
			Signers:      []string{spec},
			Verification: []options.OptFn{options.WithPublicKey(otherKey)},
		})
		require.Error(t, err)
	})

	t.Run("unreadable-file", func(t *testing.T) {
		t.Parallel()
		// A directory is there, but is not an index: no registry is tried
		_, _, err := Read(t.Context(), dir, nil)
		require.Error(t, err)
		require.ErrorContains(t, err, dir)
	})

	t.Run("registry", func(t *testing.T) {
		t.Parallel()
		repository, registry := startRegistry(t)
		_, err := Push(t.Context(), repository, []string{TagLatest}, signed, registry)
		require.NoError(t, err)

		read, verification, err := Read(t.Context(), repository+":"+TagLatest, &ReadOptions{
			Signers:      []string{spec},
			Verification: []options.OptFn{options.WithPublicKey(signingKey)},
			Registry:     []RegistryOptFn{registry},
		})
		require.NoError(t, err)
		require.True(t, verification.GetVerified())
		require.True(t, proto.Equal(idx, read))

		_, _, err = Read(t.Context(), repository+":missing", &ReadOptions{Registry: []RegistryOptFn{registry}})
		require.Error(t, err)
	})
}

func TestSummary(t *testing.T) {
	t.Parallel()
	idx := statedIndex()
	require.Equal(t,
		"index of 1 policy materials from https://github.com/example/policies at 0123456789ab (2026-12-10), not signed",
		Summary(idx, nil),
	)

	signed, signingKey := signIndex(t, idx)
	_, verification, err := Parse(signed, options.WithPublicKey(signingKey))
	require.NoError(t, err)
	require.Contains(t, Summary(idx, verification), ", signed by "+signerSpec(t, verification))

	require.Equal(t, "index of 0 policy materials, not signed", Summary(&api.Index{}, nil))
}

func TestLocator(t *testing.T) {
	t.Parallel()
	pinned := testLocator + "@" + testCommit + "#" + pathOSV
	require.Equal(t, pinned, Locator(&api.IndexEntry{
		Path: pathOSV, Location: &intoto.ResourceDescriptor{Uri: pinned},
	}))
	// An index built without a source has only paths
	require.Equal(t, pathOSV, Locator(&api.IndexEntry{Path: pathOSV}))
}

func TestKindNames(t *testing.T) {
	t.Parallel()
	require.Equal(t, []string{KindPolicy, KindSet, KindGroup}, KindNames())
	for _, name := range KindNames() {
		kind, ok := KindByName(name)
		require.True(t, ok, name)
		require.Equal(t, name, KindName(kind))
	}
	kind, ok := KindByName("SET")
	require.True(t, ok)
	require.Equal(t, api.MaterialKind_MATERIAL_KIND_POLICY_SET, kind)

	_, ok = KindByName("policies")
	require.False(t, ok)
	require.Equal(t, "unknown", KindName(api.MaterialKind_MATERIAL_KIND_UNSPECIFIED))
}
