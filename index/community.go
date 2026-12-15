// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/policylabs/attestation"
	sapi "github.com/policylabs/signer/api/v1"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
)

const (
	// CommunityRepository is the OCI repository the index of the community
	// policies (github.com/policylabs/policies) is published to: tagged
	// with each commit of their main branch, and with TagLatest at its
	// head.
	CommunityRepository = "ghcr.io/policylabs/policies/index"

	// CommunityReference names the latest index of the community policies:
	// what a tool reads when it is not told which index to use.
	CommunityReference = CommunityRepository + ":" + TagLatest

	// CommunitySigner is the identity of the workflow that publishes the
	// index of the community policies, as a signer identity string. An
	// index read from CommunityRepository is trusted when signed by it.
	CommunitySigner = "sigstore::https://token.actions.githubusercontent.com::https://github.com/policylabs/policies/.github/workflows/index.yaml@refs/heads/main"
)

const (
	// gitCommitDigest is the digest algorithm the source of an index
	// names its commit under.
	gitCommitDigest = "gitCommit"

	// gitLocatorPrefix starts the locator of a source kept in git.
	gitLocatorPrefix = "git+"
)

// IsCommunity reports if a reference names an index of the community
// policies: CommunityRepository, at any tag or digest.
func IsCommunity(reference string) bool {
	rest, ok := strings.CutPrefix(reference, CommunityRepository)
	return ok && (rest == "" || rest[0] == ':' || rest[0] == '@')
}

// AllowedSigners returns the identities an index read from a location has
// to be signed by: the ones given or, when none are and the location is an
// index of the community policies, CommunitySigner. It returns nil when
// nothing requires the index to be signed.
func AllowedSigners(location string, signers ...string) []string {
	if len(signers) > 0 {
		return signers
	}
	if IsCommunity(location) {
		return []string{CommunitySigner}
	}
	return nil
}

// ReadOptions say how Read verifies an index and reaches a registry. The
// zero value reads a public index with the keyless verification of
// sigstore.
type ReadOptions struct {
	// Signers are the identities allowed to have signed the index, as
	// signer identity strings. When set the index has to be signed, and
	// by one of them. When empty, an index of the community policies has
	// to be signed by CommunitySigner and any other index is read as it
	// is, verifying its signature if it has one.
	Signers []string

	// Verification adds options to the verification of the signature:
	// the keys to verify it with, for an index that is not signed
	// keyless.
	Verification []options.OptFn

	// Registry sets how the registry is reached.
	Registry []RegistryOptFn
}

// Read reads an index from a location: a file when the location names one
// that exists, an OCI reference otherwise (see Parse and Open). It is how
// a tool that takes the location of an index from its user reads it. opts
// may be nil.
//
// The verification is nil for an index that is not signed.
func Read(
	ctx context.Context, location string, opts *ReadOptions,
) (*api.Index, attestation.Verification, error) {
	if opts == nil {
		opts = &ReadOptions{}
	}
	funcs := append([]options.OptFn{}, opts.Verification...)
	if allowed := AllowedSigners(location, opts.Signers...); len(allowed) > 0 {
		funcs = append(funcs, options.WithIdentityString(allowed...))
	}

	// Anything that is not there as a file is taken for a reference. An
	// error other than "does not exist" does not tell them apart: to
	// Windows a reference, with the colon before its tag, is not a file
	// that is missing but a name that is not valid.
	var idx *api.Index
	var verification attestation.Verification
	var err error
	if _, statErr := os.Stat(location); statErr == nil {
		var data []byte
		if data, err = os.ReadFile(location); err == nil {
			idx, verification, err = Parse(data, funcs...)
		}
	} else {
		idx, verification, err = Open(ctx, location, opts.Registry, funcs...)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("reading index %s: %w", location, err)
	}
	return idx, verification, nil
}

// Summary describes an index in a line: how many materials it has, the
// source and commit it was built from, when, and who signed it. The
// verification is the one returned when the index was read.
func Summary(idx *api.Index, verification attestation.Verification) string {
	var b strings.Builder
	fmt.Fprintf(&b, "index of %d policy materials", len(idx.GetEntries()))
	if uri := idx.GetSource().GetUri(); uri != "" {
		fmt.Fprintf(&b, " from %s", strings.TrimPrefix(uri, gitLocatorPrefix))
	}
	if commit := idx.GetSource().GetDigest()[gitCommitDigest]; commit != "" {
		fmt.Fprintf(&b, " at %.12s", commit)
	}
	if idx.GetDate() != nil {
		fmt.Fprintf(&b, " (%s)", idx.GetDate().AsTime().Format("2006-01-02"))
	}

	signers := []string{}
	if v, ok := verification.(*sapi.Verification); ok {
		for _, id := range v.GetSignature().GetIdentities() {
			signers = append(signers, id.Spec())
		}
	}
	switch {
	case verification == nil:
		b.WriteString(", not signed")
	case len(signers) == 0:
		b.WriteString(", signed")
	default:
		fmt.Fprintf(&b, ", signed by %s", strings.Join(signers, ", "))
	}
	return b.String()
}

// Locator returns where to fetch the material of an entry from: its
// location pinned to the commit the index was built from, which a policy
// set can reference and a verifier can load, or its path in an index built
// without a source.
func Locator(e *api.IndexEntry) string {
	if uri := e.GetLocation().GetUri(); uri != "" {
		return uri
	}
	return e.GetPath()
}

// The kinds of material, as people name them.
const (
	KindPolicy = "policy"
	KindSet    = "set"
	KindGroup  = "group"
)

// kindUnknown names a kind of material this package does not know.
const kindUnknown = "unknown"

// KindNames lists the names of the kinds of material, in the order they
// are documented.
func KindNames() []string {
	return []string{KindPolicy, KindSet, KindGroup}
}

// KindName returns the name of a kind of material: KindPolicy, KindSet or
// KindGroup, and "unknown" for any other value.
func KindName(kind api.MaterialKind) string {
	switch kind {
	case api.MaterialKind_MATERIAL_KIND_POLICY:
		return KindPolicy
	case api.MaterialKind_MATERIAL_KIND_POLICY_SET:
		return KindSet
	case api.MaterialKind_MATERIAL_KIND_POLICY_GROUP:
		return KindGroup
	case api.MaterialKind_MATERIAL_KIND_UNSPECIFIED:
	}
	return kindUnknown
}

// KindByName returns the kind of material a name stands for. Case is not
// significant. ok is false when the name is not one of KindNames.
func KindByName(name string) (kind api.MaterialKind, ok bool) {
	switch strings.ToLower(name) {
	case KindPolicy:
		return api.MaterialKind_MATERIAL_KIND_POLICY, true
	case KindSet:
		return api.MaterialKind_MATERIAL_KIND_POLICY_SET, true
	case KindGroup:
		return api.MaterialKind_MATERIAL_KIND_POLICY_GROUP, true
	default:
		return api.MaterialKind_MATERIAL_KIND_UNSPECIFIED, false
	}
}
