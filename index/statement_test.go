// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"encoding/json"
	"testing"

	intotov1 "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	soptions "github.com/policylabs/signer/options"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
	"github.com/policylabs/policy/predicate"
)

func statedIndex() *api.Index {
	return &api.Index{
		Source: Source(testLocator, testCommit),
		Date:   timestamppb.New(testCommitDate),
		Entries: []*api.IndexEntry{
			{
				Path:           pathOSV,
				Kind:           api.MaterialKind_MATERIAL_KIND_POLICY,
				Id:             "no-vulns",
				PredicateTypes: []string{typeOSV + "@v1"},
				Context:        map[string]*api.ContextVal{"b": {Type: "string"}, "a": {Type: "bool"}},
				Annotations:    map[string]string{"example.com/state": "retired", "example.com/owner": "security"},
			},
		},
	}
}

// signIndex signs an index with a new key and returns the signed statement
// and the key.
func signIndex(t *testing.T, idx *api.Index) ([]byte, key.PublicKeyProvider) {
	t.Helper()
	signingKey, err := key.NewGenerator().GenerateKeyPair()
	require.NoError(t, err)
	signed, err := Sign(idx, signer.NewSigner(), soptions.WithKey(signingKey))
	require.NoError(t, err)
	return signed, signingKey
}

// signerSpec returns the identity spec of the signer in a verification.
func signerSpec(t *testing.T, v any) string {
	t.Helper()
	verification, ok := v.(*sapi.Verification)
	require.True(t, ok, "unexpected verification type %T", v)
	require.NotEmpty(t, verification.GetSignature().GetIdentities())
	return verification.GetSignature().GetIdentities()[0].Spec()
}

func TestMarshalJSON(t *testing.T) {
	t.Parallel()
	idx := statedIndex()
	data, err := MarshalJSON(idx)
	require.NoError(t, err)
	require.True(t, json.Valid(data))
	require.NotContains(t, string(data), ": ")
	require.NotContains(t, string(data), "\n")

	again, err := MarshalJSON(proto.Clone(idx).(*api.Index)) //nolint:errcheck,forcetypeassert // Clone returns its input type
	require.NoError(t, err)
	require.Equal(t, string(data), string(again))

	parsed, verification, err := Parse(data)
	require.NoError(t, err)
	require.Nil(t, verification)
	require.True(t, proto.Equal(idx, parsed))
}

func TestStatement(t *testing.T) {
	t.Parallel()
	idx := statedIndex()
	statement, err := Statement(idx)
	require.NoError(t, err)
	require.Equal(t, predicate.IndexPredicateType, statement.GetPredicateType())
	require.Len(t, statement.GetSubjects(), 1)
	require.Equal(t, testCommit, statement.GetSubjects()[0].GetDigest()["gitCommit"])
	require.Equal(t, testLocator, statement.GetSubjects()[0].GetUri())

	// The bare statement reads back
	data, err := statement.ToJson()
	require.NoError(t, err)
	parsed, verification, err := Parse(data)
	require.NoError(t, err)
	require.Nil(t, verification)
	require.True(t, proto.Equal(idx, parsed))

	for _, tc := range []struct {
		name   string
		source *intotov1.ResourceDescriptor
	}{
		{"no-source", nil},
		{"no-digest", &intotov1.ResourceDescriptor{Uri: testLocator}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Statement(&api.Index{Source: tc.source})
			require.Error(t, err)
		})
	}
}

func TestSignAndParse(t *testing.T) {
	t.Parallel()
	idx := statedIndex()
	signed, signingKey := signIndex(t, idx)
	_, otherKey := signIndex(t, idx)

	// Read once to learn the identity of the signer
	_, v, err := Parse(signed, options.WithPublicKey(signingKey))
	require.NoError(t, err)
	spec := signerSpec(t, v)

	t.Run("verified", func(t *testing.T) {
		t.Parallel()
		parsed, verification, err := Parse(signed, options.WithPublicKey(signingKey))
		require.NoError(t, err)
		require.NotNil(t, verification)
		require.True(t, verification.GetVerified())
		require.True(t, proto.Equal(idx, parsed))
	})

	t.Run("signer-allowed", func(t *testing.T) {
		t.Parallel()
		parsed, verification, err := Parse(
			signed, options.WithPublicKey(signingKey), options.WithIdentityString(spec),
		)
		require.NoError(t, err)
		require.True(t, verification.GetVerified())
		require.True(t, proto.Equal(idx, parsed))
	})

	t.Run("signer-not-allowed", func(t *testing.T) {
		t.Parallel()
		// An index signed with another key, verified with that key, but
		// required to be signed by the first one.
		other, otherSigningKey := signIndex(t, idx)
		_, _, err := Parse(other, options.WithPublicKey(otherSigningKey), options.WithIdentityString(spec))
		require.ErrorIs(t, err, ErrSignerNotAllowed)
	})

	t.Run("wrong-key", func(t *testing.T) {
		t.Parallel()
		_, _, err := Parse(signed, options.WithPublicKey(otherKey))
		require.Error(t, err)
	})

	t.Run("bad-identity-spec", func(t *testing.T) {
		t.Parallel()
		_, _, err := Parse(signed, options.WithPublicKey(signingKey), options.WithIdentityString("not an identity"))
		require.Error(t, err)
	})
}

func TestParseUnsigned(t *testing.T) {
	t.Parallel()
	idx := statedIndex()
	bare, err := MarshalJSON(idx)
	require.NoError(t, err)
	statement, err := Statement(idx)
	require.NoError(t, err)
	stated, err := statement.ToJson()
	require.NoError(t, err)

	signed, signingKey := signIndex(t, idx)
	_, v, err := Parse(signed, options.WithPublicKey(signingKey))
	require.NoError(t, err)
	spec := signerSpec(t, v)

	// An index required to be signed by an identity is refused when it
	// is not signed at all, in whatever form it comes.
	for name, data := range map[string][]byte{"bare": bare, "statement": stated} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, err := Parse(data, options.WithIdentityString(spec))
			require.ErrorIs(t, err, ErrNotSigned)
		})
	}
}

func TestParseStatementChecks(t *testing.T) {
	t.Parallel()
	idx := statedIndex()

	// restate returns the statement of the index with its JSON changed
	restate := func(t *testing.T, change func(map[string]any)) []byte {
		t.Helper()
		statement, err := Statement(idx)
		require.NoError(t, err)
		data, err := statement.ToJson()
		require.NoError(t, err)
		fields := map[string]any{}
		require.NoError(t, json.Unmarshal(data, &fields))
		change(fields)
		data, err = json.Marshal(fields)
		require.NoError(t, err)
		return data
	}

	t.Run("other-predicate-type", func(t *testing.T) {
		t.Parallel()
		data := restate(t, func(f map[string]any) { f["predicateType"] = string(predicate.PolicyPredicateType) })
		_, _, err := Parse(data)
		require.Error(t, err)
	})

	t.Run("other-subject", func(t *testing.T) {
		t.Parallel()
		data := restate(t, func(f map[string]any) {
			f["subject"] = []any{map[string]any{
				"name":   testLocator,
				"digest": map[string]any{"gitCommit": "ffffffffffffffffffffffffffffffffffffffff"},
			}}
		})
		_, _, err := Parse(data)
		require.ErrorIs(t, err, ErrSubjectMismatch)
	})

	t.Run("unknown-fields", func(t *testing.T) {
		t.Parallel()
		data := restate(t, func(f map[string]any) {
			pred, ok := f["predicate"].(map[string]any)
			require.True(t, ok)
			pred["addedLater"] = "by a newer version"
		})
		parsed, _, err := Parse(data)
		require.NoError(t, err)
		require.True(t, proto.Equal(idx, parsed))
	})

	t.Run("not-json", func(t *testing.T) {
		t.Parallel()
		_, _, err := Parse([]byte("not an index"))
		require.Error(t, err)
	})
}
