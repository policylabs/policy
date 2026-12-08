// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A policy can pin a signer that an organization's own PKI named in a
// certificate: an X.509 identity, by the fingerprint of the key of the
// trusted certificate and a name of the signer's certificate.
func TestCompileX509Identities(t *testing.T) {
	t.Parallel()
	const (
		root      = "sha256:69c4ec86cc6a54289d04837d1e78426d129a30999c95b0a9ccc02e9ea6a939b9"
		name      = "email:release@example.com"
		principal = "x509::" + root + "::" + name
	)

	t.Run("policy", func(t *testing.T) {
		t.Parallel()
		set, pcy, grp, err := NewCompiler().Compile([]byte(`{
			"id": "signed-by-release",
			"identities": [{"x509": {"root": "` + root + `", "name": "` + name + `"}}],
			"tenets": [{"id": "t", "code": "true", "predicates": {"types": ["https://example.com/"]}}]
		}`))
		require.NoError(t, err)
		require.Nil(t, set)
		require.Nil(t, grp)
		require.NotNil(t, pcy)
		require.Len(t, pcy.GetIdentities(), 1)
		require.Equal(t, principal, pcy.GetIdentities()[0].Principal())
		require.Equal(t, root, pcy.GetIdentities()[0].GetX509().GetRoot())
		require.Equal(t, name, pcy.GetIdentities()[0].GetX509().GetName())

		// A certificate identity brings no key to verify with: the
		// verifier is told which certificates to trust.
		keys, err := pcy.PublicKeys()
		require.NoError(t, err)
		require.Empty(t, keys)
	})

	t.Run("policy set", func(t *testing.T) {
		t.Parallel()
		set, _, _, err := NewCompiler().Compile([]byte(`{
			"id": "set",
			"common": {
				"identities": [{"x509": {"root": "` + root + `", "name": "` + name + `"}}]
			},
			"policies": [{
				"id": "p",
				"tenets": [{"id": "t", "code": "true", "predicates": {"types": ["https://example.com/"]}}]
			}]
		}`))
		require.NoError(t, err)
		require.NotNil(t, set)
		require.Len(t, set.GetCommon().GetIdentities(), 1)
		require.Equal(t, principal, set.GetCommon().GetIdentities()[0].Principal())
	})
}
