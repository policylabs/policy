// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/policylabs/signer/key"
	soptions "github.com/policylabs/signer/options"
	"github.com/stretchr/testify/require"

	"github.com/policylabs/policy/options"
)

const pkiPolicySigner = "policies@example.com"

// testPKI is a root, an issuing CA under it and the certificate it
// issued to a signing key.
type testPKI struct {
	root, issuing, leaf *x509.Certificate
}

func newTestPKI(t *testing.T, signerKey crypto.PublicKey) *testPKI {
	t.Helper()
	issue := func(tmpl *x509.Certificate, pub crypto.PublicKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) *x509.Certificate {
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
		require.NoError(t, err)
		tmpl.SerialNumber = serial
		tmpl.NotBefore = time.Now().Add(-time.Minute)
		tmpl.NotAfter = time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	authority := func(name string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			Subject:               pkix.Name{CommonName: name},
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent, parentKey = tmpl, priv
		}
		return issue(tmpl, &priv.PublicKey, parent, parentKey), priv
	}

	root, rootKey := authority("Test Root CA", nil, nil)
	issuing, issuingKey := authority("Test Issuing CA", root, rootKey)
	leaf := issue(&x509.Certificate{
		Subject:        pkix.Name{CommonName: "Policy signing"},
		EmailAddresses: []string{pkiPolicySigner},
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, signerKey, issuing, issuingKey)
	return &testPKI{root: root, issuing: issuing, leaf: leaf}
}

// trusting returns a verifier that trusts the certificates and no
// sigstore instance, so that it never reaches the network.
func trusting(certs ...*x509.Certificate) *signer.Verifier {
	var pemData bytes.Buffer
	for _, c := range certs {
		pemData.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return signer.NewVerifier(func(o *soptions.Verifier) {
		o.SigstoreRootsData = []byte(`{"roots":[]}`)
		o.TrustedCertificatesPEM = pemData.Bytes()
	})
}

// principalUnder returns the principal of the policy signer under a
// trusted certificate: the fingerprint of its key and the signer's name.
func principalUnder(t *testing.T, trusted *x509.Certificate) string {
	t.Helper()
	pub, err := key.NewParser().ParsePublicKey(
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: trusted.RawSubjectPublicKeyInfo}),
	)
	require.NoError(t, err)
	return "x509::" + pub.Fingerprint() + "::email:" + pkiPolicySigner
}

// A policy signed with a key and a certificate of an organization's PKI
// verifies when the parser is given a verifier that trusts the PKI, and
// its signer can be pinned as any other.
func TestVerifyPKISignedPolicy(t *testing.T) {
	t.Parallel()

	signingKey, err := key.NewGenerator().GenerateKeyPair()
	require.NoError(t, err)
	public, err := signingKey.PublicKey()
	require.NoError(t, err)
	org := newTestPKI(t, public.Key)
	other := newTestPKI(t, public.Key)

	statement, err := NewSigner().Statement([]byte(`{
		"id": "signed-policy",
		"tenets": [{"id": "t", "code": "true", "predicates": {"types": ["https://example.com/"]}}]
	}`))
	require.NoError(t, err)
	stmtJSON, err := statement.ToJson()
	require.NoError(t, err)
	artifact, err := signer.NewSigner().SignStatement(
		stmtJSON,
		soptions.WithKey(signingKey),
		soptions.WithCertificateChain(org.leaf, org.issuing),
	)
	require.NoError(t, err)
	var signed bytes.Buffer
	_, err = artifact.WriteTo(&signed)
	require.NoError(t, err)

	t.Run("the pki is trusted", func(t *testing.T) {
		t.Parallel()
		pcy, v, err := NewParser().ParseVerifyPolicy(
			signed.Bytes(), options.WithSignatureVerifier(trusting(org.root)),
		)
		require.NoError(t, err)
		require.Equal(t, "signed-policy", pcy.GetId())
		require.NotNil(t, v)
		require.True(t, v.GetVerified())

		id, err := sapi.NewIdentityFromPrincipal(principalUnder(t, org.root))
		require.NoError(t, err)
		require.True(t, v.MatchesIdentity(id))
	})

	t.Run("the signer is pinned", func(t *testing.T) {
		t.Parallel()
		id, err := sapi.NewIdentityFromPrincipal(principalUnder(t, org.root))
		require.NoError(t, err)
		_, v, err := NewParser().ParseVerifyPolicy(
			signed.Bytes(),
			options.WithSignatureVerifier(trusting(org.root)),
			options.WithIdentityString(id.Spec()),
		)
		require.NoError(t, err)
		require.True(t, v.GetVerified())
	})

	t.Run("another signer is pinned", func(t *testing.T) {
		t.Parallel()
		id, err := sapi.NewIdentityFromPrincipal(principalUnder(t, other.root))
		require.NoError(t, err)
		_, v, err := NewParser().ParseVerifyPolicy(
			signed.Bytes(),
			options.WithSignatureVerifier(trusting(org.root)),
			options.WithIdentityString(id.Spec()),
		)
		require.NoError(t, err)
		require.False(t, v.GetVerified())
	})

	t.Run("the compiler takes the verifier", func(t *testing.T) {
		t.Parallel()
		_, pcy, _, v, err := NewCompiler().CompileVerify(
			signed.Bytes(), options.WithSignatureVerifier(trusting(org.root)),
		)
		require.NoError(t, err)
		require.NotNil(t, pcy)
		require.NotNil(t, v)
		require.True(t, v.GetVerified())
	})

	// Not trusted: the policy parses and its verification says the
	// signature did not verify, whatever the bundle brings in it.
	for name, v := range map[string]*signer.Verifier{
		"another pki is trusted": trusting(other.root),
		"no pki is trusted":      trusting(),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, res, err := NewParser().ParseVerifyPolicy(signed.Bytes(), options.WithSignatureVerifier(v))
			require.NoError(t, err)
			require.NotNil(t, res, "an unverified policy came back as unsigned")
			require.False(t, res.GetVerified())
		})
	}
}
