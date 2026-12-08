// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package options

import (
	"github.com/policylabs/signer"
	"github.com/policylabs/signer/key"
)

type VerificationOptions struct {
	PublicKeys      []key.PublicKeyProvider
	IdentityStrings []string

	// SignatureVerifier verifies the signature of the policy material in
	// place of the verifier shared by the process, which trusts sigstore
	// only. It is how material signed with a key and a certificate of an
	// organization's own PKI verifies: with a verifier that trusts the
	// certificates of the PKI. Nil keeps the shared verifier.
	SignatureVerifier *signer.Verifier
}

var DefaultVerificationOptions = VerificationOptions{}

func WithPublicKey(keys ...key.PublicKeyProvider) OptFn {
	return func(opts Options) error {
		switch o := opts.(type) {
		case *ParseOptions:
			o.PublicKeys = append(o.PublicKeys, keys...)
		case *CompileOptions:
			o.PublicKeys = append(o.PublicKeys, keys...)
		case *VerificationOptions:
			o.PublicKeys = append(o.PublicKeys, keys...)
		default:
			return ErrUnsupportedOptionsType
		}
		return nil
	}
}

// WithSignatureVerifier sets the verifier of the signature of the policy
// material, see VerificationOptions.SignatureVerifier.
func WithSignatureVerifier(v *signer.Verifier) OptFn {
	return func(opts Options) error {
		switch o := opts.(type) {
		case *ParseOptions:
			o.SignatureVerifier = v
		case *CompileOptions:
			o.SignatureVerifier = v
		case *VerificationOptions:
			o.SignatureVerifier = v
		default:
			return ErrUnsupportedOptionsType
		}
		return nil
	}
}

func WithIdentityString(istrings ...string) OptFn {
	return func(opts Options) error {
		switch o := opts.(type) {
		case *ParseOptions:
			o.IdentityStrings = append(o.IdentityStrings, istrings...)
		case *CompileOptions:
			o.IdentityStrings = append(o.IdentityStrings, istrings...)
		case *VerificationOptions:
			o.IdentityStrings = append(o.IdentityStrings, istrings...)
		default:
			return ErrUnsupportedOptionsType
		}
		return nil
	}
}
