// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/envelope"
	"github.com/policylabs/collector/statement/intoto"
	"github.com/policylabs/signer"
	sapi "github.com/policylabs/signer/api/v1"
	soptions "github.com/policylabs/signer/options"
	"google.golang.org/protobuf/encoding/protojson"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
	"github.com/policylabs/policy/predicate"
)

const statementPayloadType = "application/vnd.in-toto+json"

var (
	// ErrNotSigned is returned when reading an index that is required to
	// be signed and is not.
	ErrNotSigned = errors.New("the index is not signed")

	// ErrSignerNotAllowed is returned when reading an index signed by
	// none of the identities it is required to be signed by.
	ErrSignerNotAllowed = errors.New("the index is not signed by an allowed identity")

	// ErrSubjectMismatch is returned when reading an index from a
	// statement about something other than the source of the index.
	ErrSubjectMismatch = errors.New("the statement is not about the source of the index")
)

// MarshalJSON returns the index as JSON, written the same way every time:
// protojson output is only stable for one build of a program.
func MarshalJSON(idx *api.Index) ([]byte, error) {
	data, err := protojson.Marshal(idx)
	if err != nil {
		return nil, fmt.Errorf("marshaling the index: %w", err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		return nil, fmt.Errorf("compacting the index: %w", err)
	}
	return compact.Bytes(), nil
}

// Statement wraps an index in an in-toto statement. Its subject is the
// source of the index, the collection at the indexed revision, which an
// index needs to have, digest included, to be stated.
func Statement(idx *api.Index) (*intoto.Statement, error) {
	if len(idx.GetSource().GetDigest()) == 0 {
		return nil, errors.New("the index has no source to be the subject of the statement, or it has no digest")
	}
	data, err := MarshalJSON(idx)
	if err != nil {
		return nil, err
	}
	return intoto.NewStatement(
		intoto.WithPredicate(&predicate.Index{Parsed: idx, Data: data}),
		intoto.WithSubject(idx.GetSource()),
	), nil
}

// Sign states an index (see Statement) and signs the statement with the
// signer handed in. It returns the signed statement in the format the
// signer writes: a sigstore bundle unless it is set up otherwise.
func Sign(idx *api.Index, s *signer.Signer, funcs ...soptions.SignOptFn) ([]byte, error) {
	statement, err := Statement(idx)
	if err != nil {
		return nil, err
	}
	stmtJSON, err := statement.ToJson()
	if err != nil {
		return nil, fmt.Errorf("marshaling the statement: %w", err)
	}

	funcs = append([]soptions.SignOptFn{soptions.WithPayloadType(statementPayloadType)}, funcs...)
	artifact, err := s.SignStatement(stmtJSON, funcs...)
	if err != nil {
		return nil, fmt.Errorf("signing the index: %w", err)
	}
	var signed bytes.Buffer
	if _, err := artifact.WriteTo(&signed); err != nil {
		return nil, fmt.Errorf("writing the signed index: %w", err)
	}
	return signed.Bytes(), nil
}

// Parse reads an index from a signed statement (a sigstore bundle or a DSSE
// envelope), from a bare statement or from the JSON of the index alone.
//
// The signature of a signed statement is always verified, with the keys or
// the verifier in the options if any (options.WithPublicKey,
// options.WithSignatureVerifier), and the verification is returned. An
// index that is not signed parses with a nil verification, unless the
// options name the identities allowed to sign it (options.WithIdentityString):
// then the index has to be signed, and by one of them.
//
// A statement has to carry the index predicate type and be about the
// source the index names.
func Parse(data []byte, funcs ...options.OptFn) (*api.Index, attestation.Verification, error) {
	opts := options.DefaultVerificationOptions
	for _, fn := range funcs {
		if err := fn(&opts); err != nil {
			return nil, nil, err
		}
	}

	statement, verification, err := openStatement(&opts, data)
	if err != nil {
		return nil, nil, err
	}
	if err := checkSigner(&opts, verification); err != nil {
		return nil, nil, err
	}

	// Not a statement: the index alone
	if statement == nil {
		idx, err := unmarshalIndex(data)
		return idx, nil, err
	}

	if t := statement.GetPredicateType(); t != predicate.IndexPredicateType {
		return nil, nil, fmt.Errorf("the statement does not carry an index: its predicate type is %q", t)
	}
	if statement.GetPredicate() == nil {
		return nil, nil, errors.New("the statement has no predicate")
	}
	idx, err := unmarshalIndex(statement.GetPredicate().GetData())
	if err != nil {
		return nil, nil, err
	}

	about := false
	for _, subject := range statement.GetSubjects() {
		if attestation.SubjectsMatch(subject, idx.GetSource()) {
			about = true
			break
		}
	}
	if !about {
		return nil, nil, ErrSubjectMismatch
	}
	return idx, verification, nil
}

// openStatement returns the statement in the data, with the verification
// of its signature when it comes in a signed envelope. It returns a nil
// statement when the data is the index alone.
func openStatement(opts *options.VerificationOptions, data []byte) (attestation.Statement, attestation.Verification, error) {
	// The envelope parsers take any JSON document for a predicate of some
	// kind, so what the data is has to be told from its fields first.
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, nil, fmt.Errorf("parsing the index: %w", err)
	}
	if _, ok := fields["_type"]; ok {
		statement, err := (&intoto.Parser{}).Parse(data)
		if err != nil {
			return nil, nil, fmt.Errorf("parsing the statement of the index: %w", err)
		}
		return statement, nil, nil
	}
	if !isEnvelope(fields) {
		return nil, nil, nil
	}

	envelopes, err := envelope.Parsers.Parse(bytes.NewReader(data))
	if err != nil {
		return nil, nil, fmt.Errorf("parsing the envelope of the index: %w", err)
	}
	if len(envelopes) == 0 || envelopes[0].GetStatement() == nil {
		return nil, nil, errors.New("the envelope of the index has no statement")
	}

	env := envelopes[0]
	verifyArgs := []any{opts.PublicKeys}
	if opts.SignatureVerifier != nil {
		verifyArgs = append(verifyArgs, opts.SignatureVerifier)
	}
	if err := env.Verify(verifyArgs...); err != nil {
		return nil, nil, fmt.Errorf("verifying the signature of the index: %w", err)
	}

	var verification attestation.Verification
	if pred := env.GetStatement().GetPredicate(); pred != nil {
		verification = pred.GetVerification()
	}
	if verification != nil && !verification.GetVerified() {
		return nil, nil, errors.New("the signature of the index did not verify")
	}
	return env.GetStatement(), verification, nil
}

// isEnvelope reports if the fields of a JSON document are those of a signed
// envelope: a DSSE envelope or a sigstore bundle.
func isEnvelope(fields map[string]json.RawMessage) bool {
	for _, name := range []string{"payload", "payloadType", "dsseEnvelope", "verificationMaterial", "mediaType"} {
		if _, ok := fields[name]; ok {
			return true
		}
	}
	return false
}

// checkSigner enforces the identities the options allow to sign the index.
func checkSigner(opts *options.VerificationOptions, verification attestation.Verification) error {
	if len(opts.IdentityStrings) == 0 {
		return nil
	}
	if verification == nil {
		return ErrNotSigned
	}
	for _, spec := range opts.IdentityStrings {
		id, err := sapi.NewIdentityFromSpec(spec)
		if err != nil {
			return fmt.Errorf("parsing identity %q: %w", spec, err)
		}
		if verification.MatchesIdentity(id) {
			return nil
		}
	}
	return ErrSignerNotAllowed
}

// unmarshalIndex parses the JSON of an index. Fields it does not know are
// ignored, so that an index written by a newer version still reads.
func unmarshalIndex(data []byte) (*api.Index, error) {
	idx := &api.Index{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(data, idx); err != nil {
		return nil, fmt.Errorf("parsing the index: %w", err)
	}
	return idx, nil
}
