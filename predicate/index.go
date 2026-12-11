// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package predicate

import (
	"github.com/policylabs/attestation"
	"google.golang.org/protobuf/encoding/protojson"

	v1 "github.com/policylabs/policy/api/v1"
)

const IndexPredicateType attestation.PredicateType = "https://policylabs.dev/ampel/policyindex/v0"

// Index (predicate.Index) is a wrapper around the index proto message that
// implements the ampel attestation predicate interface, to carry the index
// of a policy collection in an attestation.
type Index struct {
	Parsed       *v1.Index
	Data         []byte
	origin       attestation.Subject
	verification attestation.Verification
}

// GetOrigin returns the coordinates the predicate was read from.
func (idx *Index) GetOrigin() attestation.Subject {
	return idx.origin
}

// SetOrigin records the coordinates the predicate was read from.
func (idx *Index) SetOrigin(origin attestation.Subject) {
	idx.origin = origin
}

// SetType is a noop: the type of the predicate is fixed.
func (idx *Index) SetType(attestation.PredicateType) error {
	return nil
}

// GetType returns the index predicate type.
func (idx *Index) GetType() attestation.PredicateType {
	return IndexPredicateType
}

// SetVerification stores the signature verification data computed by the
// envelope parser for later retrieval.
func (idx *Index) SetVerification(verification attestation.Verification) {
	idx.verification = verification
}

// GetVerification returns the signature verification of the envelope the
// index came in, if any.
func (idx *Index) GetVerification() attestation.Verification {
	return idx.verification
}

// GetParsed returns the Go index object.
func (idx *Index) GetParsed() any {
	return idx.Parsed
}

// GetData returns the index data serialized as JSON.
func (idx *Index) GetData() []byte {
	if idx.Data != nil {
		return idx.Data
	}

	data, err := protojson.Marshal(idx.Parsed)
	if err != nil {
		return nil
	}
	idx.Data = data
	return data
}

// MarshalJSON implements the JSON marshaler interface. It reuses any pre
// parsed data already stored in the predicate.
func (idx *Index) MarshalJSON() ([]byte, error) {
	if idx.Data != nil {
		return idx.Data, nil
	}

	// The index is a protobuf message, and only protojson writes its
	// well-known types the way a parser reads them back.
	return protojson.Marshal(idx.Parsed)
}
