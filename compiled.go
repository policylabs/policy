// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/carabiner-dev/vcslocator"
	intoto "github.com/in-toto/attestation/go/v1"
	"google.golang.org/protobuf/encoding/protojson"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
)

var (
	// ErrSigned is returned when updating a compiled policy that is signed, or
	// that is in an attestation without a signature.
	ErrSigned = errors.New("it is signed or in an attestation, which an update would break")

	// ErrNotAsCompiled is returned when updating a compiled policy that is not
	// what its source compiles to. Updating it would lose the difference.
	ErrNotAsCompiled = errors.New(
		"it is not what its source compiles to: it was edited, its source is applied on top of another policy, " +
			"or its source has references that are not pinned",
	)
)

// MarshalDocument renders a *api.PolicySet, a *api.Policy or a
// *api.PolicyGroup, as PolicyOrSetOrGroup returns them, as indented JSON. The
// output is the same every time: protojson varies the spacing of its own.
func MarshalDocument(doc any) ([]byte, error) {
	element, err := newElement(doc)
	if err != nil {
		return nil, err
	}
	compact, err := protojson.Marshal(element.message)
	if err != nil {
		return nil, fmt.Errorf("marshaling policy data: %w", err)
	}
	var out bytes.Buffer
	if err := json.Indent(&out, compact, "", "  "); err != nil {
		return nil, fmt.Errorf("indenting policy data: %w", err)
	}
	return out.Bytes(), nil
}

// compiledSource returns the document in a compiled policy file and a
// reference to the source it was compiled from, as its origin records it. The
// reference is nil when the file is not a compiled policy or when its origin
// does not name a file at a commit of a git repository.
func compiledSource(data []byte) (any, *api.PolicyRef) {
	set, pcy, grp, _, err := NewParser().ParseVerifyPolicyOrSetOrGroup(data, options.WithVerifySignatures(false))
	if err != nil || len(referenceLocations(set, pcy, grp)) > 0 {
		return nil, nil
	}

	var origin *intoto.ResourceDescriptor
	switch {
	case set != nil:
		origin = set.GetMeta().GetOrigin()
	case pcy != nil:
		origin = pcy.GetMeta().GetOrigin()
	case grp != nil:
		origin = grp.GetMeta().GetOrigin()
	}
	location := origin.GetDownloadLocation()
	if location == "" {
		location = origin.GetUri()
	}
	comps, err := vcslocator.Locator(location).Parse()
	if err != nil || comps.Tool != vcslocator.ToolGit || comps.SubPath == "" || comps.Commit == "" {
		return nil, nil
	}
	return PolicyOrSetOrGroup(set, pcy, grp), &api.PolicyRef{Location: &intoto.ResourceDescriptor{Uri: location}}
}

// isBare reports if the data of a file is the document itself and not an
// envelope with the document in it.
func isBare(data []byte, document any) bool {
	element, err := newElement(document)
	if err != nil {
		return false
	}
	data, err = normalizeToJSON(data, 0)
	if err != nil {
		return false
	}
	return protojson.Unmarshal(data, element.message.ProtoReflect().New().Interface()) == nil
}

// verifyAsCompiled checks that a compiled document is still what its source
// compiles to.
func verifyAsCompiled(document, source any) error {
	changes, err := Compare(source, document)
	if err != nil {
		return err
	}
	if len(changes) > 0 {
		return ErrNotAsCompiled
	}
	return nil
}

// applyCompiledUpdate replaces a compiled policy file with the one the newer
// version of its source compiles to. It reports false, and leaves the file as
// it is, when the file was not compiled from the older version.
func applyCompiledUpdate(ctx context.Context, upstream *upstreamReader, file string, update *RefUpdate) (bool, error) {
	info, err := os.Stat(file)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return false, err
	}

	document, source := compiledSource(data)
	if source == nil || source.GetSourceURL() != update.Old.GetSourceURL() {
		return false, nil
	}
	if !isBare(data, document) {
		return false, fmt.Errorf("%w: compile %s and sign it again", ErrSigned, update.New.GetSourceURL())
	}

	older, err := upstream.version(ctx, update.Old.GetSourceURL())
	if err != nil {
		return false, fmt.Errorf("reading the source at its current commit: %w", err)
	}
	if err := verifyAsCompiled(document, older.document); err != nil {
		return false, err
	}

	newer, err := upstream.version(ctx, update.New.GetSourceURL())
	if err != nil {
		return false, fmt.Errorf("reading the source at the new commit: %w", err)
	}
	digests := update.New.GetLocation().GetDigest()
	actual, err := computeDigests(newer.data, digests)
	if err != nil {
		return false, err
	}
	for algo, digest := range actual {
		if want, ok := digests[algo]; ok && want != digest {
			return false, fmt.Errorf("%w: %s is not the version the update was found in", ErrDigestMismatch, update.New.GetSourceURL())
		}
	}

	out, err := MarshalDocument(newer.document)
	if err != nil {
		return false, err
	}
	return true, os.WriteFile(file, append(out, '\n'), info.Mode().Perm())
}
