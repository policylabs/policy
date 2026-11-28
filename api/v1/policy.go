// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/carabiner-dev/vcslocator"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/signer/key"
	"google.golang.org/protobuf/proto"
)

const (
	SigstoreModeExact  string = "exact"
	SigstoreModeRegexp string = "regexp"
)

func (meta *Meta) testsControl(ctrl *Control) bool {
	if meta.GetControls() == nil {
		return false
	}
	for _, c := range meta.GetControls() {
		if ctrl.Class == "" {
			if c.GetId() == ctrl.GetId() {
				return true
			}
		} else {
			if c.GetId() == ctrl.GetId() && c.GetClass() == ctrl.GetClass() {
				return true
			}
		}
	}
	return false
}

func (policy *Policy) TestsControl(ctrl *Control) bool {
	if ctrl == nil {
		return false
	}

	if policy.GetMeta() == nil {
		return false
	}
	return policy.GetMeta().testsControl(ctrl)
}

func (ref *PolicyRef) SetVersion(v int64) {
	ref.Version = v
}

// GetSourceURL returns the URL to fetch the policy. First, it will try the
// DownloadLocation, if empty returns the UR
func (ref *PolicyRef) GetSourceURL() string {
	if ref.GetLocation() == nil {
		return ""
	}

	if ref.GetLocation().GetDownloadLocation() != "" {
		return ref.GetLocation().GetDownloadLocation()
	}
	return ref.GetLocation().GetUri()
}

// Validate returns an error if the reference is not valid
func (ref *PolicyRef) Validate() error {
	return ValidateReference(ref)
}

// contentDigestAlgorithms are the algorithms of the in-toto catalog whose
// digests are computed from the content of a file, the ones the compiler
// can check against what it fetched.
var contentDigestAlgorithms = map[intoto.HashAlgorithm]struct{}{
	intoto.AlgorithmMD5:        {},
	intoto.AlgorithmSHA1:       {},
	intoto.AlgorithmSHA224:     {},
	intoto.AlgorithmSHA512_224: {},
	intoto.AlgorithmSHA256:     {},
	intoto.AlgorithmSHA512_256: {},
	intoto.AlgorithmSHA384:     {},
	intoto.AlgorithmSHA512:     {},
	intoto.AlgorithmSHA3_224:   {},
	intoto.AlgorithmSHA3_256:   {},
	intoto.AlgorithmSHA3_384:   {},
	intoto.AlgorithmSHA3_512:   {},
	intoto.AlgorithmGitBlob:    {},
}

// IsContentDigestAlgorithm reports whether digests in an algorithm are
// computed from the content of a file. Those are checked against the
// content a reference resolves to. The rest of the in-toto catalog names
// git objects or directories: gitCommit is checked against the commit the
// reference is read at, the others cannot be checked.
func IsContentDigestAlgorithm(algo string) bool {
	_, ok := contentDigestAlgorithms[intoto.HashAlgorithm(algo)]
	return ok
}

// pinningDigestAlgorithms are the content digest algorithms that pin a
// reference. MD5 and SHA-1 are left out: their digests are checked like any
// other, but content can be crafted to collide with them, so they do not
// make a reference reproducible.
var pinningDigestAlgorithms = map[intoto.HashAlgorithm]struct{}{
	intoto.AlgorithmSHA224:     {},
	intoto.AlgorithmSHA512_224: {},
	intoto.AlgorithmSHA256:     {},
	intoto.AlgorithmSHA512_256: {},
	intoto.AlgorithmSHA384:     {},
	intoto.AlgorithmSHA512:     {},
	intoto.AlgorithmSHA3_224:   {},
	intoto.AlgorithmSHA3_256:   {},
	intoto.AlgorithmSHA3_384:   {},
	intoto.AlgorithmSHA3_512:   {},
	intoto.AlgorithmGitBlob:    {},
}

// gitCommitRegex matches the full name of a commit, SHA-1 or SHA-256.
var gitCommitRegex = regexp.MustCompile(`^([0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

// ValidateReference returns an error when a remote reference is not pinned,
// that is, when what it resolves to could change without the reference
// changing. A compiler asked to require pinned references refuses what
// fails here (RequirePinnedReferences).
//
// A reference is pinned by any of:
//
//   - A digest of its content the compiler checks, in an algorithm of the
//     SHA-2 or SHA-3 families, or a gitBlob.
//   - A VCS locator naming a commit.
//   - A gitCommit digest on a VCS locator: the reference is read at it.
//   - Being a self reference, which is read at the revision of its document.
//
// Digests in MD5 or SHA-1 are checked but do not pin. Digests in gitTree,
// gitTag and dirHash, and a gitCommit on a location that is not a VCS
// locator, cannot be checked and do not pin either.
func ValidateReference(ref RemoteReference) error {
	if ref == nil || ref.GetLocation() == nil {
		return nil
	}
	errs := []error{}

	// A self reference has to be well formed, pinned or not.
	if err := validateSelfReference(ref); err != nil {
		errs = append(errs, err)
	}

	digests := ref.GetLocation().GetDigest()
	for algo := range digests {
		if _, ok := intoto.HashAlgorithms[algo]; !ok {
			errs = append(errs, fmt.Errorf("unknown algorithm %q in reference digest", algo))
		}
	}

	// A self reference is read at the revision of the document it is in,
	// there is nothing else to require of it.
	source := ref.GetSourceURL()
	if IsSelfReference(ref.GetLocation().GetUri()) || source == "" {
		return errors.Join(errs...)
	}

	for algo, value := range digests {
		if _, ok := pinningDigestAlgorithms[intoto.HashAlgorithm(algo)]; ok && value != "" {
			return errors.Join(errs...)
		}
	}

	if strings.HasPrefix(source, "git+") {
		parts, err := vcslocator.Locator(source).Parse()
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("parsing VCS locator: %w", err))
		case parts.Commit != "":
			// Pinned by the commit of the locator
		case gitCommitRegex.MatchString(digests[string(intoto.AlgorithmGitCommit)]):
			// Pinned by the commit of the digest, where it is read at
		default:
			errs = append(errs, fmt.Errorf(
				"a reference by VCS locator needs a commit, in the locator or as a gitCommit digest, "+
					"or a digest of its content in sha256 or another SHA-2 or SHA-3 algorithm%s",
				notPinningDigests(digests),
			))
		}
		return errors.Join(errs...)
	}

	errs = append(errs, fmt.Errorf(
		"a reference by URL needs a digest of its content in sha256 or another SHA-2 or SHA-3 algorithm%s",
		notPinningDigests(digests),
	))
	return errors.Join(errs...)
}

// notPinningDigests describes the digests of a reference that do not pin
// it, to complete the error of a reference that has nothing else.
func notPinningDigests(digests map[string]string) string {
	weak, unchecked := []string{}, []string{}
	for algo := range digests {
		_, pins := pinningDigestAlgorithms[intoto.HashAlgorithm(algo)]
		switch {
		case pins:
			// Only here with an empty value
		case IsContentDigestAlgorithm(algo):
			weak = append(weak, algo)
		default:
			unchecked = append(unchecked, algo)
		}
	}
	slices.Sort(weak)
	slices.Sort(unchecked)

	msg := ""
	if len(weak) > 0 {
		msg += fmt.Sprintf(" (%s digests are checked but too weak to pin it)", strings.Join(weak, ", "))
	}
	if len(unchecked) > 0 {
		msg += fmt.Sprintf(" (%s digests cannot be checked here)", strings.Join(unchecked, ", "))
	}
	return msg
}

// Validate validates the policy structure to ensure fields and structural values
// are correct. Still needs work.
func (p *Policy) Validate() error {
	errs := []error{}

	for key, def := range p.GetContext() {
		if err := def.Validate(); err != nil {
			errs = append(errs, fmt.Errorf("invalid context definition for %q: %w", key, err))
		}
	}

	for _, i := range p.GetIdentities() {
		if err := i.Validate(); err != nil {
			errs = append(errs, err)
		}
	}

	if err := p.GetWhen().Validate(); err != nil {
		errs = append(errs, fmt.Errorf("policy %q: %w", p.GetId(), err))
	}

	if src := p.GetSource(); src != nil {
		if err := validateSelfReference(src); err != nil {
			errs = append(errs, fmt.Errorf("policy %q: %w", p.GetId(), err))
		}
	}

	return errors.Join(errs...)
}

// GetOrigin returns the coordinates where the predicate data originated from.
func (p *Policy) GetOrigin() attestation.Subject {
	if p.GetMeta() == nil {
		return nil
	}
	return p.GetMeta().GetOrigin()
}

// SetOrigin sets the origin of the policy. It is designed to match the signature
// of the attestation.Predicate method, but if the argument is a resource descriptor,
// then we will clone it and use its value.
func (p *Policy) SetOrigin(origin attestation.Subject) {
	if p.GetMeta() == nil {
		p.Meta = &Meta{}
	}

	rd, ok := origin.(*intoto.ResourceDescriptor)
	if ok {
		msg := proto.Clone(rd)
		nrd, ok := msg.(*intoto.ResourceDescriptor)
		if ok {
			p.Meta.Origin = nrd
			return
		}
	}

	p.Meta.Origin = &intoto.ResourceDescriptor{
		Name:   origin.GetName(),
		Uri:    origin.GetUri(),
		Digest: origin.GetDigest(),
	}
}

// The following functions allow the policy and policset to implement the predicate
// interface te be able to be wrapped in an intoto statement

// ContextMap compiles the context data values into a map, filling the fields
// with their defaults when needed. Entries whose value is resolved dynamically
// via an `expression` are skipped: they cannot be known without an evaluator
// and an evaluation context.
func (p *Policy) ContextMap() map[string]any {
	ret := map[string]any{}
	for label, value := range p.Context {
		if value.GetExpression() != "" {
			continue
		}
		if value.Value != nil {
			ret[label] = value.Value.AsInterface()
		} else {
			ret[label] = value.Default.AsInterface()
		}
	}
	return ret
}

// PublicKeys returns any public keys defined in the policy identities
func (p *Policy) PublicKeys() ([]key.PublicKeyProvider, error) {
	keys := []key.PublicKeyProvider{}
	for _, id := range p.GetIdentities() {
		k, err := id.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("parsing key: %w", err)
		}
		if k != nil {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

// Label returns the unified label for the control
func (ctl *Control) Label() string {
	// This requires an id in the control.
	if ctl.Id == "" {
		return ""
	}

	// The most basic label is the control ID
	label := ctl.Id

	// We support both classed and classless controls
	if ctl.Class != "" {
		label = ctl.Class + "-" + label
	}
	if ctl.Framework != "" {
		label = ctl.GetFramework() + "-" + label
	}

	return label
}
