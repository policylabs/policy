// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/policylabs/attestation"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
)

const (
	AssertModeAND = "AND"
	AssertModeOR  = "OR"

	EnforceOn  = "ON"
	EnforceOff = "OFF"
)

var ErrUnsupportedLocationURI = errors.New("unsupported policy location")

// readFileWithLimit reads a file and checks that its size does not exceed maxSize.
// If maxSize is <= 0, the limit check is skipped.
func readFileWithLimit(path string, maxSize int64) ([]byte, error) {
	if maxSize > 0 {
		fi, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("getting file info: %w", err)
		}
		if fi.Size() > maxSize {
			return nil, options.NewInputSizeError(maxSize, fi.Size(), path)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading file: %w", err)
	}
	return data, nil
}

// NewParser creates a new policy parser
func NewParser() *Parser {
	return &Parser{
		impl:    &defaultParserImplementationV1{},
		Fetcher: NewFetcher(),
	}
}

// fetcher returns the parser's fetcher, the default when a Parser was
// built as a literal.
func (p *Parser) fetcher() *Fetcher {
	if p.Fetcher == nil {
		p.Fetcher = NewFetcher()
	}
	return p.Fetcher
}

// Parser implements methods to read the policy and policy set json files.
// Note that the parser only deals with decoding json. Use the policy compiler
// to assemble policies with external/remote references.
type Parser struct {
	impl parserImplementation
	// Fetcher reads remote locations handed to OpenVerify; register more
	// scheme fetchers on it to open other locations.
	Fetcher *Fetcher
}

// Open opens a Policy or policySet. This function supports remote locations
// (https URLs or VCS locators) and will eventually verify signatures after
// reading and parsing data (still under construction).
func (p *Parser) OpenVerify(location string, funcs ...options.OptFn) (set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup, v attestation.Verification, err error) {
	// Parse options to get limits
	opts := options.DefaultParseOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, nil, nil, nil, err
		}
	}

	// Open the PolicySet/Policy data from a remote location a fetcher
	// handles, or from a file.
	var data []byte
	if p.fetcher().Supports(location) {
		data, err = p.fetcher().Get(context.Background(), location)
	} else {
		data, err = readFileWithLimit(location, opts.Limits.MaxInputSize)
	}

	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("opening policy data: %w", err)
	}

	// Check size limit for remotely fetched data
	if opts.Limits.MaxInputSize > 0 && int64(len(data)) > opts.Limits.MaxInputSize {
		return nil, nil, nil, nil, options.NewInputSizeError(opts.Limits.MaxInputSize, int64(len(data)), location)
	}

	// Parse the read data
	set, pcy, grp, v, err = p.ParseVerifyPolicyOrSetOrGroup(data, funcs...)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parsing policy data: %w", err)
	}

	return set, pcy, grp, v, nil
}

// Open opens a Policy or policySet. This function supports remote locations
// (https URLs or VCS locators) and will eventually verify signatures after
// reading and parsing data (still under construction).
func (p *Parser) Open(location string, funcs ...options.OptFn) (*api.PolicySet, *api.Policy, *api.PolicyGroup, error) {
	set, pcy, grp, _, err := p.OpenVerify(location, funcs...)
	return set, pcy, grp, err
}

// ParseFile parses a policySet from a file
func (p *Parser) ParsePolicySetFile(path string, funcs ...options.OptFn) (*api.PolicySet, error) {
	opts := options.DefaultParseOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, err
		}
	}
	data, err := readFileWithLimit(path, opts.Limits.MaxInputSize)
	if err != nil {
		return nil, fmt.Errorf("reading policy file: %w", err)
	}

	return p.ParsePolicySet(data, funcs...)
}

// ParsePolicyFile parses a policy from a file
func (p *Parser) ParsePolicyFile(path string, funcs ...options.OptFn) (*api.Policy, error) {
	opts := options.DefaultParseOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, err
		}
	}
	data, err := readFileWithLimit(path, opts.Limits.MaxInputSize)
	if err != nil {
		return nil, fmt.Errorf("reading policy file: %w", err)
	}

	return p.ParsePolicy(data, funcs...)
}

// ParsePolicyGroupFile parses a policy group from a file
func (p *Parser) ParsePolicyGroupFile(path string, funcs ...options.OptFn) (*api.PolicyGroup, error) {
	opts := options.DefaultParseOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, err
		}
	}
	data, err := readFileWithLimit(path, opts.Limits.MaxInputSize)
	if err != nil {
		return nil, fmt.Errorf("reading policy file: %w", err)
	}

	return p.ParsePolicyGroup(data, funcs...)
}

// ParseSet parses a policy set.
func (p *Parser) ParseVerifyPolicySet(policySetData []byte, funcs ...options.OptFn) (*api.PolicySet, attestation.Verification, error) {
	opts := options.DefaultParseOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, nil, err
		}
	}
	// Parse the policy set data
	set, v, err := p.impl.ParsePolicySet(&opts, policySetData)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing PolicySet source: %w", err)
	}
	return set, v, nil
}

// ParseSet parses a policy set.
func (p *Parser) ParsePolicySet(policySetData []byte, funcs ...options.OptFn) (*api.PolicySet, error) {
	set, _, err := p.ParseVerifyPolicySet(policySetData, funcs...)
	return set, err
}

// ParseSet parses a policy set.
func (p *Parser) ParseVerifyPolicyGroup(policyGroupData []byte, funcs ...options.OptFn) (*api.PolicyGroup, attestation.Verification, error) {
	opts := options.DefaultParseOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, nil, err
		}
	}
	// Parse the PolicyGroup data
	grp, v, err := p.impl.ParsePolicyGroup(&opts, policyGroupData)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing PolicyGroup source: %w", err)
	}
	return grp, v, nil
}

// ParseSet parses a policy set.
func (p *Parser) ParsePolicyGroup(policyGroupData []byte, funcs ...options.OptFn) (*api.PolicyGroup, error) {
	set, _, err := p.ParseVerifyPolicyGroup(policyGroupData, funcs...)
	return set, err
}

// ParsePolicy parses a policy from its JSON representation or an envelope
func (p *Parser) ParseVerifyPolicy(data []byte, funcs ...options.OptFn) (*api.Policy, attestation.Verification, error) {
	opts := options.DefaultParseOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, nil, err
		}
	}
	pcy, v, err := p.impl.ParsePolicy(&opts, data)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing policy data: %w", err)
	}
	return pcy, v, nil
}

// ParsePolicy parses a policy from its JSON representation or an envelope
func (p *Parser) ParsePolicy(data []byte, funcs ...options.OptFn) (*api.Policy, error) {
	pcy, _, err := p.ParseVerifyPolicy(data, funcs...)
	return pcy, err
}

// deprecated
func (p *Parser) ParseVerifyPolicyOrSet(data []byte, funcs ...options.OptFn) (set *api.PolicySet, pcy *api.Policy, v attestation.Verification, err error) {
	s, pc, g, v, err := p.ParseVerifyPolicyOrSetOrGroup(data, funcs...)
	if g != nil {
		return nil, nil, nil, fmt.Errorf("data is a policy group")
	}
	return s, pc, v, err
}

// ParseVerifyPolicyOrSet parses a policy and verifies the signatures. It returns
// a PolicySet or Policy and the signature verification results object.
func (p *Parser) ParseVerifyPolicyOrSetOrGroup(data []byte, funcs ...options.OptFn) (set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup, v attestation.Verification, err error) {
	opts := options.DefaultParseOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, nil, nil, nil, err
		}
	}
	var wg sync.WaitGroup
	wg.Add(3)

	// The data is parsed as each of the three kinds at once. Each parse
	// answers its own verification of the envelope the data came in, into a
	// variable of its own: they used to share the one returned, and which
	// of the three it held was whichever parse finished last.
	var errSet, errPolicy, errGroup error
	var vSet, vPolicy, vGroup attestation.Verification
	go func() {
		defer wg.Done()
		set, vSet, errSet = p.impl.ParsePolicySet(&opts, data)
	}()
	go func() {
		defer wg.Done()
		pcy, vPolicy, errPolicy = p.impl.ParsePolicy(&opts, data)
	}()
	go func() {
		defer wg.Done()
		grp, vGroup, errGroup = p.impl.ParsePolicyGroup(&opts, data)
	}()

	// Wait for the three parsers
	wg.Wait()

	// The verification returned is that of the kind the data parsed as, in
	// the order PolicyOrSetOrGroup picks the kind in. It is never that of a
	// parse that failed.
	switch {
	case set != nil:
		v = vSet
	case pcy != nil:
		v = vPolicy
	case grp != nil:
		v = vGroup
	}

	if (set == nil && pcy == nil && grp == nil) || (errSet != nil && errPolicy != nil && errGroup != nil) {
		// A we are unmarshaling both types, one of the errors will always be
		// an unmarshal error because of the wrong format. Try to find the other
		// as returning it informs the user better of what went wrong.
		//
		// When the three fail on a field they do not know, nothing says
		// which kind the data was meant to be. If it says the AMPEL it
		// needs, that is told with the error: it may be why.
		unparseable := errors.New("unable to parse a policy, group or policySet from data")
		var needs *MinVersionError
		if errors.As(errSet, &needs) || errors.As(errPolicy, &needs) || errors.As(errGroup, &needs) {
			unparseable = &MinVersionError{Version: needs.Version, Err: unparseable}
		}
		switch {
		case strings.Contains(errSet.Error(), "unknown field") &&
			strings.Contains(errPolicy.Error(), "unknown field") &&
			strings.Contains(errGroup.Error(), "unknown field"):
			return nil, nil, nil, nil, unparseable
		case !strings.Contains(errSet.Error(), "unknown field"):
			return nil, nil, nil, nil, errSet
		case !strings.Contains(errPolicy.Error(), "unknown field"):
			return nil, nil, nil, nil, errPolicy
		case !strings.Contains(errGroup.Error(), "unknown field"):
			return nil, nil, nil, nil, errGroup
		default:
			return nil, nil, nil, nil, unparseable
		}
	}
	return set, pcy, grp, v, nil
}

// ParsePolicyOrSet takes json data and tries to parse a policy or a policy set
// out of it. Returns an error if the JSON data is none.
func (p *Parser) ParsePolicyOrSet(data []byte, funcs ...options.OptFn) (*api.PolicySet, *api.Policy, error) {
	set, pcy, _, err := p.ParseVerifyPolicyOrSet(data, funcs...)
	return set, pcy, err
}
