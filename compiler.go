// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
)

// PolicyOrSet takes a policy or policyset and returns the one that is not nill
func PolicyOrSet(set *api.PolicySet, pcy *api.Policy) any {
	return PolicyOrSetOrGroup(set, pcy, nil)
}

// PolicyOrSet takes a policy or policyset and returns the one that is not nill
func PolicyOrSetOrGroup(set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup) any {
	switch {
	case set != nil:
		return set
	case pcy != nil:
		return pcy
	case grp != nil:
		return grp
	default:
		return nil
	}
}

// CompilerOptions are the settings of the compiler itself.
type CompilerOptions struct {
	// TODO: No remote data
	// TODO: Fail merging on unknown remote tenet ids

	// MaxRemoteRecursion captures the maximum recursion level the
	// compiler will do to fetch remote content. Note that this setting
	// causes exponential requests, so be careful when defining a value.
	MaxRemoteRecursion int

	// RequirePinnedReferences refuses a remote reference that is not
	// pinned (api.ValidateReference: a digest of its content in a SHA-2
	// or SHA-3 algorithm, or a commit) at every level of the compile, so
	// a compiled document is reproducible. Off by default: a reference
	// by branch or by a bare URL compiles, as it always has.
	RequirePinnedReferences bool

	// MaxParallelFetches limits the number of concurrent remote fetches.
	// Default: 50
	MaxParallelFetches int

	// MaxTotalFetches limits the total number of remote fetches during compilation.
	// This prevents exponential expansion attacks.
	// Default: 100
	MaxTotalFetches int

	// selfRoot is the directory the self references of the local document
	// being compiled are read from. It is set for the length of a compile.
	selfRoot string
}

var defaultCompilerOpts = CompilerOptions{
	MaxRemoteRecursion: 3,
	MaxParallelFetches: options.DefaultMaxParallelFetches,
	MaxTotalFetches:    options.DefaultMaxTotalFetches,
}

// Compiler is the policy compiler
type Compiler struct {
	Options CompilerOptions
	Store   StorageBackend
	// Fetcher reads the policy locations: the root location handed to
	// CompileVerifyLocation and every remote reference. It carries the
	// default scheme fetchers plus any registered with WithFetcher.
	Fetcher *Fetcher
	impl    compilerImplementation
}

// CompilerOptFn configures a Compiler at construction.
type CompilerOptFn func(*Compiler)

// WithFetcher registers scheme fetchers on the compiler's Fetcher, beside
// the defaults, so locations of their schemes can be compiled and
// referenced.
func WithFetcher(fetchers ...SchemeFetcher) CompilerOptFn {
	return func(c *Compiler) { c.Fetcher.Register(fetchers...) }
}

// WithCompilerOptions sets the compiler's options.
func WithCompilerOptions(opts CompilerOptions) CompilerOptFn {
	return func(c *Compiler) { c.Options = opts }
}

// WithPinnedReferences makes the compiler refuse remote references that are
// not pinned by a digest or a commit (CompilerOptions.RequirePinnedReferences).
func WithPinnedReferences(require bool) CompilerOptFn {
	return func(c *Compiler) { c.Options.RequirePinnedReferences = require }
}

func NewCompiler(funcs ...CompilerOptFn) *Compiler {
	opts := defaultCompilerOpts
	c := &Compiler{
		Options: opts,
		Store:   newRefStore(),
		Fetcher: NewFetcher(),
		impl:    &defaultCompilerImpl{},
	}
	for _, f := range funcs {
		f(c)
	}
	return c
}

func (compiler *Compiler) CompileLocation(location string, funcs ...options.OptFn) (*api.PolicySet, *api.Policy, *api.PolicyGroup, error) {
	set, pcy, grp, _, err := compiler.CompileVerifyLocation(location, funcs...)
	return set, pcy, grp, err
}

// CompileLocaCompileVerifyLocationtion takes a location string and parses a
// policy or PolicySet as read from it. The location will be tested, if it is
// a URL or VCS locator,  it will be retrieved remotely. If its a local file,
// it will be read from disk. Anything else throws an error.
//
// This function variant returns the signature verification.
func (compiler *Compiler) CompileVerifyLocation(location string, funcs ...options.OptFn) (set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup, ver attestation.Verification, err error) {
	// First, if a fetcher handles the location, fetch it.
	if compiler.fetcher().Supports(location) {
		return compiler.CompileVerifyRemote(location, funcs...)
	}

	// Try it as a file:
	set, pcy, grp, ver, err = compiler.CompileVerifyFile(location, funcs...)
	if err == nil {
		return set, pcy, grp, ver, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil, nil, fmt.Errorf("reading policy file: %w", err)
	}
	return nil, nil, nil, nil, errors.New("unsupported policy location (URI type or file not found)")
}

// CompileRemote reads a policy or policy set from a remote location. The location
// URI can be a git VCS locator using HTTPS or SSH as transport or an HTTPS URL.
func (compiler *Compiler) CompileRemote(uri string, funcs ...options.OptFn) (*api.PolicySet, *api.Policy, *api.PolicyGroup, error) {
	set, pcy, grp, _, err := compiler.CompileVerifyRemote(uri, funcs...)
	return set, pcy, grp, err
}

// CompileRemote reads a policy or policy set from a remote location. The location
// URI can be a git VCS locator using HTTPS or SSH as transport or an HTTPS URL.
func (compiler *Compiler) CompileVerifyRemote(uri string, funcs ...options.OptFn) (set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup, ver attestation.Verification, err error) {
	// Fix the revision of the location before reading it, so that the
	// document and the self references in it come from the same one.
	ctx := context.Background()
	uri, err = compiler.fetcher().PinLocation(ctx, uri)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("pinning policy location: %w", err)
	}

	data, err := compiler.fetcher().Get(ctx, uri)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("reading policy from remote location: %w", err)
	}
	set, pcy, grp, ver, err = compiler.CompileVerify(data, append(slices.Clone(funcs), options.WithLocation(uri))...)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	recordOriginLocation(uri, set, pcy, grp)
	return set, pcy, grp, ver, nil
}

// recordOriginLocation records in the origin of a compiled document, the one
// that is not nil, the location it was read from, at the revision it was
// pinned to. Results carry the origin, so they can tell where the policy
// they applied is. An origin that already says where its content was read
// from, as that of a document whose source is a reference, is left as is.
func recordOriginLocation(uri string, set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup) {
	var origin *intoto.ResourceDescriptor
	switch {
	case set != nil:
		origin = set.GetMeta().GetOrigin()
	case pcy != nil:
		origin = pcy.GetMeta().GetOrigin()
	case grp != nil:
		origin = grp.GetMeta().GetOrigin()
	}
	if origin == nil {
		return
	}
	if origin.GetDownloadLocation() == "" {
		origin.DownloadLocation = uri
	}
	if origin.GetUri() == "" {
		origin.Uri = uri
	}
}

// resolveSelfReferences resolves the self references of a document about to
// be compiled, the one that is not nil, against where the options say it
// was read from. It returns the options to compile the document with.
func (compiler *Compiler) resolveSelfReferences(
	set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup, funcs []options.OptFn,
) (*CompilerOptions, error) {
	opts := options.DefaultCompileOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, err
		}
	}
	root, err := resolveSelfReferences(
		context.Background(), compiler.fetcher(), opts.Location, opts.SelfRoot, referenceLocations(set, pcy, grp),
	)
	if err != nil {
		return nil, fmt.Errorf("resolving self references: %w", err)
	}
	copts := compiler.Options
	copts.selfRoot = root
	return &copts, nil
}

// WithEmptyStore returns a compiler like this one, with the same options
// and the same fetcher, that has stored no reference yet.
//
// The store of a compiler is one namespace: it keeps what it fetched by its
// ID, and refuses another material under an ID it has. That is what one
// compilation needs, and what makes a compiler unfit to compile materials
// that have nothing to do with one another, as those of a collection: two
// of them may each reference its own material under the same ID. Each is
// compiled with a store of its own.
func (compiler *Compiler) WithEmptyStore() *Compiler {
	fresh := *compiler
	fresh.Store = newRefStore()
	return &fresh
}

// fetcher returns the compiler's fetcher, the default when a Compiler was
// built as a literal.
func (compiler *Compiler) fetcher() *Fetcher {
	if compiler.Fetcher == nil {
		compiler.Fetcher = NewFetcher()
	}
	return compiler.Fetcher
}

// CompileFile reads data from a local file and returns either a policy set or policy.
func (compiler *Compiler) CompileFile(path string, funcs ...options.OptFn) (*api.PolicySet, *api.Policy, *api.PolicyGroup, error) {
	set, pcy, grp, _, err := compiler.CompileVerifyFile(path, funcs...)
	return set, pcy, grp, err
}

// CompileFile reads data from a local file and returns either a policy set or policy.
func (compiler *Compiler) CompileVerifyFile(path string, funcs ...options.OptFn) (*api.PolicySet, *api.Policy, *api.PolicyGroup, attestation.Verification, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("reading file: %w", err)
	}

	// Record the original file
	// The self references of the document are read from the repository
	// the file is in, unless the caller says otherwise.
	funcs = append([]options.OptFn{options.WithLocation(path)}, funcs...)
	set, pcy, grp, vfy, err := compiler.CompileVerify(data, funcs...)
	if set != nil {
		set.GetMeta().GetOrigin().Name = filepath.Base(path)
	}
	if pcy != nil {
		pcy.GetMeta().GetOrigin().Name = filepath.Base(path)
	}
	if grp != nil {
		grp.GetMeta().GetOrigin().Name = filepath.Base(path)
	}
	return set, pcy, grp, vfy, err
}

// CompileVerify compiles a policy, while verifying its signature
func (compiler *Compiler) Compile(data []byte, funcs ...options.OptFn) (*api.PolicySet, *api.Policy, *api.PolicyGroup, error) {
	set, pcy, grp, _, err := compiler.CompileVerify(data, funcs...)
	return set, pcy, grp, err
}

// CompileVerify is the main method to assemble policies and groups.
//
// Compiling means fetching all the policy references and assembling a
// policy in memory from the fetched data.
func (compiler *Compiler) CompileVerify(data []byte, funcs ...options.OptFn) (set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup, ver attestation.Verification, err error) {
	opts := options.DefaultCompileOptions
	for _, f := range funcs {
		if err := f(&opts); err != nil {
			return nil, nil, nil, nil, err
		}
	}

	// Parse the data to see if it's a policy or PolicySet
	set, pcy, grp, ver, err = NewParser().ParseVerifyPolicyOrSetOrGroup(data, options.WithParseOptions(&opts.ParseOptions))
	if err != nil {
		return nil, nil, nil, nil, err
	}

	switch {
	case pcy != nil:
		pcy, err = compiler.CompilePolicy(pcy, funcs...)
	case grp != nil:
		grp, err = compiler.CompilePolicyGroup(grp, funcs...)
	case set != nil:
		set, err = compiler.CompileSet(set, funcs...)
	default:
		// should never happen
		return nil, nil, nil, ver, errors.New("could not parse any policy element from data")
	}

	if err != nil {
		err = fmt.Errorf("compiling: %w", err)
	}

	return set, pcy, grp, ver, err
}

// Compile builds a policy set fetching any remote pieces as necessary
func (compiler *Compiler) CompileSet(set *api.PolicySet, funcs ...options.OptFn) (*api.PolicySet, error) {
	if err := set.Validate(); err != nil {
		return nil, fmt.Errorf("validating policy set: %w", err)
	}

	// Validate PolicySet / Policies
	if err := compiler.impl.ValidateSet(&compiler.Options, set); err != nil {
		return nil, fmt.Errorf("validating policy set: %w", err)
	}

	copts, err := compiler.resolveSelfReferences(set, nil, nil, funcs)
	if err != nil {
		return nil, err
	}

	// Extract and enrich the remote references. This step is expected to return
	// only those refs that point to remote resources and to compound the integrity
	// data (hashes) of the remote resources.
	remoteRefs, err := compiler.impl.ExtractRemoteSetReferences(&compiler.Options, set)
	if err != nil {
		return nil, fmt.Errorf("extracting remote refs: %w", err)
	}

	// Fetch remote resources. This retrieves the remote data but also validates
	// the signatures and/or hashes
	if err := compiler.impl.FetchRemoteResources(
		copts, compiler.fetcher(), compiler.Store, remoteRefs,
	); err != nil {
		return nil, fmt.Errorf("fetching remote resources: %w", err)
	}

	// Assemble the local policy
	if err := compiler.impl.AssemblePolicySet(&compiler.Options, set, compiler.Store); err != nil {
		return nil, fmt.Errorf("error assembling policy set: %w", err)
	}

	// Validate (with remote parts)
	if err := compiler.impl.ValidateAssembledSet(&compiler.Options, set); err != nil {
		return nil, fmt.Errorf("validating assembled policy: %w", err)
	}

	// Return
	return set, nil
}

// Compile builds a policy set fetching any remote pieces as necessary
//
//nolint:dupl
func (compiler *Compiler) CompilePolicy(p *api.Policy, funcs ...options.OptFn) (*api.Policy, error) {
	// Validate PolicySet / Policies
	if err := compiler.impl.ValidatePolicy(&compiler.Options, p); err != nil {
		return nil, fmt.Errorf("validating policy: %w", err)
	}

	copts, err := compiler.resolveSelfReferences(nil, p, nil, funcs)
	if err != nil {
		return nil, err
	}

	// Extract and enrich the remote references. This step is expected to return
	// only those refs that point to remote resources and to compound the integrity
	// data (hashes) of the remote resources.
	remoteRefs, err := compiler.impl.ExtractRemotePolicyReferences(&compiler.Options, p)
	if err != nil {
		return nil, fmt.Errorf("extracting remote refs: %w", err)
	}

	// Fetch remote resources. This retrieves the remote data but also validates
	// the signatures and/or hashes
	if err := compiler.impl.FetchRemoteResources(
		copts, compiler.fetcher(), compiler.Store, remoteRefs,
	); err != nil {
		return nil, fmt.Errorf("fetching remote resources: %w", err)
	}

	// Assemble the local policy
	p, err = compiler.impl.AssemblePolicy(&compiler.Options, p, compiler.Store)
	if err != nil {
		return nil, fmt.Errorf("error assembling policy set: %w", err)
	}

	// Validate (with remote parts)
	if err := compiler.impl.ValidateAssembledPolicy(&compiler.Options, p); err != nil {
		return nil, fmt.Errorf("validating assembled policy: %w", err)
	}

	// Return
	return p, nil
}

// Compile builds a policy set fetching any remote pieces as necessary
//
//nolint:dupl
func (compiler *Compiler) CompilePolicyGroup(grp *api.PolicyGroup, funcs ...options.OptFn) (*api.PolicyGroup, error) {
	// Validate PolicyGroup
	if err := compiler.impl.ValidatePolicyGroup(&compiler.Options, grp); err != nil {
		return nil, fmt.Errorf("validating PolicyGroup: %w", err)
	}

	copts, err := compiler.resolveSelfReferences(nil, nil, grp, funcs)
	if err != nil {
		return nil, err
	}

	remoteRefs, err := compiler.impl.ExtractRemotePolicyGroupReferences(&compiler.Options, grp)
	if err != nil {
		return nil, fmt.Errorf("extracting remote refs from policy group: %w", err)
	}

	if err := compiler.impl.FetchRemoteResources(
		copts, compiler.fetcher(), compiler.Store, remoteRefs,
	); err != nil {
		return nil, fmt.Errorf("fetching remote resources: %w", err)
	}

	grp, err = compiler.impl.AssemblePolicyGroup(&compiler.Options, grp, compiler.Store)
	if err != nil {
		return nil, fmt.Errorf("error assembling policy group: %w", err)
	}

	if err := compiler.impl.ValidateAssembledPolicyGroup(&compiler.Options, grp); err != nil {
		return nil, fmt.Errorf("validating assembled PolicyGroup: %w", err)
	}

	// Return
	return grp, nil
}
