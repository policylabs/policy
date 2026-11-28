// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package results implements an attestation repository that serves the
// evidence carried in the results of a policy evaluation.
//
// When a verifier is asked to, it records with its results the attestations
// the policies were evaluated on, the ones each tenet read and the ones that
// linked the subjects of a chain: the content of each one travels in the
// resource descriptor that references it. This repository reads results
// attestations and gives those attestations back, so the same verification
// can be run again from the results alone, without going to where the
// evidence came from.
//
// Content that is an attestation is parsed. Content that is what an
// attestation was built from (a git object, the payload of an image
// signature) is rebuilt by the repository type that kept it; see
// repository.EnvelopesFromOrigin. The attestations come back as any
// repository returns them: not trusted, and to be verified as usual. The
// results attestation they are read from is only what carries them, and is
// not served itself.
//
// It lives here and not with the other repository types because the results
// are defined in this module, which the collector module is a dependency of.
// A program makes the type known to the collector by registering Build:
//
//	collector.RegisterCollectorType(results.TypeMoniker, results.Build)
//
// The package does not do it itself: the collector package imports every
// repository type, and reading evidence back does not need them. For the
// same reason the evidence that has to be rebuilt is only served when the
// program registered the reassembler of the type that kept it, which
// collector.LoadDefaultRepositoryTypes does for the built-in ones.
package results

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/envelope"
	"github.com/policylabs/collector/filters"
	"github.com/policylabs/collector/repository"
	"github.com/policylabs/signer/key"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/encoding/protojson"

	papi "github.com/policylabs/policy/api/v1"
)

// TypeMoniker is the string identifying the repository type: the init string
// "results:<path>" builds one that reads the results attestations at path.
const TypeMoniker = "results"

// The predicate types of the results attestations a verifier writes. They
// are defined with the predicates that wrap the results, in a module that
// depends on this one.
const (
	predicateTypeResult      attestation.PredicateType = "https://carabiner.dev/ampel/result/v0"
	predicateTypeResultSet   attestation.PredicateType = "https://carabiner.dev/ampel/resultset/v0"
	predicateTypeResultSet0  attestation.PredicateType = "https://carabiner.dev/ampel/results/v0.0.1"
	predicateTypeResultGroup attestation.PredicateType = "https://carabiner.dev/ampel/resultgroup/v0"
)

var (
	_ attestation.Fetcher                = (*Collector)(nil)
	_ attestation.FetcherBySubject       = (*Collector)(nil)
	_ attestation.FetcherByPredicateType = (*Collector)(nil)
	_ repository.SignatureVerifier       = (*Collector)(nil)
)

// Build is the factory function of the repository type.
var Build = func(istr string) (attestation.Repository, error) {
	return New(WithInitString(istr))
}

// Options configure the repository.
type Options struct {
	// Paths are the files to read results attestations from. Each holds
	// one, in any envelope the collector reads, or one per line when its
	// name ends in .jsonl. A directory stands for the files in it.
	Paths []string
}

type optFn func(*Collector) error

// WithInitString sets the paths from an init string: one or more, separated
// by commas, with or without the type moniker in front.
func WithInitString(istr string) optFn {
	return func(c *Collector) error {
		istr = strings.TrimPrefix(istr, TypeMoniker+":")
		for _, p := range strings.Split(istr, ",") {
			if p = strings.TrimSpace(p); p != "" {
				c.Options.Paths = append(c.Options.Paths, p)
			}
		}
		return nil
	}
}

// WithPath adds files to read results attestations from.
func WithPath(paths ...string) optFn {
	return func(c *Collector) error {
		c.Options.Paths = append(c.Options.Paths, paths...)
		return nil
	}
}

// WithKeys sets the public keys handed to the repository types that rebuild
// attestations whose verification is established when they are built.
func WithKeys(keys ...key.PublicKeyProvider) optFn {
	return func(c *Collector) error {
		c.Keys = append(c.Keys, keys...)
		return nil
	}
}

// Collector is the repository of the evidence carried in results.
type Collector struct {
	Options Options
	Keys    []key.PublicKeyProvider

	// The evidence is read once and served to every fetch. It is read
	// again when the keys change: what is rebuilt depends on them.
	mtx    sync.Mutex
	loaded bool
	envs   []attestation.Envelope
}

// New returns a repository reading the results attestations it is pointed to.
func New(funcs ...optFn) (*Collector, error) {
	c := &Collector{}
	for _, fn := range funcs {
		if err := fn(c); err != nil {
			return nil, err
		}
	}
	if len(c.Options.Paths) == 0 {
		return nil, errors.New("no results attestation to read evidence from")
	}
	return c, nil
}

// SetKeys implements repository.SignatureVerifier: the collector agent hands
// its keys to the repositories that take them.
func (c *Collector) SetKeys(keys []key.PublicKeyProvider) {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	c.Keys = keys
	c.loaded = false
	c.envs = nil
}

// Fetch returns all the evidence carried in the results.
func (c *Collector) Fetch(ctx context.Context, opts attestation.FetchOptions) ([]attestation.Envelope, error) {
	envs, err := c.evidence(ctx)
	if err != nil {
		return nil, err
	}
	return finish(envs, opts), nil
}

// FetchBySubject returns the evidence whose subjects carry any of the digests.
func (c *Collector) FetchBySubject(ctx context.Context, opts attestation.FetchOptions, subj []attestation.Subject) ([]attestation.Envelope, error) {
	envs, err := c.evidence(ctx)
	if err != nil {
		return nil, err
	}
	matcher := &filters.SubjectHashMatcher{HashSets: make([]map[string]string, 0, len(subj))}
	for _, s := range subj {
		matcher.HashSets = append(matcher.HashSets, s.GetDigest())
	}
	return finish(attestation.NewQuery().WithFilter(matcher).Run(envs), opts), nil
}

// FetchByPredicateType returns the evidence of the given predicate types.
func (c *Collector) FetchByPredicateType(ctx context.Context, opts attestation.FetchOptions, pts []attestation.PredicateType) ([]attestation.Envelope, error) {
	envs, err := c.evidence(ctx)
	if err != nil {
		return nil, err
	}
	matcher := &filters.PredicateTypeMatcher{PredicateTypes: make(map[attestation.PredicateType]struct{}, len(pts))}
	for _, pt := range pts {
		matcher.PredicateTypes[pt] = struct{}{}
	}
	return finish(attestation.NewQuery().WithFilter(matcher).Run(envs), opts), nil
}

// finish applies the query and the limit of the fetch options.
func finish(envs []attestation.Envelope, opts attestation.FetchOptions) []attestation.Envelope {
	if opts.Query != nil {
		envs = opts.Query.Run(envs)
	}
	if opts.Limit > 0 && len(envs) > opts.Limit {
		envs = envs[:opts.Limit]
	}
	return envs
}

// evidence returns the attestations carried in the results, reading them the
// first time it is called.
func (c *Collector) evidence(ctx context.Context) ([]attestation.Envelope, error) {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	if c.loaded {
		return append([]attestation.Envelope{}, c.envs...), nil
	}

	origins, err := c.origins()
	if err != nil {
		return nil, err
	}

	envs := []attestation.Envelope{}
	opts := repository.ReassembleOptions{Keys: c.Keys}
	for _, origin := range origins {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		read, err := repository.EnvelopesFromOrigin(ctx, origin, opts)
		if err != nil {
			// As when a repository cannot read one of many attestations:
			// the others are still served, and a policy that needed this
			// one fails for lack of it.
			logrus.Debugf("results: not serving %s: %v", describe(origin), err)
			continue
		}
		envs = append(envs, read...)
	}
	c.envs = envs
	c.loaded = true
	return append([]attestation.Envelope{}, envs...), nil
}

// origins reads the results attestations and returns, once each, the origins
// of the evidence they reference that carry its content.
func (c *Collector) origins() ([]*intoto.ResourceDescriptor, error) {
	var ret []*intoto.ResourceDescriptor
	seen := map[string]struct{}{}
	for _, path := range c.Options.Paths {
		attestations, err := readAttestations(path)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", path, err)
		}
		found := false
		for _, att := range attestations {
			refs, err := evidenceRefs(att)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", path, err)
			}
			if refs == nil {
				continue
			}
			found = true
			for _, origin := range refs {
				// An attestation used more than once is referenced each
				// time, but its content need only travel in one of the
				// references: the others say which it is by its digest.
				if len(origin.GetContent()) == 0 {
					continue
				}
				id := identify(origin)
				if _, ok := seen[id]; ok {
					continue
				}
				seen[id] = struct{}{}
				ret = append(ret, origin)
			}
		}
		if !found {
			return nil, fmt.Errorf("%s holds no results attestation", path)
		}
	}
	return ret, nil
}

// readAttestations parses the attestations in a file, or in the files of a
// directory.
func readAttestations(path string) ([]attestation.Envelope, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() && strings.HasSuffix(path, ".jsonl") {
		// Read here and not with the parser's ParseFile, which leaves the
		// file open.
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		return envelope.NewJSONL().Parse(data)
	}
	return envelope.Parsers.ParseFiles([]string{path})
}

// evidenceRefs returns the references to the evidence a results attestation
// records, nil when the attestation is not one of results.
func evidenceRefs(att attestation.Envelope) ([]*intoto.ResourceDescriptor, error) {
	pred := att.GetPredicate()
	if pred == nil {
		return nil, nil
	}
	unmarshal := protojson.UnmarshalOptions{DiscardUnknown: true}
	set := &papi.ResultSet{}
	switch pred.GetType() {
	case predicateTypeResultSet, predicateTypeResultSet0:
		if err := unmarshal.Unmarshal(pred.GetData(), set); err != nil {
			return nil, fmt.Errorf("parsing result set: %w", err)
		}
	case predicateTypeResult:
		result := &papi.Result{}
		if err := unmarshal.Unmarshal(pred.GetData(), result); err != nil {
			return nil, fmt.Errorf("parsing result: %w", err)
		}
		set.Results = []*papi.Result{result}
	case predicateTypeResultGroup:
		group := &papi.ResultGroup{}
		if err := unmarshal.Unmarshal(pred.GetData(), group); err != nil {
			return nil, fmt.Errorf("parsing result group: %w", err)
		}
		set.Groups = []*papi.ResultGroup{group}
	default:
		return nil, nil
	}

	// Evidence is referenced in two places: by the tenets, for the
	// attestations they were evaluated on, and by the links of a chain,
	// for the attestations that led from one subject to the next.
	refs := []*intoto.ResourceDescriptor{}
	chain := func(links []*papi.ChainedSubject) {
		for _, link := range links {
			if rd := link.GetLink().GetAttestation(); rd != nil {
				refs = append(refs, rd)
			}
		}
	}
	collect := func(results []*papi.Result) {
		for _, result := range results {
			chain(result.GetChain())
			for _, eval := range result.GetEvalResults() {
				for _, ref := range eval.GetStatements() {
					if rd := ref.GetAttestation(); rd != nil {
						refs = append(refs, rd)
					}
				}
			}
		}
	}
	collect(set.GetResults())
	for _, group := range set.GetGroups() {
		chain(group.GetChain())
		for _, block := range group.GetEvalResults() {
			collect(block.GetResults())
		}
	}
	return refs, nil
}

// identify returns a string that is the same for two origins of the same
// content: their digests, in a fixed order.
func identify(origin *intoto.ResourceDescriptor) string {
	digests := make([]string, 0, len(origin.GetDigest()))
	for algo, value := range origin.GetDigest() {
		digests = append(digests, algo+":"+value)
	}
	if len(digests) == 0 {
		return "content:" + string(origin.GetContent())
	}
	sort.Strings(digests)
	return strings.Join(digests, ",")
}

// describe names an origin for a log line.
func describe(origin *intoto.ResourceDescriptor) string {
	for _, s := range []string{origin.GetUri(), origin.GetName()} {
		if s != "" {
			return s
		}
	}
	return identify(origin)
}
