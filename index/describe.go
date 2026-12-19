// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"errors"
	"slices"
	"sort"
	"strings"

	"github.com/carabiner-dev/vcslocator"
	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"google.golang.org/protobuf/proto"

	api "github.com/policylabs/policy/api/v1"
)

// ErrNoMaterial is returned when there is no policy material to describe.
var ErrNoMaterial = errors.New("no policy material to describe")

// summary accumulates what an entry reports about its material and about
// everything the material contains.
type summary struct {
	predicateTypes map[string]struct{}
	chainTypes     map[string]struct{}
	transformers   map[string]struct{}
	runtimes       map[string]struct{}
	controls       map[string]*api.Control
	frameworks     map[string]*api.FrameworkRef
	context        map[string]*api.ContextVal
	tenetTitles    []string
	uses           []*api.IndexReference
	pinsIdentities bool
}

func newSummary() *summary {
	return &summary{
		predicateTypes: map[string]struct{}{},
		chainTypes:     map[string]struct{}{},
		transformers:   map[string]struct{}{},
		runtimes:       map[string]struct{}{},
		controls:       map[string]*api.Control{},
		frameworks:     map[string]*api.FrameworkRef{},
		context:        map[string]*api.ContextVal{},
	}
}

// Describe returns the index entry of one compiled policy material: the
// set, the policy or the group a compiler returned, of which one is not
// nil. It is how a material is described outside of a collection, such as
// a file at hand: the entry reports the kind of the material, its own data
// and what the material and everything it contains evaluate and need (the
// predicate types, the context values, the controls).
//
// verification is the result of verifying the signature of the material,
// nil when it is not signed. The entry has no path and no location, which
// are those of a material in a collection: the caller knows where the
// material came from.
func Describe(
	set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup, verification attestation.Verification,
) (*api.IndexEntry, error) {
	entry := &api.IndexEntry{}
	switch {
	case set != nil:
		entry.Kind = api.MaterialKind_MATERIAL_KIND_POLICY_SET
	case grp != nil:
		entry.Kind = api.MaterialKind_MATERIAL_KIND_POLICY_GROUP
	case pcy != nil:
		entry.Kind = api.MaterialKind_MATERIAL_KIND_POLICY
	}
	setSignature(entry, verification)
	if err := describe(entry, set, pcy, grp); err != nil {
		return nil, err
	}
	return entry, nil
}

// describe fills an entry from a compiled material.
func describe(entry *api.IndexEntry, set *api.PolicySet, pcy *api.Policy, grp *api.PolicyGroup) error {
	s := newSummary()
	switch {
	case set != nil:
		describeSet(entry, s, set)
	case grp != nil:
		describeGroup(entry, s, grp)
	case pcy != nil:
		describePolicy(entry, s, pcy)
	default:
		return ErrNoMaterial
	}
	s.fill(entry)
	return nil
}

// describeSet fills an entry from a compiled policy set.
func describeSet(entry *api.IndexEntry, s *summary, set *api.PolicySet) {
	meta := set.GetMeta()
	entry.Id = set.GetId()
	entry.Name = meta.GetName()
	entry.Description = meta.GetDescription()
	entry.Version = meta.GetVersion()
	entry.Expiration = meta.GetExpiration()

	s.addRuntime(meta.GetRuntime())
	for _, fw := range meta.GetFrameworks() {
		s.addFramework(fw)
	}
	s.addCommon(set.GetCommon())
	s.addChain(set.GetChain())
	for _, p := range set.GetPolicies() {
		s.addReference(p.GetId(), policyReference(p), api.MaterialKind_MATERIAL_KIND_POLICY)
		s.addPolicy(p)
	}
	for _, g := range set.GetGroups() {
		s.addReference(g.GetId(), groupReference(g), api.MaterialKind_MATERIAL_KIND_POLICY_GROUP)
		s.addGroup(g)
	}
}

// describeGroup fills an entry from a compiled policy group.
func describeGroup(entry *api.IndexEntry, s *summary, grp *api.PolicyGroup) {
	meta := grp.GetMeta()
	entry.Id = grp.GetId()
	entry.Name = meta.GetName()
	entry.Description = meta.GetDescription()
	entry.Version = meta.GetVersion()
	entry.Expiration = meta.GetExpiration()

	if uri := grp.GetSource().GetLocation().GetUri(); uri != "" {
		s.addReference(grp.GetSource().GetId(), uri, api.MaterialKind_MATERIAL_KIND_POLICY_GROUP)
	}
	s.addGroup(grp)
}

// describePolicy fills an entry from a compiled policy.
func describePolicy(entry *api.IndexEntry, s *summary, pcy *api.Policy) {
	meta := pcy.GetMeta()
	entry.Id = pcy.GetId()
	entry.Name = meta.GetName()
	entry.Description = meta.GetDescription()
	entry.Version = meta.GetVersion()
	entry.Expiration = meta.GetExpiration()

	if uri := pcy.GetSource().GetLocation().GetUri(); uri != "" {
		s.addReference(pcy.GetSource().GetId(), uri, api.MaterialKind_MATERIAL_KIND_POLICY)
	}
	s.addPolicy(pcy)
}

// policyReference returns the uri a policy nested in a set or a group was
// pulled in from, or an empty string when it is written inline. The source
// of a policy is replaced by its origin when it is compiled.
func policyReference(p *api.Policy) string {
	if uri := p.GetSource().GetLocation().GetUri(); uri != "" {
		return uri
	}
	return p.GetMeta().GetOrigin().GetUri()
}

// groupReference is policyReference for a group nested in a set.
func groupReference(g *api.PolicyGroup) string {
	if uri := g.GetSource().GetLocation().GetUri(); uri != "" {
		return uri
	}
	return g.GetMeta().GetOrigin().GetUri()
}

func (s *summary) addPolicy(p *api.Policy) {
	meta := p.GetMeta()
	s.addRuntime(meta.GetRuntime())
	s.addControls(meta.GetControls())
	s.addContext(p.GetContext())
	s.addChain(p.GetChain())
	if len(p.GetIdentities()) > 0 {
		s.pinsIdentities = true
	}
	for _, t := range p.GetPredicates().GetTypes() {
		s.predicateTypes[t] = struct{}{}
	}
	for _, t := range p.GetTransformers() {
		if t.GetId() != "" {
			s.transformers[t.GetId()] = struct{}{}
		}
	}
	for _, tenet := range p.GetTenets() {
		s.addRuntime(tenet.GetRuntime())
		for _, t := range tenet.GetPredicates().GetTypes() {
			s.predicateTypes[t] = struct{}{}
		}
		if title := tenet.GetTitle(); title != "" && !slices.Contains(s.tenetTitles, title) {
			s.tenetTitles = append(s.tenetTitles, title)
		}
	}
}

func (s *summary) addGroup(g *api.PolicyGroup) {
	meta := g.GetMeta()
	s.addRuntime(meta.GetRuntime())
	s.addControls(meta.GetControls())
	s.addCommon(g.GetCommon())
	s.addChain(g.GetChain())
	for _, block := range g.GetBlocks() {
		s.addControls(block.GetMeta().GetControls())
		for _, p := range block.GetPolicies() {
			s.addReference(p.GetId(), policyReference(p), api.MaterialKind_MATERIAL_KIND_POLICY)
			s.addPolicy(p)
		}
	}
}

func (s *summary) addCommon(common *api.PolicySetCommon) {
	s.addContext(common.GetContext())
	if len(common.GetIdentities()) > 0 {
		s.pinsIdentities = true
	}
}

func (s *summary) addChain(chain []*api.ChainLink) {
	for _, link := range chain {
		if t := link.GetPredicate().GetType(); t != "" {
			s.chainTypes[t] = struct{}{}
		}
		// The alternatives of a link read other types to the same end
		for _, alt := range link.GetAlternatives() {
			if t := alt.GetPredicate().GetType(); t != "" {
				s.chainTypes[t] = struct{}{}
			}
		}
	}
}

func (s *summary) addRuntime(runtime string) {
	if runtime != "" {
		s.runtimes[runtime] = struct{}{}
	}
}

// addContext adds context value definitions. The first definition of a
// name wins: those of a container come before those of what it contains.
func (s *summary) addContext(values map[string]*api.ContextVal) {
	for name, val := range values {
		if _, ok := s.context[name]; !ok {
			s.context[name] = val
		}
	}
}

func (s *summary) addControls(controls []*api.Control) {
	for _, c := range controls {
		key := strings.Join([]string{c.GetFramework(), c.GetClass(), c.GetId(), c.GetItem()}, "\x00")
		if _, ok := s.controls[key]; !ok {
			s.controls[key] = c
		}
		if fw := c.GetFramework(); fw != "" {
			if _, ok := s.frameworks[fw]; !ok {
				s.frameworks[fw] = &api.FrameworkRef{Id: fw}
			}
		}
	}
}

// addFramework records a framework as declared by a policy set, replacing
// the bare reference left by a control naming it.
func (s *summary) addFramework(fw *api.FrameworkRef) {
	if fw.GetId() != "" {
		s.frameworks[fw.GetId()] = fw
	}
}

// addReference records a reference to another material. References without
// a uri (policies written inline) and repeated ones are ignored.
func (s *summary) addReference(id, uri string, kind api.MaterialKind) {
	if uri == "" {
		return
	}
	for _, ref := range s.uses {
		if ref.GetUri() == uri {
			return
		}
	}
	s.uses = append(s.uses, &api.IndexReference{Id: id, Uri: uri, Kind: kind})
}

// fill writes the accumulated data to the entry, sorted where the order
// carries no meaning so that the index is reproducible.
func (s *summary) fill(entry *api.IndexEntry) {
	entry.PredicateTypes = sortedKeys(s.predicateTypes)
	entry.ChainTypes = sortedKeys(s.chainTypes)
	entry.Transformers = sortedKeys(s.transformers)
	entry.Runtimes = sortedKeys(s.runtimes)
	entry.TenetTitles = s.tenetTitles
	entry.PinsIdentities = s.pinsIdentities
	entry.Uses = s.uses

	for _, key := range sortedKeys(s.controls) {
		entry.Controls = append(entry.Controls, cloneOf(s.controls[key]))
	}
	for _, key := range sortedKeys(s.frameworks) {
		entry.Frameworks = append(entry.Frameworks, cloneOf(s.frameworks[key]))
	}
	if len(s.context) > 0 {
		entry.Context = make(map[string]*api.ContextVal, len(s.context))
		for name, val := range s.context {
			entry.Context[name] = cloneOf(val)
		}
	}
}

func cloneOf[T proto.Message](m T) T {
	return proto.Clone(m).(T) //nolint:errcheck,forcetypeassert // Clone returns the type it is given
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// repoKey returns a string identifying the repository a VCS locator points
// to, to compare locators written in different ways. It returns an empty
// string for anything that is not a VCS locator.
func repoKey(uri string) string {
	if uri == "" {
		return ""
	}
	c, err := vcslocator.Locator(uri).Parse()
	if err != nil || c.Hostname == "" {
		return ""
	}
	repoPath := strings.TrimSuffix(strings.Trim(c.RepoPath, "/"), ".git")
	return strings.ToLower(c.Hostname) + "/" + repoPath
}

// referencePath returns the path in the collection a reference points to:
// that of a self reference, or the subpath of a locator into the repository
// of the collection (identified by its repoKey). It returns an empty string
// for the references that leave the collection.
func referencePath(uri, repo string) string {
	if api.IsSelfReference(uri) {
		p, err := api.SelfReferencePath(uri)
		if err != nil {
			return ""
		}
		return p
	}
	if repo == "" || repoKey(uri) != repo {
		return ""
	}
	c, err := vcslocator.Locator(uri).Parse()
	if err != nil {
		return ""
	}
	return strings.TrimPrefix(c.SubPath, "/")
}

// Source returns the descriptor of a collection kept in a git repository
// at a commit, as Options.Source expects it: locator is the VCS locator of
// the repository (git+https://host/org/repo).
func Source(locator, commit string) *intoto.ResourceDescriptor {
	return &intoto.ResourceDescriptor{
		Name:   locator,
		Uri:    locator,
		Digest: map[string]string{gitCommitDigest: commit},
	}
}
