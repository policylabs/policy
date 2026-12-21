// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

// Package index builds the index of a collection of policy materials: a
// catalog describing each policy, policy set and policy group so that
// applications can look them up without fetching and parsing every file.
package index

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/policylabs/policy"
	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
)

const (
	extJSON  = ".json"
	extHJSON = ".hjson"
	extDoc   = ".md"

	// testdataDir is skipped when walking a collection, as the go tooling
	// does, together with the directories starting with a dot or an
	// underscore.
	testdataDir = "testdata"

	// NoIndexFile is the name of the file that keeps a directory, and
	// those under it, out of the index. What it holds is not read: it
	// only has to be there. It is for the materials a collection has for
	// its other materials to reference and not for its users to find, as
	// the parts a policy set is assembled from. They are still materials
	// of the collection: a reference to one resolves, it is just to
	// nothing in the index.
	NoIndexFile = ".noindex"
)

// Options configure a Builder.
type Options struct {
	// Source describes the collection at the revision being indexed: its
	// locator as the uri (git+https://host/org/repo) and the commit as the
	// gitCommit or sha1 digest. It is recorded in the index and used to
	// form the pinned location of each entry and to recognize the
	// references that stay inside the collection. Without it entries
	// carry no location uri and only self references resolve to entries.
	Source *intoto.ResourceDescriptor

	// Date of the indexed revision.
	Date time.Time

	// Only lists the parts of the collection to index: directories, or
	// files, as slash separated paths relative to its root. What is
	// outside of them is not read. The index is still that of the
	// collection: the paths of its entries are relative to the root, and
	// a reference to a material outside of them resolves as any other to
	// one that is not indexed. When empty the whole collection is indexed.
	Only []string

	// Exclude lists patterns (as understood by path.Match) of the files
	// to leave out, matched against their slash separated paths relative
	// to the root of the collection. A pattern that ends in a slash is of
	// directories: it leaves out the ones it matches with all there is
	// under them, where a pattern of files stops at the directory it
	// names.
	Exclude []string

	// Compiler compiles the materials: its options and its fetcher are
	// those of the build. Its store is not. Every material is compiled
	// with an empty one, as it would be on its own, since the materials
	// of a collection may reference different materials under one ID:
	// the versions of a policy two sets pin, or the one in the tree and
	// its next version.
	Compiler *policy.Compiler

	// CompileOptions are passed on when parsing and compiling each
	// material, for example to verify the signatures of signed materials.
	CompileOptions []options.OptFn
}

// OptFn is a functional option of the Builder.
type OptFn func(*Options)

// WithSource sets the descriptor of the collection, see Options.Source.
func WithSource(source *intoto.ResourceDescriptor) OptFn {
	return func(o *Options) { o.Source = source }
}

// WithDate sets the date of the indexed revision.
func WithDate(date time.Time) OptFn {
	return func(o *Options) { o.Date = date }
}

// WithOnly adds parts of the collection to limit the index to, see
// Options.Only.
func WithOnly(paths ...string) OptFn {
	return func(o *Options) { o.Only = append(o.Only, paths...) }
}

// WithExclude adds patterns of files to leave out, see Options.Exclude.
func WithExclude(patterns ...string) OptFn {
	return func(o *Options) { o.Exclude = append(o.Exclude, patterns...) }
}

// WithCompiler sets the compiler used to compile the materials.
func WithCompiler(c *policy.Compiler) OptFn {
	return func(o *Options) { o.Compiler = c }
}

// WithCompileOptions adds options to parse and compile the materials with.
func WithCompileOptions(funcs ...options.OptFn) OptFn {
	return func(o *Options) { o.CompileOptions = append(o.CompileOptions, funcs...) }
}

// Builder indexes a collection of policy materials.
type Builder struct {
	Options Options
}

// NewBuilder returns a new index builder.
func NewBuilder(funcs ...OptFn) *Builder {
	b := &Builder{}
	for _, fn := range funcs {
		fn(&b.Options)
	}
	if b.Options.Compiler == nil {
		b.Options.Compiler = policy.NewCompiler()
	}
	return b
}

// material is a policy file of the collection.
type material struct {
	path string // slash separated, relative to the root
	data []byte
	kind api.MaterialKind
	id   string
}

// Build indexes the collection of policy materials under dir.
//
// Every .json and .hjson file under dir is a candidate, except those in
// directories named testdata or starting with a dot or an underscore, those
// in a directory that has a NoIndexFile or under one, and those excluded in
// the options. When the options name parts of the collection, only the
// files in them are. A .json file that is not a policy material
// is skipped; an .hjson file that does not parse fails the build, as do
// materials that parse but do not compile.
//
// When a material exists as both NAME.hjson and NAME.json (the source and
// the JSON compiled from it, recognized by having the same kind and ID) only
// the .json file is indexed and references to either resolve to it.
//
// Materials are indexed compiled, so the build fetches the references that
// are not already resolved in the files.
func (b *Builder) Build(dir string) (*api.Index, error) {
	materials, twins, err := b.readMaterials(dir)
	if err != nil {
		return nil, err
	}

	idx := &api.Index{
		Source:  b.Options.Source,
		Entries: make([]*api.IndexEntry, 0, len(materials)),
	}
	if !b.Options.Date.IsZero() {
		idx.Date = timestamppb.New(b.Options.Date.UTC())
	}

	for _, m := range materials {
		entry, err := b.buildEntry(dir, m)
		if err != nil {
			return nil, fmt.Errorf("indexing %s: %w", m.path, err)
		}
		idx.Entries = append(idx.Entries, entry)
	}

	b.linkEntries(idx, twins)
	return idx, nil
}

// readMaterials walks the collection and returns its policy files ordered
// by path, with the twins deduplicated. The twins map has the path of each
// file left out as the key and the path of the file indexed in its place.
func (b *Builder) readMaterials(dir string) ([]*material, map[string]string, error) {
	only, err := b.only(dir)
	if err != nil {
		return nil, nil, err
	}

	byPath := map[string]*material{}
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != dir && skipDir(d.Name()) {
				return fs.SkipDir
			}
			unindexed, err := noIndex(p)
			if err != nil {
				return err
			}
			if unindexed {
				return fs.SkipDir
			}
			return nil
		}
		ext := filepath.Ext(p)
		if ext != extJSON && ext != extHJSON {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return fmt.Errorf("relating %s to %s: %w", p, dir, err)
		}
		rel = filepath.ToSlash(rel)
		if !within(only, rel) {
			return nil
		}
		excluded, err := b.excluded(rel)
		if err != nil || excluded {
			return err
		}

		m, err := b.readMaterial(p, rel)
		if err != nil {
			return err
		}
		if m != nil {
			byPath[rel] = m
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("reading the collection: %w", err)
	}

	// Leave out the hjson twins
	twins := map[string]string{}
	for p, m := range byPath {
		if path.Ext(p) != extHJSON {
			continue
		}
		twinPath := strings.TrimSuffix(p, extHJSON) + extJSON
		if twin, ok := byPath[twinPath]; ok && twin.kind == m.kind && twin.id == m.id {
			twins[p] = twinPath
		}
	}

	materials := make([]*material, 0, len(byPath))
	for p, m := range byPath {
		if _, ok := twins[p]; !ok {
			materials = append(materials, m)
		}
	}
	sort.Slice(materials, func(i, j int) bool { return materials[i].path < materials[j].path })
	return materials, twins, nil
}

// skipDir reports if a directory is not walked.
func skipDir(name string) bool {
	return name == testdataDir || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

// noIndex reports if a directory has the file that keeps it out of the
// index. Anything of that name counts, whatever it is.
func noIndex(dir string) (bool, error) {
	if _, err := os.Lstat(filepath.Join(dir, NoIndexFile)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("looking for %s in %s: %w", NoIndexFile, dir, err)
	}
	return true, nil
}

// only returns the parts of the collection the options limit the index
// to, cleaned, or nil when they name none or name it all. Each has to be
// in the collection: one that is not there is a mistake, not a part with
// nothing in it.
func (b *Builder) only(dir string) ([]string, error) {
	parts := make([]string, 0, len(b.Options.Only))
	for _, named := range b.Options.Only {
		if strings.TrimSpace(named) == "" {
			return nil, errors.New("a part of the collection to index has no path")
		}
		part := path.Clean(filepath.ToSlash(strings.TrimSpace(named)))
		if part == "." {
			return nil, nil
		}
		if path.IsAbs(part) || part == ".." || strings.HasPrefix(part, "../") {
			return nil, fmt.Errorf("%q is not a path in the collection", named)
		}
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(part))); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, fmt.Errorf("the collection has no %s to index", part)
			}
			return nil, fmt.Errorf("looking for %s in the collection: %w", part, err)
		}
		parts = append(parts, part)
	}
	return parts, nil
}

// within reports if a path is one of the parts or under one. Every path is
// when there are no parts.
func within(parts []string, rel string) bool {
	if len(parts) == 0 {
		return true
	}
	return slices.ContainsFunc(parts, func(part string) bool {
		return rel == part || strings.HasPrefix(rel, part+"/")
	})
}

// excluded reports if a path matches one of the exclusion patterns: the
// path itself those of files, any of the directories it is under those of
// directories, which end in a slash.
func (b *Builder) excluded(rel string) (bool, error) {
	for _, pattern := range b.Options.Exclude {
		candidates := []string{rel}
		if dirPattern, ok := strings.CutSuffix(pattern, "/"); ok {
			pattern = dirPattern
			candidates = candidates[:0]
			for d := path.Dir(rel); d != "."; d = path.Dir(d) {
				candidates = append(candidates, d)
			}
		}
		// The pattern is checked even with nothing to match it against
		if _, err := path.Match(pattern, ""); err != nil {
			return false, fmt.Errorf("matching exclude pattern %q: %w", pattern, err)
		}
		for _, candidate := range candidates {
			if match, _ := path.Match(pattern, candidate); match { //nolint:errcheck // checked above
				return true, nil
			}
		}
	}
	return false, nil
}

// readMaterial reads a file and parses it to tell if it is a policy
// material. It returns nil for the .json files that are not.
func (b *Builder) readMaterial(file, rel string) (*material, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("reading file: %w", err)
	}

	set, pcy, grp, _, err := policy.NewParser().ParseVerifyPolicyOrSetOrGroup(data, b.parseOptions()...)
	if err != nil {
		// Any JSON file may live in a collection, but HJSON is only
		// used for policy sources.
		if path.Ext(rel) == extJSON {
			logrus.Debugf("index: skipping %s, not a policy material: %v", rel, err)
			return nil, nil
		}
		return nil, fmt.Errorf("parsing %s: %w", rel, err)
	}

	m := &material{path: rel, data: data}
	switch {
	case set != nil:
		m.kind, m.id = api.MaterialKind_MATERIAL_KIND_POLICY_SET, set.GetId()
	case grp != nil:
		m.kind, m.id = api.MaterialKind_MATERIAL_KIND_POLICY_GROUP, grp.GetId()
	case pcy != nil:
		m.kind, m.id = api.MaterialKind_MATERIAL_KIND_POLICY, pcy.GetId()
	default:
		return nil, errors.New("parser returned no policy material")
	}
	return m, nil
}

// parseOptions returns the options to parse a material with: those of the
// compile options that apply to parsing.
func (b *Builder) parseOptions() []options.OptFn {
	copts := options.DefaultCompileOptions
	for _, fn := range b.Options.CompileOptions {
		if err := fn(&copts); err != nil {
			// Left for the compiler to report
			continue
		}
	}
	return []options.OptFn{options.WithParseOptions(&copts.ParseOptions)}
}

// buildEntry compiles a material and describes it in an index entry.
func (b *Builder) buildEntry(dir string, m *material) (*api.IndexEntry, error) {
	set, pcy, grp, ver, err := b.Options.Compiler.WithEmptyStore().CompileVerifyFile(
		filepath.Join(dir, filepath.FromSlash(m.path)), b.Options.CompileOptions...,
	)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(m.data)
	entry := &api.IndexEntry{
		Path: m.path,
		Kind: m.kind,
		Location: &intoto.ResourceDescriptor{
			Name:   path.Base(m.path),
			Uri:    b.locationURI(m.path),
			Digest: map[string]string{"sha256": hex.EncodeToString(sum[:])},
		},
	}

	docPath := strings.TrimSuffix(m.path, path.Ext(m.path)) + extDoc
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(docPath))); err == nil {
		entry.Documentation = docPath
	}

	setSignature(entry, ver)
	if err := describe(entry, set, pcy, grp); err != nil {
		return nil, err
	}
	return entry, nil
}

// locationURI returns the locator of a file of the collection pinned to the
// indexed revision, or an empty string when the source is not known.
func (b *Builder) locationURI(rel string) string {
	base := b.Options.Source.GetUri()
	if base == "" {
		return ""
	}
	if commit := sourceCommit(b.Options.Source); commit != "" {
		base += "@" + commit
	}
	return base + "#" + rel
}

// sourceCommit returns the commit in the digests of the source descriptor.
func sourceCommit(source *intoto.ResourceDescriptor) string {
	for _, algo := range []string{gitCommitDigest, "sha1"} {
		if commit := source.GetDigest()[algo]; commit != "" {
			return commit
		}
	}
	return ""
}

// setSignature records in the entry the signature data of its material.
func setSignature(entry *api.IndexEntry, ver attestation.Verification) {
	if ver == nil {
		return
	}
	entry.Signed = true
	v, ok := ver.(*sapi.Verification)
	if !ok || !v.GetSignature().GetVerified() {
		return
	}
	entry.Signers = slices.Clone(v.GetSignature().GetIdentities())
}

// linkEntries resolves the references between the entries of the index:
// it sets the path of each reference that names a material of the
// collection and lists in each entry those that reference it.
func (b *Builder) linkEntries(idx *api.Index, twins map[string]string) {
	entries := make(map[string]*api.IndexEntry, len(idx.GetEntries()))
	for _, e := range idx.GetEntries() {
		entries[e.GetPath()] = e
	}

	repo := repoKey(b.Options.Source.GetUri())
	usedBy := map[string]map[string]struct{}{}
	for _, e := range idx.GetEntries() {
		for _, ref := range e.GetUses() {
			target := referencePath(ref.GetUri(), repo)
			if twin, ok := twins[target]; ok {
				target = twin
			}
			if _, ok := entries[target]; !ok || target == e.GetPath() {
				continue
			}
			ref.Path = target
			if usedBy[target] == nil {
				usedBy[target] = map[string]struct{}{}
			}
			usedBy[target][e.GetPath()] = struct{}{}
		}
	}

	for target, users := range usedBy {
		list := make([]string, 0, len(users))
		for u := range users {
			list = append(list, u)
		}
		sort.Strings(list)
		entries[target].UsedBy = list
	}
}
