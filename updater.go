// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/carabiner-dev/hasher"
	"github.com/carabiner-dev/vcslocator"
	intoto "github.com/in-toto/attestation/go/v1"
	"google.golang.org/protobuf/proto"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
)

// RefUpdate describes one external reference whose policy has changed
// upstream. Old is the reference as it appears in the policy source; New is
// a ref pointing at the new commit with refreshed digests.
type RefUpdate struct {
	Old *api.PolicyRef
	New *api.PolicyRef

	// Compiled is set when the file is a compiled policy. The references are
	// then to the source it was compiled from, and updating it is compiling
	// the source again.
	Compiled bool

	// Changes are the differences between the two versions of the policy,
	// each compiled with everything it references. It is empty when the
	// version the old reference points to is not known, because nothing in it
	// names a commit.
	Changes []*Change
}

// RefCheckError is the failure to check one reference for updates.
type RefCheckError struct {
	// File is the policy source file the reference is in.
	File string
	Ref  *api.PolicyRef
	Err  error
}

func (e *RefCheckError) Error() string {
	return fmt.Sprintf("%s: checking %s: %v", e.File, e.Ref.GetSourceURL(), e.Err)
}

func (e *RefCheckError) Unwrap() error { return e.Err }

// RefCheckErrors are the references that could not be checked for updates.
type RefCheckErrors []*RefCheckError

func (e RefCheckErrors) Error() string {
	msgs := make([]string, 0, len(e))
	for _, err := range e {
		msgs = append(msgs, err.Error())
	}
	return strings.Join(msgs, "\n")
}

func (e RefCheckErrors) Unwrap() []error {
	errs := make([]error, 0, len(e))
	for _, err := range e {
		errs = append(errs, err)
	}
	return errs
}

// Updater checks policy source files for references that have updates
// available in their upstream repositories.
type Updater struct {
	// MaxParallel caps concurrent remote operations. Defaults to 4.
	MaxParallel int
}

// NewUpdater returns a new Updater with sane defaults.
func NewUpdater() *Updater {
	return &Updater{MaxParallel: defaultUpdaterParallel}
}

const defaultUpdaterParallel = 4

// CheckUpdates resolves each location (a policy file, a directory, or a
// VCS locator) into a set of policy source files, extracts their external
// references and checks each one for updates. The returned map is keyed by
// source file path and lists the references that need to be updated.
//
// A reference is checked against the latest commit of the branch or tag it
// names, or of the default branch when it names a commit or nothing. There is
// an update when the policy at that commit is another one, as Compare tells
// with both versions compiled: a change in a policy it references counts, and
// a commit that left all of them as they were does not.
//
// A compiled policy is checked too, when its origin names the commit of the
// source it was compiled from: one that was compiled from its repository and
// not from a file. It has to be what that source compiles to.
//
// The references that could not be checked are returned as a RefCheckErrors,
// together with the updates found in the others.
func (u *Updater) CheckUpdates(locations ...string) (map[string][]*RefUpdate, error) {
	if len(locations) == 0 {
		return nil, errors.New("no locations provided")
	}

	sources, cleanup, err := u.collectSources(locations)
	defer cleanup()
	if err != nil {
		return nil, err
	}
	if len(sources) == 0 {
		return nil, errors.New("no policy source files found")
	}

	refs := u.extractAllRefs(sources)
	updates := make([]*RefUpdate, len(refs))
	failures := make([]error, len(refs))

	parallel := u.MaxParallel
	if parallel <= 0 {
		parallel = defaultUpdaterParallel
	}
	slots := make(chan struct{}, parallel)
	upstream := &upstreamReader{fetcher: NewFetcher()}
	var wg sync.WaitGroup
	for i, ref := range refs {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			updates[i], failures[i] = checkRef(context.Background(), upstream, ref)
		})
	}
	wg.Wait()

	results := map[string][]*RefUpdate{}
	var unchecked RefCheckErrors
	for i, ref := range refs {
		switch {
		case failures[i] != nil:
			unchecked = append(unchecked, &RefCheckError{File: ref.file, Ref: ref.original, Err: failures[i]})
		case updates[i] != nil:
			results[ref.file] = append(results[ref.file], updates[i])
		}
	}
	if len(unchecked) > 0 {
		return results, unchecked
	}
	return results, nil
}

// checkRef checks one reference. It returns nil when there is no update.
func checkRef(ctx context.Context, upstream *upstreamReader, ref *extractedRef) (*RefUpdate, error) {
	if ref.err != nil {
		return nil, ref.err
	}

	latest, err := upstream.latestCommit(ctx, ref)
	if err != nil {
		return nil, fmt.Errorf("looking up the latest commit: %w", err)
	}

	// The commit it is at can be in the locator, where it may be
	// abbreviated, or in the digests.
	oldDigests := ref.original.GetLocation().GetDigest()
	current := strings.ToLower(ref.components.Commit)
	if current == "" {
		current = strings.ToLower(oldDigests[string(intoto.AlgorithmGitCommit)])
	}
	if current != "" && strings.HasPrefix(latest, current) {
		return nil, nil
	}

	newLocator := buildLocatorAt(ref.components, latest)
	newer, err := upstream.version(ctx, newLocator)
	if err != nil {
		return nil, fmt.Errorf("reading the policy at the latest commit: %w", err)
	}
	newDigests, err := computeDigests(newer.data, oldDigests)
	if err != nil {
		return nil, err
	}

	var changes []*Change
	if current == "" {
		// All there is to tell the version it is at are its digests.
		if digestsMatch(oldDigests, newDigests) {
			return nil, nil
		}
	} else {
		older, err := upstream.version(ctx, buildLocatorAt(ref.components, current))
		if err != nil {
			return nil, fmt.Errorf("reading the policy at its current commit: %w", err)
		}
		changes, err = Compare(older.document, newer.document)
		if err != nil {
			return nil, fmt.Errorf("comparing the versions: %w", err)
		}
		if len(changes) == 0 {
			return nil, nil
		}
		if ref.compiled != nil {
			if err := verifyAsCompiled(ref.compiled, older.document); err != nil {
				return nil, fmt.Errorf("there is an update, but the file cannot be updated: %w", err)
			}
		}
	}

	// A digest left as it was would not match the new version.
	newDigests[string(intoto.AlgorithmGitCommit)] = latest
	for algo := range oldDigests {
		if _, ok := newDigests[algo]; !ok {
			return nil, fmt.Errorf("there is an update, but the %s digest of the reference cannot be computed", algo)
		}
	}

	newRef := cloneRef(ref.original)
	newRef.Location.Digest = newDigests
	if newRef.GetLocation().GetUri() != "" {
		newRef.Location.Uri = newLocator
	}
	if newRef.GetLocation().GetDownloadLocation() != "" {
		newRef.Location.DownloadLocation = newLocator
	}
	return &RefUpdate{Old: ref.original, New: newRef, Compiled: ref.compiled != nil, Changes: changes}, nil
}

// upstreamReader reads policies from their repositories, each commit and
// each version of a policy once.
type upstreamReader struct {
	fetcher  *Fetcher
	commits  sync.Map
	versions sync.Map
}

// policyVersion is a policy as it is at a commit.
type policyVersion struct {
	data []byte
	// document is the compiled policy, policy set or policy group.
	document any
}

// once returns what read returned the first time it was called for the key.
func once[T any](cache *sync.Map, key string, read func() (T, error)) (T, error) {
	entry, _ := cache.LoadOrStore(key, sync.OnceValues(read))
	return entry.(func() (T, error))() //nolint:errcheck,forcetypeassert // only these are stored
}

// latestCommit returns the commit the branch or tag of a reference points to,
// the one of the default branch when it names a commit or nothing.
func (ur *upstreamReader) latestCommit(ctx context.Context, ref *extractedRef) (string, error) {
	revision := *ref.components
	if revision.Commit != "" {
		revision.RefString = ""
	}
	return once(&ur.commits, revision.RepoURL()+"@"+revision.RefString, func() (string, error) {
		return resolveRemoteCommit(ctx, ref.original.GetSourceURL(), &revision)
	})
}

// version reads and compiles the policy at a locator, which names a commit.
func (ur *upstreamReader) version(ctx context.Context, locator string) (*policyVersion, error) {
	return once(&ur.versions, locator, func() (*policyVersion, error) {
		data, err := ur.fetcher.Get(ctx, locator)
		if err != nil {
			return nil, err
		}
		set, pcy, grp, err := NewCompiler().Compile( //nolint:contextcheck // the compiler takes no context
			data, options.WithLocation(locator), options.WithVerifySignatures(false),
		)
		if err != nil {
			return nil, fmt.Errorf("compiling: %w", err)
		}
		recordOriginLocation(locator, set, pcy, grp)
		return &policyVersion{data: data, document: PolicyOrSetOrGroup(set, pcy, grp)}, nil
	})
}

// Update checks the given locations for available reference updates and
// patches the matching policy source files in place. Only filesystem
// locations (files or directories) are patched; VCS-locator locations
// are skipped because their resolved files live in a temporary clone.
// The returned map lists the updates that were actually applied, keyed
// by source file path.
//
// The references that could not be checked do not keep the others from
// being updated. They are returned as a RefCheckErrors.
func (u *Updater) Update(locations ...string) (map[string][]*RefUpdate, error) {
	if len(locations) == 0 {
		return nil, errors.New("no locations provided")
	}

	local := make([]string, 0, len(locations))
	for _, loc := range locations {
		if _, err := os.Stat(loc); err == nil {
			local = append(local, loc)
		}
	}
	if len(local) == 0 {
		return nil, errors.New("no local locations to update (remote locations are not supported by Update)")
	}

	updates, err := u.CheckUpdates(local...)
	var unchecked RefCheckErrors
	if err != nil && !errors.As(err, &unchecked) {
		return nil, err
	}
	applied, applyErr := u.ApplyUpdates(updates)
	if applyErr != nil {
		return applied, errors.Join(applyErr, err)
	}
	return applied, err
}

// ApplyUpdates patches each file in the given updates map in place, using
// the same backend as Update. This is the method to call when the updates
// were computed elsewhere (e.g. loaded from a previously-saved plan) and
// only the filesystem patch step needs to run. Returns the subset of
// updates that were actually applied (i.e. whose old values were present
// in their source file). A file that cannot be updated does not keep the
// others from being updated.
//
// A compiled policy is replaced with what the new version of its source
// compiles to. It is an error when the file is signed (ErrSigned) or is not
// what its source compiled to (ErrNotAsCompiled).
func (u *Updater) ApplyUpdates(updates map[string][]*RefUpdate) (map[string][]*RefUpdate, error) {
	applied := map[string][]*RefUpdate{}
	upstream := &upstreamReader{fetcher: NewFetcher()}
	var errs []error
	for _, file := range slices.Sorted(maps.Keys(updates)) {
		refs := updates[file]
		if len(refs) == 1 && refs[0].Compiled {
			updated, err := applyCompiledUpdate(context.Background(), upstream, file, refs[0])
			if err != nil {
				errs = append(errs, fmt.Errorf("updating %s: %w", file, err))
			} else if updated {
				applied[file] = refs
			}
			continue
		}
		patched, err := applyRefUpdates(file, refs)
		if err != nil {
			errs = append(errs, fmt.Errorf("patching %s: %w", file, err))
			continue
		}
		if len(patched) > 0 {
			applied[file] = patched
		}
	}
	return applied, errors.Join(errs...)
}

// applyRefUpdates rewrites file in place, replacing the URI, the download
// location and the digests of every old reference with those of its new
// counterpart. The replacements are done as raw string substitutions so that
// the file's formatting, comments, and non-policy content are preserved
// verbatim. Nothing is written if they would change anything else.
// Returns the list of updates whose values were actually present in the
// file.
func applyRefUpdates(file string, refs []*RefUpdate) ([]*RefUpdate, error) {
	info, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}

	out := string(data)
	applied := []*RefUpdate{}
	for _, r := range refs {
		// The same reference can be in the file more than once. All of them
		// are patched with the first.
		patched := slices.ContainsFunc(applied, func(done *RefUpdate) bool {
			return proto.Equal(done.Old.GetLocation(), r.Old.GetLocation())
		})
		if !patched {
			out, patched = patchLocation(out, r.Old.GetLocation(), r.New.GetLocation())
		}
		if patched {
			applied = append(applied, r)
		}
	}

	if len(applied) == 0 {
		return applied, nil
	}
	if err := verifyPatch(data, []byte(out), applied); err != nil {
		return nil, err
	}
	if err := os.WriteFile(file, []byte(out), info.Mode().Perm()); err != nil { //nolint:gosec // file is the policy source we just read; mode is preserved from its existing stat
		return applied, err
	}
	return applied, nil
}

// patchLocation replaces the values of a location wherever the source has
// it, and reports if it did. Other references can have the same digests, a
// commit above all, so only those written in the same object as the URI are
// replaced.
func patchLocation(source string, older, newer *intoto.ResourceDescriptor) (string, bool) {
	anchor := older.GetUri()
	if anchor == "" {
		anchor = older.GetDownloadLocation()
	}
	if anchor == "" || newer == nil {
		return source, false
	}

	patched := false
	// From the last to the first, so a replacement moves nothing that is
	// still to be looked at.
	for end := len(source); ; {
		pos := strings.LastIndex(source[:end], anchor)
		if pos < 0 {
			return source, patched
		}
		end = pos
		if !isWholeValue(source, pos, len(anchor)) {
			continue
		}
		from, to := enclosingObject(source, pos)
		object, ok := patchObject(source[from:to], older, newer)
		if !ok {
			continue
		}
		source = source[:from] + object + source[to:]
		patched = true
		end = min(end, from)
	}
}

// patchObject replaces the values of a location in the text of the object
// that has them. It reports false when the object is missing one, as it is
// then another reference to the same place.
func patchObject(object string, older, newer *intoto.ResourceDescriptor) (string, bool) {
	type replacement struct{ from, to string }
	replacements := []replacement{
		{older.GetUri(), newer.GetUri()},
		{older.GetDownloadLocation(), newer.GetDownloadLocation()},
	}
	for algo, digest := range older.GetDigest() {
		if to, ok := newer.GetDigest()[algo]; ok {
			replacements = append(replacements, replacement{digest, to})
		}
	}
	original := object
	for _, r := range replacements {
		if r.from == "" || r.from == r.to {
			continue
		}
		if !strings.Contains(original, r.from) {
			return "", false
		}
		object = strings.ReplaceAll(object, r.from, r.to)
	}
	return object, object != original
}

// isWholeValue reports if the text at a position of a policy source is a
// value, and not the start of a longer one or part of a comment.
func isWholeValue(source string, pos, length int) bool {
	if rest := source[pos+length:]; rest != "" && !strings.ContainsRune("\"' \t\r\n,]}", rune(rest[0])) {
		return false
	}
	line := strings.TrimSpace(source[strings.LastIndex(source[:pos], "\n")+1 : pos])
	return !strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "//")
}

// enclosingObject returns the bounds of the innermost object around a
// position of a policy source, all of it when there is none.
func enclosingObject(source string, pos int) (from, to int) {
	to = len(source)
	depth := 0
	for i := pos - 1; i >= 0; i-- {
		if source[i] == '}' {
			depth++
		} else if source[i] == '{' {
			if depth == 0 {
				from = i
				break
			}
			depth--
		}
	}
	depth = 0
	for i := pos; i < len(source); i++ {
		if source[i] == '{' {
			depth++
		} else if source[i] == '}' {
			if depth == 0 {
				to = i + 1
				break
			}
			depth--
		}
	}
	return from, to
}

// verifyPatch checks that a patched source has the references it had, those
// that were updated with their new values and the others untouched.
func verifyPatch(before, after []byte, applied []*RefUpdate) error {
	was, now := documentRefs(before), documentRefs(after)
	if len(was) != len(now) {
		return fmt.Errorf("patching would leave %d references out of %d", len(now), len(was))
	}
	for i := range was {
		want := cloneRef(was[i]).GetLocation()
		for _, update := range applied {
			if !proto.Equal(update.Old.GetLocation(), was[i].GetLocation()) {
				continue
			}
			newer := update.New.GetLocation()
			if want.GetUri() != "" {
				want.Uri = newer.GetUri()
			}
			if want.GetDownloadLocation() != "" {
				want.DownloadLocation = newer.GetDownloadLocation()
			}
			for algo := range want.GetDigest() {
				if digest, ok := newer.GetDigest()[algo]; ok {
					want.Digest[algo] = digest
				}
			}
			break
		}
		if !proto.Equal(want, now[i].GetLocation()) {
			return fmt.Errorf("patching would not leave the reference to %s as it should be", was[i].GetSourceURL())
		}
	}
	return nil
}

// extractedRef is the internal working copy of a reference under review.
type extractedRef struct {
	file       string
	original   *api.PolicyRef
	components *vcslocator.Components
	// compiled is the document in the file when the file is a compiled
	// policy, and original a reference to the source of it.
	compiled any
	// err is why the reference cannot be checked, when it has no components.
	err error
}

// collectSources turns each input location into a slice of local policy
// file paths. For VCS-locator inputs it clones the repository to a temp
// directory and treats the result as a filesystem input.
func (u *Updater) collectSources(locations []string) (files []string, cleanup func(), err error) {
	var tmpDirs []string
	cleanup = func() {
		for _, d := range tmpDirs {
			if rerr := os.RemoveAll(d); rerr != nil {
				err = errors.Join(err, fmt.Errorf("removing temp dir %q: %w", d, rerr))
			}
		}
	}

	parser := NewParser()
	for _, loc := range locations {
		if info, err := os.Stat(loc); err == nil {
			if info.IsDir() {
				found, err := walkForPolicyFiles(loc, parser)
				if err != nil {
					return nil, cleanup, err
				}
				files = append(files, found...)
			} else if isPolicyFile(loc, parser) {
				files = append(files, loc)
			}
			continue
		}

		// Not on the filesystem; try as a VCS locator.
		l := vcslocator.Locator(loc)
		comps, err := l.Parse()
		if err != nil || comps.Tool != "git" {
			return nil, cleanup, fmt.Errorf("location %q is not a file, directory, or valid VCS locator", loc)
		}

		tmp, err := os.MkdirTemp("", "policyctl-checkupdate-")
		if err != nil {
			return nil, cleanup, fmt.Errorf("creating temp dir: %w", err)
		}
		tmpDirs = append(tmpDirs, tmp)

		if _, err := vcslocator.CloneRepository(loc, vcslocator.WithClonePath(tmp)); err != nil {
			return nil, cleanup, fmt.Errorf("cloning %q: %w", loc, err)
		}

		target := tmp
		if comps.SubPath != "" {
			target = filepath.Join(tmp, comps.SubPath)
		}
		info, err := os.Stat(target)
		if err != nil {
			return nil, cleanup, fmt.Errorf("resolving subpath %q: %w", comps.SubPath, err)
		}
		if info.IsDir() {
			found, err := walkForPolicyFiles(target, parser)
			if err != nil {
				return nil, cleanup, err
			}
			files = append(files, found...)
		} else if isPolicyFile(target, parser) {
			files = append(files, target)
		}
	}

	return files, cleanup, nil
}

func walkForPolicyFiles(root string, parser *Parser) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && p != root {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext != ".json" && ext != ".hjson" && ext != ".ampel" {
			return nil
		}
		if isPolicyFile(p, parser) {
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

func isPolicyFile(path string, parser *Parser) bool {
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	set, pcy, grp, _, err := parser.ParseVerifyPolicyOrSetOrGroup(data, options.WithVerifySignatures(false))
	if err != nil {
		return false
	}
	return set != nil || pcy != nil || grp != nil
}

// extractAllRefs parses each source file and collects external references.
func (u *Updater) extractAllRefs(files []string) []*extractedRef {
	var refs []*extractedRef
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		compiled, source := compiledSource(data)
		found := documentRefs(data)
		if source != nil {
			found = []*api.PolicyRef{source}
		}
		for _, ref := range found {
			extracted := &extractedRef{file: path, original: ref, compiled: compiled}
			comps, err := vcslocator.Locator(ref.GetSourceURL()).Parse()
			if err != nil || comps.Tool != vcslocator.ToolGit {
				extracted.err = errors.New("it is not in a git repository, so it has no versions to look up")
			} else {
				extracted.components = comps
			}
			refs = append(refs, extracted)
		}
	}
	return refs
}

// documentRefs returns the references of a policy source to other places. It
// returns none when the source is not a policy, a policy set or a policy
// group.
func documentRefs(data []byte) []*api.PolicyRef {
	set, pcy, grp, _, err := NewParser().ParseVerifyPolicyOrSetOrGroup(data, options.WithVerifySignatures(false))
	if err != nil {
		return nil
	}

	var refs []*api.PolicyRef
	add := func(ref *api.PolicyRef) {
		// A self reference follows the document it is in, there is
		// no revision in it to move forward.
		if ref.GetSourceURL() == "" || api.IsSelfReference(ref.GetLocation().GetUri()) {
			return
		}
		refs = append(refs, ref)
	}
	addGroup := func(g *api.PolicyGroup) {
		add(groupRefToPolicyRef(g.GetSource()))
		for _, b := range g.GetBlocks() {
			for _, p := range b.GetPolicies() {
				add(p.GetSource())
			}
		}
	}

	switch {
	case set != nil:
		for _, r := range set.GetCommon().GetReferences() {
			add(r)
		}
		for _, p := range set.GetPolicies() {
			add(p.GetSource())
		}
		for _, g := range set.GetGroups() {
			addGroup(g)
		}
	case pcy != nil:
		add(pcy.GetSource())
	case grp != nil:
		addGroup(grp)
	}
	return refs
}

// groupRefToPolicyRef projects a PolicyGroupRef into the shape of a
// PolicyRef so both can flow through the same update pipeline.
func groupRefToPolicyRef(g *api.PolicyGroupRef) *api.PolicyRef {
	if g == nil {
		return nil
	}
	return &api.PolicyRef{
		Id:       g.GetId(),
		Version:  g.GetVersion(),
		Identity: g.GetIdentity(),
		Location: g.GetLocation(),
	}
}

func cloneRef(r *api.PolicyRef) *api.PolicyRef {
	cp, ok := proto.Clone(r).(*api.PolicyRef)
	if !ok {
		return &api.PolicyRef{}
	}
	return cp
}

// hashBytes hashes `data` using the given algorithm names. Algorithms not
// supported by the hasher package are skipped.
func hashBytes(data []byte, algos []string) (map[string]string, error) {
	filtered := []intoto.HashAlgorithm{}
	for _, a := range algos {
		algo := intoto.HashAlgorithm(a)
		if _, ok := hasher.HasherFactory[algo]; ok {
			filtered = append(filtered, algo)
		}
	}
	if len(filtered) == 0 {
		return map[string]string{}, nil
	}
	h := hasher.New()
	h.Options.Algorithms = filtered
	list, err := h.HashReaders([]io.Reader{bytes.NewReader(data)})
	if err != nil {
		return nil, fmt.Errorf("hashing: %w", err)
	}
	if list == nil || len(*list) == 0 {
		return map[string]string{}, nil
	}
	out := map[string]string{}
	for algo, digest := range (*list)[0] {
		out[string(algo)] = digest
	}
	return out, nil
}

// computeDigests produces digests for `data` covering every algorithm
// present in `reference` plus sha256 as a guaranteed default.
func computeDigests(data []byte, reference map[string]string) (map[string]string, error) {
	seen := map[string]struct{}{string(intoto.AlgorithmSHA256): {}}
	algos := []string{string(intoto.AlgorithmSHA256)}
	for k := range reference {
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		algos = append(algos, k)
	}
	return hashBytes(data, algos)
}

// digestsMatch reports whether newDigests is consistent with oldDigests.
// Every algorithm in newDigests must either match the corresponding entry
// in oldDigests or have no corresponding entry at all. At least one
// algorithm must overlap between the two maps — if none do, the result
// is false.
func digestsMatch(oldDigests, newDigests map[string]string) bool {
	overlap := 0
	for algo, nv := range newDigests {
		ov, ok := oldDigests[algo]
		if !ok {
			continue
		}
		if ov != nv {
			return false
		}
		overlap++
	}
	return overlap > 0
}

// buildLocatorAt rewrites a locator to point at a specific commit while
// preserving the subpath.
func buildLocatorAt(c *vcslocator.Components, commit string) string {
	return vcsLocatorAt(c, commit, c.SubPath)
}
