// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	api "github.com/policylabs/policy/api/v1"
)

const (
	testLocator = "git+https://github.com/example/policies"
	testCommit  = "0123456789abcdef0123456789abcdef01234567"

	sbomPolicy = `{
    "id": "sbom-has-author",
    "meta": {
        "name": "SBOM has an author",
        "description": "Checks the SBOM names its author.",
        "version": 2,
        "runtime": "cel/v0",
        "controls": [
            { "framework": "NTIA", "class": "ME", "id": "AUTHOR", "title": "Author" }
        ]
    },
    "context": {
        "author": { "type": "string", "required": true }
    },
    "identities": [ { "sigstore": { "issuer": "https://issuer.example", "identity": "releaser@example.com" } } ],
    "chain": [ { "predicate": { "type": "https://slsa.dev/provenance/v1", "selector": "true" } } ],
    "transformers": [ { "id": "internal:protobom" } ],
    "predicates": { "types": [ "https://spdx.dev/Document" ] },
    "tenets": [
        {
            "title": "Author is set",
            "code": "true",
            "predicates": { "types": [ "https://cyclonedx.org/bom" ] }
        }
    ]
}`

	vexPolicy = `{
    "id": "vex-present",
    "meta": { "name": "Has VEX" },
    "tenets": [
        { "code": "true", "predicates": { "types": [ "https://openvex.dev/ns/v0.2.0" ] } }
    ]
}`

	sbomSet = `{
    "id": "sbom-set",
    "meta": {
        "name": "SBOM checks",
        "frameworks": [ { "id": "NTIA", "name": "NTIA Minimum Elements" } ]
    },
    "common": {
        "context": { "strict": { "type": "bool" } }
    },
    "policies": [
        { "id": "sbom-has-author", "source": { "location": { "uri": "$/sbom/author.hjson" } } },
        { "id": "vex-present", "source": { "location": { "uri": "$/vex/present.hjson" } } },
        {
            "id": "inline",
            "tenets": [ { "code": "true", "predicates": { "types": [ "https://example.com/inline/v1" ] } } ]
        }
    ]
}`
)

// writeCollection writes files, keyed by their slash separated path, into a
// new directory made to look like the root of a git repository.
func writeCollection(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".git"), 0o700))
	for name, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o700))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
	}
	return dir
}

func entryPaths(idx *api.Index) []string {
	paths := make([]string, 0, len(idx.GetEntries()))
	for _, e := range idx.GetEntries() {
		paths = append(paths, e.GetPath())
	}
	return paths
}

func entryAt(t *testing.T, idx *api.Index, path string) *api.IndexEntry {
	t.Helper()
	for _, e := range idx.GetEntries() {
		if e.GetPath() == path {
			return e
		}
	}
	require.Failf(t, "entry not found", "no entry at %s in %v", path, entryPaths(idx))
	return nil
}

func TestBuild(t *testing.T) {
	t.Parallel()
	dir := writeCollection(t, map[string]string{
		"sbom/author.hjson": sbomPolicy,
		"sbom/author.json":  sbomPolicy,
		"sbom/author.md":    "# SBOM has an author\n",
		"vex/present.hjson": vexPolicy,
		"sets/sbom.json":    sbomSet,
	})
	date := time.Date(2026, 12, 10, 8, 30, 0, 0, time.FixedZone("", -6*3600))

	build := func() *api.Index {
		idx, err := NewBuilder(WithSource(Source(testLocator, testCommit)), WithDate(date)).Build(dir)
		require.NoError(t, err)
		return idx
	}
	idx := build()

	t.Run("index", func(t *testing.T) {
		t.Parallel()
		require.Equal(t, testLocator, idx.GetSource().GetUri())
		require.Equal(t, testCommit, idx.GetSource().GetDigest()["gitCommit"])
		require.True(t, date.Equal(idx.GetDate().AsTime()))
		// The hjson twin of author.json is left out and the entries are
		// ordered by path.
		require.Equal(t, []string{"sbom/author.json", "sets/sbom.json", "vex/present.hjson"}, entryPaths(idx))
	})

	t.Run("reproducible", func(t *testing.T) {
		t.Parallel()
		require.True(t, proto.Equal(idx, build()))
	})

	t.Run("policy", func(t *testing.T) {
		t.Parallel()
		e := entryAt(t, idx, "sbom/author.json")
		require.Equal(t, api.MaterialKind_MATERIAL_KIND_POLICY, e.GetKind())
		require.Equal(t, "sbom-has-author", e.GetId())
		require.Equal(t, "SBOM has an author", e.GetName())
		require.Equal(t, "Checks the SBOM names its author.", e.GetDescription())
		require.Equal(t, int64(2), e.GetVersion())
		require.Equal(t, "sbom/author.md", e.GetDocumentation())

		require.Equal(t, testLocator+"@"+testCommit+"#sbom/author.json", e.GetLocation().GetUri())
		require.Len(t, e.GetLocation().GetDigest()["sha256"], 64)

		require.Equal(t, []string{"https://cyclonedx.org/bom", "https://spdx.dev/Document"}, e.GetPredicateTypes())
		require.Equal(t, []string{"https://slsa.dev/provenance/v1"}, e.GetChainTypes())
		require.Equal(t, []string{"internal:protobom"}, e.GetTransformers())
		require.Equal(t, []string{"cel/v0"}, e.GetRuntimes())
		require.Equal(t, []string{"Author is set"}, e.GetTenetTitles())
		require.True(t, e.GetPinsIdentities())
		require.False(t, e.GetSigned())
		require.Empty(t, e.GetSigners())

		require.Len(t, e.GetControls(), 1)
		require.Equal(t, "AUTHOR", e.GetControls()[0].GetId())
		require.Len(t, e.GetFrameworks(), 1)
		require.Equal(t, "NTIA", e.GetFrameworks()[0].GetId())
		require.Empty(t, e.GetFrameworks()[0].GetName())

		require.Contains(t, e.GetContext(), "author")
		require.True(t, e.GetContext()["author"].GetRequired())

		require.Empty(t, e.GetUses())
		require.Equal(t, []string{"sets/sbom.json"}, e.GetUsedBy())
	})

	t.Run("policy-without-twin", func(t *testing.T) {
		t.Parallel()
		e := entryAt(t, idx, "vex/present.hjson")
		require.Equal(t, "vex-present", e.GetId())
		require.Empty(t, e.GetDocumentation())
		require.False(t, e.GetPinsIdentities())
		require.Equal(t, []string{"sets/sbom.json"}, e.GetUsedBy())
	})

	t.Run("set", func(t *testing.T) {
		t.Parallel()
		e := entryAt(t, idx, "sets/sbom.json")
		require.Equal(t, api.MaterialKind_MATERIAL_KIND_POLICY_SET, e.GetKind())
		require.Equal(t, "sbom-set", e.GetId())

		// What the set reports covers the policies it pulls in.
		require.Equal(t, []string{
			"https://cyclonedx.org/bom", "https://example.com/inline/v1",
			"https://openvex.dev/ns/v0.2.0", "https://spdx.dev/Document",
		}, e.GetPredicateTypes())
		require.Equal(t, []string{"https://slsa.dev/provenance/v1"}, e.GetChainTypes())
		require.True(t, e.GetPinsIdentities())
		require.Contains(t, e.GetContext(), "author")
		require.Contains(t, e.GetContext(), "strict")
		require.Len(t, e.GetControls(), 1)

		// The framework carries what the set declares about it.
		require.Len(t, e.GetFrameworks(), 1)
		require.Equal(t, "NTIA Minimum Elements", e.GetFrameworks()[0].GetName())

		// The inline policy is not a reference. The reference to the
		// hjson twin resolves to the entry indexed in its place.
		require.Len(t, e.GetUses(), 2)
		require.Equal(t, "sbom-has-author", e.GetUses()[0].GetId())
		require.Equal(t, "$/sbom/author.hjson", e.GetUses()[0].GetUri())
		require.Equal(t, "sbom/author.json", e.GetUses()[0].GetPath())
		require.Equal(t, api.MaterialKind_MATERIAL_KIND_POLICY, e.GetUses()[0].GetKind())
		require.Equal(t, "vex/present.hjson", e.GetUses()[1].GetPath())
		require.Empty(t, e.GetUsedBy())
	})
}

func TestBuildWithoutSource(t *testing.T) {
	t.Parallel()
	dir := writeCollection(t, map[string]string{"vex/present.json": vexPolicy})
	idx, err := NewBuilder().Build(dir)
	require.NoError(t, err)
	require.Nil(t, idx.GetSource())
	require.Nil(t, idx.GetDate())

	e := entryAt(t, idx, "vex/present.json")
	require.Empty(t, e.GetLocation().GetUri())
	require.Equal(t, "present.json", e.GetLocation().GetName())
	require.Len(t, e.GetLocation().GetDigest()["sha256"], 64)
}

func TestBuildCandidates(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		files   map[string]string
		only    []string
		exclude []string
		expect  []string
		mustErr bool
	}{
		{
			name: "skipped-directories",
			files: map[string]string{
				"vex/present.json":      vexPolicy,
				"testdata/present.json": vexPolicy,
				".github/present.json":  vexPolicy,
				"_tmp/present.json":     vexPolicy,
				"vex/_wip/present.json": vexPolicy,
			},
			expect: []string{"vex/present.json"},
		},
		{
			// A directory with the marker is left out with what is
			// under it, and nothing beside it is.
			name: "noindex-directories",
			files: map[string]string{
				"vex/present.json":          vexPolicy,
				"parts/.noindex":            "",
				"parts/present.json":        vexPolicy,
				"parts/deeper/present.json": vexPolicy,
				"sbom/author.json":          sbomPolicy,
				"sbom/parts/.noindex":       "not read\n",
				"sbom/parts/present.json":   vexPolicy,
			},
			expect: []string{"sbom/author.json", "vex/present.json"},
		},
		{
			// Nothing in them is read: what would fail the build does not.
			name: "noindex-not-read",
			files: map[string]string{
				"vex/present.json":   vexPolicy,
				"parts/.noindex":     "",
				"parts/broken.hjson": `{ id: [`,
			},
			expect: []string{"vex/present.json"},
		},
		{
			name: "noindex-at-the-root",
			files: map[string]string{
				".noindex":         "",
				"vex/present.json": vexPolicy,
			},
			expect: []string{},
		},
		{
			name: "other-files",
			files: map[string]string{
				"vex/present.json": vexPolicy,
				"vex/README.md":    "# VEX\n",
				"vex/tests.yaml":   "tests: []\n",
			},
			expect: []string{"vex/present.json"},
		},
		{
			name: "json-not-a-policy",
			files: map[string]string{
				"vex/present.json": vexPolicy,
				"data/list.json":   `[1, 2, 3]`,
				"data/broken.json": `{ "id": `,
			},
			expect: []string{"vex/present.json"},
		},
		{
			name: "hjson-not-a-policy",
			files: map[string]string{
				"vex/present.json": vexPolicy,
				"vex/broken.hjson": `{ id: [`,
			},
			mustErr: true,
		},
		{
			name: "excluded",
			files: map[string]string{
				"vex/present.json": vexPolicy,
				"vex/broken.hjson": `{ id: [`,
				"sbom/author.json": sbomPolicy,
			},
			exclude: []string{"vex/broken.*", "sbom/*"},
			expect:  []string{"vex/present.json"},
		},
		{
			// A pattern of files stops at its directory, one of
			// directories takes all there is under those it matches.
			name: "excluded-directories",
			files: map[string]string{
				"vex/present.json":                vexPolicy,
				"preview/present.json":            vexPolicy,
				"preview/vex/deeper/present.json": vexPolicy,
				"sbom/next/author.json":           sbomPolicy,
				"sbom/author.json":                sbomPolicy,
				"previews/present.json":           vexPolicy,
			},
			exclude: []string{"preview/", "*/next/"},
			expect:  []string{"previews/present.json", "sbom/author.json", "vex/present.json"},
		},
		{
			name: "excluded-files-stop-at-the-directory",
			files: map[string]string{
				"preview/present.json":     vexPolicy,
				"preview/vex/present.json": vexPolicy,
			},
			exclude: []string{"preview/*"},
			expect:  []string{"preview/vex/present.json"},
		},
		{
			name:    "bad-exclude-directory-pattern",
			files:   map[string]string{"present.json": vexPolicy},
			exclude: []string{"[bad/"},
			mustErr: true,
		},
		{
			// The paths are still those of the collection, and what
			// is outside is not read: not even to fail on it.
			name: "only",
			files: map[string]string{
				"vex/present.json":         vexPolicy,
				"vex/broken.hjson":         `{ id: [`,
				"preview/present.json":     vexPolicy,
				"preview/vex/present.json": vexPolicy,
				"previews/present.json":    vexPolicy,
				"sbom/author.json":         sbomPolicy,
			},
			only:   []string{"preview/", "./sbom/author.json"},
			expect: []string{"preview/present.json", "preview/vex/present.json", "sbom/author.json"},
		},
		{
			name: "only-with-the-rest-of-the-rules",
			files: map[string]string{
				"preview/present.json":          vexPolicy,
				"preview/parts/.noindex":        "",
				"preview/parts/present.json":    vexPolicy,
				"preview/_wip/present.json":     vexPolicy,
				"preview/wip/present.json":      vexPolicy,
				"preview/testdata/present.json": vexPolicy,
			},
			only:    []string{"preview"},
			exclude: []string{"preview/wip/"},
			expect:  []string{"preview/present.json"},
		},
		{
			name:   "only-the-whole-collection",
			files:  map[string]string{"vex/present.json": vexPolicy, "sbom/author.json": sbomPolicy},
			only:   []string{"."},
			expect: []string{"sbom/author.json", "vex/present.json"},
		},
		{
			name:    "only-not-there",
			files:   map[string]string{"vex/present.json": vexPolicy},
			only:    []string{"preview"},
			mustErr: true,
		},
		{
			name:    "only-outside",
			files:   map[string]string{"vex/present.json": vexPolicy},
			only:    []string{"../elsewhere"},
			mustErr: true,
		},
		{
			name:    "only-empty",
			files:   map[string]string{"vex/present.json": vexPolicy},
			only:    []string{" "},
			mustErr: true,
		},
		{
			name:    "bad-exclude-pattern",
			files:   map[string]string{"vex/present.json": vexPolicy},
			exclude: []string{"[bad"},
			mustErr: true,
		},
		{
			// Files with the same name but another material in them
			// are not twins: both are indexed.
			name: "same-name-not-twins",
			files: map[string]string{
				"mix/policy.hjson": vexPolicy,
				"mix/policy.json":  sbomPolicy,
			},
			expect: []string{"mix/policy.hjson", "mix/policy.json"},
		},
		{
			name:   "empty",
			files:  map[string]string{"README.md": "# Nothing here\n"},
			expect: []string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := writeCollection(t, tc.files)
			idx, err := NewBuilder(WithOnly(tc.only...), WithExclude(tc.exclude...)).Build(dir)
			if tc.mustErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.expect, entryPaths(idx))
		})
	}
}

func TestReferencePath(t *testing.T) {
	t.Parallel()
	repo := repoKey(testLocator)
	require.Equal(t, "github.com/example/policies", repo)

	for _, tc := range []struct {
		name   string
		uri    string
		repo   string
		expect string
	}{
		{"self", "$/slsa/builder.json", repo, "slsa/builder.json"},
		{"self-no-source", "$/slsa/builder.json", "", "slsa/builder.json"},
		{"same-repo", testLocator + "#slsa/builder.json", repo, "slsa/builder.json"},
		{"same-repo-pinned", testLocator + "@" + testCommit + "#slsa/builder.json", repo, "slsa/builder.json"},
		{"same-repo-dot-git", "git+https://github.com/example/policies.git#slsa/builder.json", repo, "slsa/builder.json"},
		{"same-repo-host-case", "git+https://GitHub.com/example/policies#slsa/builder.json", repo, "slsa/builder.json"},
		{"other-repo", "git+https://github.com/other/policies#slsa/builder.json", repo, ""},
		{"no-source", testLocator + "#slsa/builder.json", "", ""},
		{"http", "https://example.com/slsa/builder.json", repo, ""},
		{"empty", "", repo, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, referencePath(tc.uri, tc.repo))
		})
	}
}

// A set keeps the references to the materials it is made of when they are
// not indexed: they name them still, and resolve to no entry.
func TestBuildNoIndexReferences(t *testing.T) {
	t.Parallel()
	dir := writeCollection(t, map[string]string{
		"sets/sbom.hjson":     sbomSet,
		"sbom/.noindex":       "",
		"sbom/author.hjson":   sbomPolicy,
		"vex/present.hjson":   vexPolicy,
		"vex/unrelated.hjson": strings.ReplaceAll(vexPolicy, "vex-present", "vex-unrelated"),
	})
	idx, err := NewBuilder(WithSource(Source(testLocator, testCommit))).Build(dir)
	require.NoError(t, err)
	require.Equal(t, []string{"sets/sbom.hjson", "vex/present.hjson", "vex/unrelated.hjson"}, entryPaths(idx))

	paths := map[string]string{}
	for _, ref := range entryAt(t, idx, "sets/sbom.hjson").GetUses() {
		paths[ref.GetUri()] = ref.GetPath()
	}
	var unindexed, indexed int
	for uri, path := range paths {
		switch {
		case strings.Contains(uri, "sbom/author"):
			unindexed++
			require.Empty(t, path, "a reference to a material left out names no entry")
		case strings.Contains(uri, "vex/present"):
			indexed++
			require.Equal(t, "vex/present.hjson", path)
		}
	}
	require.Equal(t, 1, unindexed, "the set still references the material: %v", paths)
	require.Equal(t, 1, indexed, "%v", paths)
	require.Equal(t, []string{"sets/sbom.hjson"}, entryAt(t, idx, "vex/present.hjson").GetUsedBy())
}

// An index of a part of the collection is one of the collection: its
// entries are where they are in it, and what they reference outside of the
// part is named and resolves to no entry.
func TestBuildOnlyReferences(t *testing.T) {
	t.Parallel()
	dir := writeCollection(t, map[string]string{
		"preview/sets/sbom.hjson":   sbomSet,
		"sbom/author.hjson":         sbomPolicy,
		"vex/present.hjson":         vexPolicy,
		"preview/vex/present.hjson": strings.ReplaceAll(vexPolicy, "Has VEX", "Has VEX, next"),
	})

	idx, err := NewBuilder(WithSource(Source(testLocator, testCommit)), WithOnly("preview")).Build(dir)
	require.NoError(t, err)
	require.Equal(t, []string{"preview/sets/sbom.hjson", "preview/vex/present.hjson"}, entryPaths(idx))

	set := entryAt(t, idx, "preview/sets/sbom.hjson")
	require.Contains(t, set.GetLocation().GetUri(), "preview/sets/sbom.hjson")
	var outside int
	for _, ref := range set.GetUses() {
		if strings.Contains(ref.GetUri(), "sbom/author") || strings.Contains(ref.GetUri(), "vex/present") {
			outside++
			require.Empty(t, ref.GetPath(), "%s is not in the index", ref.GetUri())
		}
	}
	require.Equal(t, 2, outside, "the set still references what is outside the part")
}

// The materials of a collection are compiled apart: two of them may each
// reference its own material under the same ID, as a set and its next
// version do with the policy each one takes.
func TestBuildSameIDInTwoMaterials(t *testing.T) {
	t.Parallel()
	set := func(id, policyPath string) string {
		return `{
    "id": "` + id + `",
    "meta": { "name": "` + id + `" },
    "policies": [
        { "id": "vex-present", "source": { "location": { "uri": "$/` + policyPath + `" } } }
    ]
}`
	}
	next := strings.ReplaceAll(vexPolicy, "https://openvex.dev/ns/v0.2.0", "https://openvex.dev/ns/v0.3.0")
	dir := writeCollection(t, map[string]string{
		"vex/present.hjson":         vexPolicy,
		"preview/vex/present.hjson": next,
		"sets/vex.hjson":            set("vex-set", "vex/present.hjson"),
		"preview/sets/vex.hjson":    set("vex-set", "preview/vex/present.hjson"),
	})

	idx, err := NewBuilder(WithSource(Source(testLocator, testCommit))).Build(dir)
	require.NoError(t, err)
	require.Equal(t, []string{
		"preview/sets/vex.hjson", "preview/vex/present.hjson", "sets/vex.hjson", "vex/present.hjson",
	}, entryPaths(idx))

	// Each set is indexed with the policy it references, not with the
	// one the other brought in under the same ID
	require.Equal(t, []string{"https://openvex.dev/ns/v0.2.0"}, entryAt(t, idx, "sets/vex.hjson").GetPredicateTypes())
	require.Equal(t, []string{"https://openvex.dev/ns/v0.3.0"}, entryAt(t, idx, "preview/sets/vex.hjson").GetPredicateTypes())
	require.Equal(t, []string{"sets/vex.hjson"}, entryAt(t, idx, "vex/present.hjson").GetUsedBy())
	require.Equal(t, []string{"preview/sets/vex.hjson"}, entryAt(t, idx, "preview/vex/present.hjson").GetUsedBy())
}
