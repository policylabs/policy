// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package results

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	"github.com/policylabs/attestation"
	"github.com/policylabs/collector/envelope"
	"github.com/policylabs/collector/repository"
	"github.com/policylabs/signer/key"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	papi "github.com/policylabs/policy/api/v1"
)

const (
	typeScan       = "https://example.com/scan/v1"
	typeProvenance = "https://example.com/provenance/v1"
	typeCommit     = "https://example.com/commit/v1"

	digestArtifact = "2775bba8b2170bef2f91b79d4f179fd87724ffee32b4a20b8304856fd3bf4b8f"
	digestCommit   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// statement returns an in-toto statement of a predicate type about a subject.
func statement(predicateType, subjectDigest, predicate string) []byte {
	return []byte(fmt.Sprintf(
		`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"thing","digest":{"sha256":%q}}],"predicateType":%q,"predicate":%s}`,
		subjectDigest, predicateType, predicate,
	))
}

// dsse wraps a statement in a DSSE envelope with a signature that verifies
// nothing: the repository serves evidence as it is, verifying is not its job.
func dsse(stmt []byte) []byte {
	return []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"` +
		base64.StdEncoding.EncodeToString(stmt) + `","signatures":[{"keyid":"","sig":"c2ln"}]}`)
}

// kept returns the reference a verifier records for an attestation it read
// with its content kept, as it reads after travelling serialized.
func kept(t *testing.T, data []byte) *papi.StatementRef {
	t.Helper()
	envs, err := envelope.Parsers.Parse(bytes.NewReader(data))
	require.NoError(t, err)
	require.Len(t, envs, 1)
	envelope.KeepContent(envs, data)
	origin, ok := envs[0].GetPredicate().GetOrigin().(*intoto.ResourceDescriptor)
	require.True(t, ok)
	require.NotEmpty(t, origin.GetContent())
	return &papi.StatementRef{Type: string(envs[0].GetPredicate().GetType()), Attestation: origin}
}

// digestOnly returns a reference to the same attestation without its content.
func digestOnly(ref *papi.StatementRef) *papi.StatementRef {
	return &papi.StatementRef{
		Type:        ref.GetType(),
		Attestation: &intoto.ResourceDescriptor{Digest: ref.GetAttestation().GetDigest()},
	}
}

// writeResults writes a result set as a results attestation and returns its
// path.
func writeResults(t *testing.T, set *papi.ResultSet) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "results.json")
	require.NoError(t, os.WriteFile(path, resultsAttestation(t, predicateTypeResultSet, set), 0o600))
	return path
}

func resultsAttestation(t *testing.T, predicateType attestation.PredicateType, results any) []byte {
	t.Helper()
	var predicate []byte
	var err error
	switch r := results.(type) {
	case *papi.ResultSet:
		predicate, err = protojson.Marshal(r)
	case *papi.Result:
		predicate, err = protojson.Marshal(r)
	case *papi.ResultGroup:
		predicate, err = protojson.Marshal(r)
	default:
		t.Fatalf("not results: %T", results)
	}
	require.NoError(t, err)
	return statement(string(predicateType), digestArtifact, string(predicate))
}

// fixture is a result set whose evidence is: a signed scan and an unsigned
// provenance statement, both attestations kept as they were read, and a
// commit description that the repository type "test-git" has to rebuild.
// The scan is used by two tenets and referenced once without its content.
type fixture struct {
	set                      *papi.ResultSet
	scan, provenance, commit *papi.StatementRef
	moniker                  string
	rebuilt                  []byte
}

func newFixture(t *testing.T, moniker string) *fixture {
	t.Helper()
	f := &fixture{moniker: moniker}
	f.scan = kept(t, dsse(statement(typeScan, digestArtifact, `{"findings":0}`)))
	f.provenance = kept(t, statement(typeProvenance, digestArtifact, `{"builder":"ci"}`))

	// Material that is not an attestation: only its repository type can
	// rebuild the attestation made out of it.
	f.rebuilt = statement(typeCommit, digestCommit, `{"message":"a commit"}`)
	commit := &intoto.ResourceDescriptor{
		Name:    "commit",
		Digest:  map[string]string{"gitCommit": "0123456789012345678901234567890123456789"},
		Content: []byte("tree 0000\nauthor someone\n\na commit\n"),
	}
	require.NoError(t, repository.Annotate(commit, moniker, map[string]any{"object": "commit"}))
	f.commit = &papi.StatementRef{Type: typeCommit, Attestation: commit}

	f.set = &papi.ResultSet{
		Results: []*papi.Result{{
			EvalResults: []*papi.EvalResult{
				{Id: "scanned", Statements: []*papi.StatementRef{f.scan, f.provenance}},
				{Id: "clean", Statements: []*papi.StatementRef{digestOnly(f.scan)}},
			},
		}},
		Groups: []*papi.ResultGroup{{
			EvalResults: []*papi.BlockEvalResult{{
				Results: []*papi.Result{{
					EvalResults: []*papi.EvalResult{
						{Id: "committed", Statements: []*papi.StatementRef{f.commit, f.scan}},
					},
				}},
			}},
		}},
	}
	return f
}

// register registers the reassembler of the fixture's repository type and
// returns a function that tells the keys it was last handed.
func (f *fixture) register(t *testing.T) func() []key.PublicKeyProvider {
	t.Helper()
	var (
		mtx  sync.Mutex
		keys []key.PublicKeyProvider
	)
	require.NoError(t, repository.RegisterReassembler(f.moniker, func(_ context.Context, _ *intoto.ResourceDescriptor, opts repository.ReassembleOptions) ([]attestation.Envelope, error) {
		mtx.Lock()
		keys = opts.Keys
		mtx.Unlock()
		return envelope.Parsers.Parse(bytes.NewReader(f.rebuilt))
	}))
	t.Cleanup(func() { repository.UnregisterReassembler(f.moniker) })
	return func() []key.PublicKeyProvider {
		mtx.Lock()
		defer mtx.Unlock()
		return keys
	}
}

// types returns the predicate types of a list of attestations.
func types(envs []attestation.Envelope) []string {
	ret := make([]string, 0, len(envs))
	for _, env := range envs {
		ret = append(ret, string(env.GetPredicate().GetType()))
	}
	return ret
}

func TestFetch(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "test-git-fetch")
	f.register(t)
	path := writeResults(t, f.set)

	c, err := New(WithPath(path))
	require.NoError(t, err)
	envs, err := c.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)

	// Each attestation once, however many tenets used it, and the results
	// attestation itself is not served.
	require.Equal(t, []string{typeScan, typeProvenance, typeCommit}, types(envs))

	// The attestations kept as they were read are parsed back: the signed
	// one as its envelope, with its signature to verify.
	require.JSONEq(t, `{"findings":0}`, string(envs[0].GetPredicate().GetData()))
	require.Len(t, envs[0].GetSignatures(), 1)
	require.JSONEq(t, `{"builder":"ci"}`, string(envs[1].GetPredicate().GetData()))
	require.Empty(t, envs[1].GetSignatures())

	// The one that was built from something else is rebuilt
	require.JSONEq(t, `{"message":"a commit"}`, string(envs[2].GetPredicate().GetData()))

	// They keep the origin they travelled in, content included, so results
	// that record them carry the evidence in turn.
	for _, env := range envs {
		require.NotEmpty(t, envelope.OriginContent(env.GetPredicate()))
	}

	// A second fetch serves the same attestations
	again, err := c.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Equal(t, envs, again)

	limited, err := c.Fetch(t.Context(), attestation.FetchOptions{Limit: 2})
	require.NoError(t, err)
	require.Len(t, limited, 2)
}

func TestFetchBySubjectAndType(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "test-git-filters")
	f.register(t)
	c, err := New(WithPath(writeResults(t, f.set)))
	require.NoError(t, err)

	bySubject := func(digest string) []string {
		envs, err := c.FetchBySubject(t.Context(), attestation.FetchOptions{}, []attestation.Subject{
			&intoto.ResourceDescriptor{Digest: map[string]string{"sha256": digest}},
		})
		require.NoError(t, err)
		return types(envs)
	}
	require.Equal(t, []string{typeScan, typeProvenance}, bySubject(digestArtifact))
	require.Equal(t, []string{typeCommit}, bySubject(digestCommit))
	require.Empty(t, bySubject("0000000000000000000000000000000000000000000000000000000000000000"))

	envs, err := c.FetchByPredicateType(t.Context(), attestation.FetchOptions{}, []attestation.PredicateType{typeProvenance, typeCommit})
	require.NoError(t, err)
	require.Equal(t, []string{typeProvenance, typeCommit}, types(envs))
}

// Evidence whose repository type has no reassembler registered is left out:
// the rest is still served, and a policy that needed it fails for lack of it.
func TestFetchWithoutReassembler(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "test-git-unregistered")
	c, err := New(WithPath(writeResults(t, f.set)))
	require.NoError(t, err)
	envs, err := c.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{typeScan, typeProvenance}, types(envs))
}

// The keys of the repository reach the reassemblers, and setting other keys
// rebuilds the evidence with them.
func TestKeys(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "test-git-keys")
	got := f.register(t)

	generate := func() key.PublicKeyProvider {
		priv, err := key.NewGenerator().GenerateKeyPair()
		require.NoError(t, err)
		pub, err := priv.PublicKey()
		require.NoError(t, err)
		return pub
	}
	first, second := []key.PublicKeyProvider{generate()}, []key.PublicKeyProvider{generate()}

	c, err := New(WithPath(writeResults(t, f.set)), WithKeys(first...))
	require.NoError(t, err)
	_, err = c.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Equal(t, first, got())

	c.SetKeys(second)
	_, err = c.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Equal(t, second, got())
}

// Results are attested as a set, as a single result or as a group, and the
// attestation may come signed.
func TestResultsFormats(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "test-git-formats")
	f.register(t)

	for _, tc := range []struct {
		name          string
		predicateType attestation.PredicateType
		results       any
		expect        []string
	}{
		{"set", predicateTypeResultSet, f.set, []string{typeScan, typeProvenance, typeCommit}},
		{"set-v0", predicateTypeResultSet0, f.set, []string{typeScan, typeProvenance, typeCommit}},
		{"result", predicateTypeResult, f.set.GetResults()[0], []string{typeScan, typeProvenance}},
		{"group", predicateTypeResultGroup, f.set.GetGroups()[0], []string{typeCommit, typeScan}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			data := resultsAttestation(t, tc.predicateType, tc.results)
			for name, contents := range map[string][]byte{"bare.json": data, "signed.json": dsse(data)} {
				path := filepath.Join(t.TempDir(), name)
				require.NoError(t, os.WriteFile(path, contents, 0o600))
				c, err := New(WithPath(path))
				require.NoError(t, err)
				envs, err := c.Fetch(t.Context(), attestation.FetchOptions{})
				require.NoError(t, err, name)
				require.Equal(t, tc.expect, types(envs), name)
			}
		})
	}
}

// The evidence of several results attestations is served together: from
// several files, the files of a directory or the lines of a jsonl file.
func TestSeveralResults(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "test-git-several")
	f.register(t)
	scans := resultsAttestation(t, predicateTypeResult, f.set.GetResults()[0])
	commits := resultsAttestation(t, predicateTypeResultGroup, f.set.GetGroups()[0])
	expect := []string{typeScan, typeProvenance, typeCommit}

	dir := t.TempDir()
	first, second := filepath.Join(dir, "1.json"), filepath.Join(dir, "2.json")
	require.NoError(t, os.WriteFile(first, scans, 0o600))
	require.NoError(t, os.WriteFile(second, commits, 0o600))

	compact := func(data []byte) []byte {
		var b bytes.Buffer
		require.NoError(t, json.Compact(&b, data))
		return b.Bytes()
	}
	jsonl := filepath.Join(t.TempDir(), "results.jsonl")
	require.NoError(t, os.WriteFile(jsonl, bytes.Join([][]byte{compact(scans), compact(commits)}, []byte("\n")), 0o600))

	for name, c := range map[string]func() (*Collector, error){
		"paths":       func() (*Collector, error) { return New(WithPath(first, second)) },
		"directory":   func() (*Collector, error) { return New(WithPath(dir)) },
		"jsonl":       func() (*Collector, error) { return New(WithPath(jsonl)) },
		"init-string": func() (*Collector, error) { return New(WithInitString(TypeMoniker + ":" + first + ", " + second)) },
	} {
		c, err := c()
		require.NoError(t, err, name)
		envs, err := c.Fetch(t.Context(), attestation.FetchOptions{})
		require.NoError(t, err, name)
		require.ElementsMatch(t, expect, types(envs), name)
	}

	// The factory takes the init string as the collector hands it over
	built, err := Build(first)
	require.NoError(t, err)
	fetcher, ok := built.(attestation.Fetcher)
	require.True(t, ok)
	envs, err := fetcher.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{typeScan, typeProvenance}, types(envs))
}

// Results that do not carry the content of their evidence serve nothing.
func TestResultsWithoutContent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "test-git-empty")
	set := &papi.ResultSet{Results: []*papi.Result{{
		EvalResults: []*papi.EvalResult{{Statements: []*papi.StatementRef{digestOnly(f.scan), digestOnly(f.provenance)}}},
	}}}
	c, err := New(WithPath(writeResults(t, set)))
	require.NoError(t, err)
	envs, err := c.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Empty(t, envs)
}

func TestErrors(t *testing.T) {
	t.Parallel()
	_, err := New()
	require.ErrorContains(t, err, "no results attestation")
	_, err = Build("")
	require.ErrorContains(t, err, "no results attestation")

	t.Run("missing-file", func(t *testing.T) {
		t.Parallel()
		c, err := New(WithPath(filepath.Join(t.TempDir(), "nothing.json")))
		require.NoError(t, err)
		_, err = c.Fetch(t.Context(), attestation.FetchOptions{})
		require.Error(t, err)
	})
	// A file that is an attestation of something else is not silently
	// taken for results without evidence.
	t.Run("not-results", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "scan.json")
		require.NoError(t, os.WriteFile(path, statement(typeScan, digestArtifact, `{"findings":0}`), 0o600))
		c, err := New(WithPath(path))
		require.NoError(t, err)
		_, err = c.Fetch(t.Context(), attestation.FetchOptions{})
		require.ErrorContains(t, err, "holds no results attestation")
		_, err = c.FetchBySubject(t.Context(), attestation.FetchOptions{}, nil)
		require.ErrorContains(t, err, "holds no results attestation")
		_, err = c.FetchByPredicateType(t.Context(), attestation.FetchOptions{}, nil)
		require.ErrorContains(t, err, "holds no results attestation")
	})
	// Results that do not parse are not read as a statement at all: the
	// collector takes the file for some other JSON document.
	t.Run("broken-results", func(t *testing.T) {
		t.Parallel()
		path := filepath.Join(t.TempDir(), "results.json")
		require.NoError(t, os.WriteFile(path, statement(string(predicateTypeResultSet), digestArtifact, `{"results":"not a list"}`), 0o600))
		c, err := New(WithPath(path))
		require.NoError(t, err)
		_, err = c.Fetch(t.Context(), attestation.FetchOptions{})
		require.ErrorContains(t, err, "holds no results attestation")
	})
	t.Run("cancelled", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t, "test-git-cancelled")
		c, err := New(WithPath(writeResults(t, f.set)))
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = c.Fetch(ctx, attestation.FetchOptions{})
		require.ErrorIs(t, err, context.Canceled)
	})
}

// The attestations that linked the subjects of a chain are evidence too:
// they are served from the chain links of results and of groups, with the
// ones the tenets read.
func TestChainEvidence(t *testing.T) {
	t.Parallel()
	const typeSBOM, typeTag = "https://example.com/sbom/v1", "https://example.com/tag/v1"
	sbom := kept(t, statement(typeSBOM, digestArtifact, `{"packages":1}`))
	tag := kept(t, dsse(statement(typeTag, digestCommit, `{"name":"v1"}`)))
	scan := kept(t, dsse(statement(typeScan, digestCommit, `{"findings":0}`)))

	link := func(ref *papi.StatementRef) *papi.ChainedSubject {
		return &papi.ChainedSubject{Link: &papi.ChainedSubjectLink{Type: ref.GetType(), Attestation: ref.GetAttestation()}}
	}
	set := &papi.ResultSet{
		Results: []*papi.Result{
			{
				Chain:       []*papi.ChainedSubject{link(sbom)},
				EvalResults: []*papi.EvalResult{{Id: "scanned", Statements: []*papi.StatementRef{scan}}},
			},
			// A second policy that followed the same chain references the
			// link without its content.
			{
				Chain:       []*papi.ChainedSubject{link(digestOnly(sbom)), {}, nil},
				EvalResults: []*papi.EvalResult{{Id: "again", Statements: []*papi.StatementRef{digestOnly(scan)}}},
			},
		},
		Groups: []*papi.ResultGroup{{
			Chain: []*papi.ChainedSubject{link(tag)},
		}},
	}

	c, err := New(WithPath(writeResults(t, set)))
	require.NoError(t, err)
	envs, err := c.Fetch(t.Context(), attestation.FetchOptions{})
	require.NoError(t, err)
	require.Equal(t, []string{typeSBOM, typeScan, typeTag}, types(envs))
	require.JSONEq(t, `{"packages":1}`, string(envs[0].GetPredicate().GetData()))

	// The link of a chain is found by the subject it was read for
	bySubject, err := c.FetchBySubject(t.Context(), attestation.FetchOptions{}, []attestation.Subject{
		&intoto.ResourceDescriptor{Digest: map[string]string{"sha256": digestArtifact}},
	})
	require.NoError(t, err)
	require.Equal(t, []string{typeSBOM}, types(bySubject))
}
