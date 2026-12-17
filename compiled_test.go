// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/policylabs/policy/options"
)

// compileTo compiles a location to a file and returns its path.
func compileTo(t *testing.T, location string) string {
	t.Helper()
	set, pcy, grp, err := NewCompiler().CompileLocation(location)
	require.NoError(t, err)
	data, err := MarshalDocument(PolicyOrSetOrGroup(set, pcy, grp))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "compiled.json")
	require.NoError(t, os.WriteFile(path, append(data, '\n'), 0o600))
	return path
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

// A compiled policy is updated to what its source compiles to now, with the
// policies the source pulls in.
func TestUpdateCompiled(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	self := `{"id": %q, %s}`
	set := fmt.Sprintf(self, "set", `"policies": [{"id": "x", "source": {"location": {"uri": "$/leaf.json"}}}]`)
	group := fmt.Sprintf(self, "group", `"blocks": [{"policies": [{"id": "x", "source": {"location": {"uri": "$/leaf.json"}}}]}]`)
	files := map[string]string{"leaf.json": leafPolicy("leaf", "before"), "set.json": set, "group.json": group, "same.json": leafPolicy("same", "same")}
	first := tr.commit(files)
	last := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "after")})

	for name := range files {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := compileTo(t, tr.locator(first, name))
			before := readFile(t, path)
			applied, err := NewUpdater().Update(path)
			require.NoError(t, err)
			if name == "same.json" {
				require.Empty(t, applied)
				require.Equal(t, before, readFile(t, path))
				return
			}
			require.Len(t, applied[path], 1)
			update := applied[path][0]
			require.True(t, update.Compiled)
			require.NotEmpty(t, update.Changes)
			require.Equal(t, tr.locator(first, name), update.Old.GetSourceURL())
			require.Equal(t, tr.locator(last, name), update.New.GetSourceURL())
			require.Equal(t, readFile(t, compileTo(t, tr.locator(last, name))), readFile(t, path))

			applied, err = NewUpdater().Update(path)
			require.NoError(t, err)
			require.Empty(t, applied, "it is at the latest version")
		})
	}
}

// What would be lost keeps a compiled policy from being updated: what was
// edited in it, what its source adds to another policy, and its signature.
func TestUpdateCompiledRefusals(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	first := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "before")})
	overlay := tr.commit(map[string]string{
		"overlay.json": `{"id": "mine", "source": {"location": {"uri": "` + tr.locator(first, "leaf.json") + `"}}}`,
	})
	tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "after")})

	t.Run("edited", func(t *testing.T) {
		t.Parallel()
		path := compileTo(t, tr.locator(first, "leaf.json"))
		edited := strings.Replace(readFile(t, path), "before", "my own", 1)
		require.NoError(t, os.WriteFile(path, []byte(edited), 0o600))
		applied, err := NewUpdater().Update(path)
		require.ErrorIs(t, err, ErrNotAsCompiled)
		require.Empty(t, applied)
		require.Equal(t, edited, readFile(t, path))
	})

	t.Run("edited after the check", func(t *testing.T) {
		t.Parallel()
		path := compileTo(t, tr.locator(first, "leaf.json"))
		updates, err := NewUpdater().CheckUpdates(path)
		require.NoError(t, err)
		require.Len(t, updates[path], 1)
		edited := strings.Replace(readFile(t, path), "before", "my own", 1)
		require.NoError(t, os.WriteFile(path, []byte(edited), 0o600))
		_, err = NewUpdater().ApplyUpdates(updates)
		require.ErrorIs(t, err, ErrNotAsCompiled)
		require.Equal(t, edited, readFile(t, path))
	})

	t.Run("on top of another policy", func(t *testing.T) {
		t.Parallel()
		path := compileTo(t, tr.locator(overlay, "overlay.json"))
		before := readFile(t, path)
		_, err := NewUpdater().Update(path)
		require.ErrorIs(t, err, ErrNotAsCompiled)
		require.Equal(t, before, readFile(t, path))
	})

	t.Run("signed", func(t *testing.T) {
		t.Parallel()
		path := compileTo(t, tr.locator(first, "leaf.json"))
		statement := `{"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "p", "digest": {"sha256": "` +
			strings.Repeat("a", 64) + `"}}], "predicateType": "https://carabiner.dev/ampel/policy/v0", "predicate": ` + readFile(t, path) + `}`
		signed := `{"payloadType": "application/vnd.in-toto+json", "payload": "` +
			base64.StdEncoding.EncodeToString([]byte(statement)) + `", "signatures": [{"keyid": "k", "sig": "c2ln"}]}`
		require.NoError(t, os.WriteFile(path, []byte(signed), 0o600))
		_, _, _, _, err := NewParser().ParseVerifyPolicyOrSetOrGroup([]byte(signed), options.WithVerifySignatures(false))
		require.NoError(t, err)

		updates, err := NewUpdater().CheckUpdates(path)
		require.NoError(t, err)
		require.Len(t, updates[path], 1, "the update is still reported")
		_, err = NewUpdater().ApplyUpdates(updates)
		require.ErrorIs(t, err, ErrSigned)
		require.Equal(t, signed, readFile(t, path))
	})
}

// A file that cannot be updated does not keep the others from it.
func TestApplyUpdatesGoesOn(t *testing.T) {
	t.Parallel()
	tr := newTestRepo(t)
	first := tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "before")})
	tr.commit(map[string]string{"leaf.json": leafPolicy("leaf", "after")})
	path := compileTo(t, tr.locator(first, "leaf.json"))
	updates, err := NewUpdater().CheckUpdates(path)
	require.NoError(t, err)
	missing := filepath.Join(filepath.Dir(path), "a-missing-file.json")
	updates[missing] = updates[path]

	applied, err := NewUpdater().ApplyUpdates(updates)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Len(t, applied, 1)
	require.Contains(t, applied, path)
}

// Only a file that says the commit it was compiled from can be updated.
func TestCompiledSource(t *testing.T) {
	t.Parallel()
	const commit = "9a70ca49804c2b993bb6b62d51d5524f3443d6ec"
	withOrigin := func(uri string) string {
		return `{"id": "p", "meta": {"origin": {"uri": "` + uri + `"}}, "tenets": [{"code": "true"}]}`
	}
	for name, tc := range map[string]struct {
		data string
		ok   bool
	}{
		"from a repository":     {withOrigin("git+https://github.com/org/repo@" + commit + "#p.json"), true},
		"at a short commit":     {withOrigin("git+https://github.com/org/repo@" + commit[:7] + "#p.json"), true},
		"from a branch":         {withOrigin("git+https://github.com/org/repo@main#p.json"), false},
		"from a URL":            {withOrigin("https://example.com/p.json"), false},
		"from a self reference": {withOrigin("$/p.json"), false},
		"from a file":           {leafPolicy("p", "x"), false},
		"not compiled": {`{"id": "s", "meta": {"origin": {"uri": "git+https://github.com/org/repo@` + commit + `#s.json"}},
			"policies": [{"source": {"location": {"uri": "$/p.json"}}}]}`, false},
		"not a policy": {`{"some": "data"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, source := compiledSource([]byte(tc.data))
			require.Equal(t, tc.ok, source != nil)
		})
	}
}
