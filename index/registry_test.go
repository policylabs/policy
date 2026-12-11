// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/olareg/olareg"
	olaregconfig "github.com/olareg/olareg/config"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/regclient/regclient"
	rcconfig "github.com/regclient/regclient/config"
	"github.com/regclient/regclient/types/ref"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/policylabs/policy/options"
)

// startRegistry starts an in-memory OCI registry and returns the repository
// to store an index in and the option to reach the registry.
func startRegistry(t *testing.T) (string, RegistryOptFn) {
	t.Helper()
	srv := olareg.New(olaregconfig.Config{
		Storage: olaregconfig.ConfigStorage{StoreType: olaregconfig.StoreMem},
	})
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ts.Close()
		if err := srv.Close(); err != nil {
			t.Logf("closing the registry: %v", err)
		}
	})
	tsURL, err := url.Parse(ts.URL)
	require.NoError(t, err)

	return tsURL.Host + "/example/policies/index", WithClientOptions(regclient.WithConfigHost(rcconfig.Host{
		Name:     tsURL.Host,
		Hostname: tsURL.Host,
		TLS:      rcconfig.TLSDisabled,
	}))
}

func TestTags(t *testing.T) {
	t.Parallel()
	require.Equal(t, []string{testCommit}, Tags(&Revision{Commit: testCommit}))
	require.Equal(t, []string{testCommit, TagLatest}, Tags(&Revision{Commit: testCommit, DefaultBranchHead: true}))
}

func TestSourceAnnotations(t *testing.T) {
	t.Parallel()
	require.Equal(t, map[string]string{
		ocispec.AnnotationSource:   "https://github.com/example/policies",
		ocispec.AnnotationRevision: testCommit,
	}, SourceAnnotations(statedIndex()))
	require.Empty(t, SourceAnnotations(nil))
}

func TestPushAndFetch(t *testing.T) {
	t.Parallel()
	repository, registry := startRegistry(t)
	idx := statedIndex()
	signed, signingKey := signIndex(t, idx)
	tags := []string{testCommit, TagLatest}

	manifestDigest, err := Push(t.Context(), repository, tags, signed, registry, WithAnnotations(SourceAnnotations(idx)))
	require.NoError(t, err)
	require.Contains(t, manifestDigest, "sha256:")

	t.Run("fetch", func(t *testing.T) {
		t.Parallel()
		for _, reference := range []string{
			repository + ":" + testCommit, repository + ":" + TagLatest, repository + "@" + manifestDigest,
		} {
			data, err := Fetch(t.Context(), reference, registry)
			require.NoError(t, err)
			require.Equal(t, signed, data)
		}
	})

	t.Run("open", func(t *testing.T) {
		t.Parallel()
		opened, verification, err := Open(
			t.Context(), repository+":"+TagLatest, []RegistryOptFn{registry}, options.WithPublicKey(signingKey),
		)
		require.NoError(t, err)
		require.True(t, verification.GetVerified())
		require.True(t, proto.Equal(idx, opened))
	})

	t.Run("manifest", func(t *testing.T) {
		t.Parallel()
		r, err := ref.New(repository + ":" + TagLatest)
		require.NoError(t, err)
		m, err := registryOptions([]RegistryOptFn{registry}).client().ManifestGet(t.Context(), r)
		require.NoError(t, err)
		raw, err := m.RawBody()
		require.NoError(t, err)
		var artifact ocispec.Manifest
		require.NoError(t, json.Unmarshal(raw, &artifact))

		require.Equal(t, ArtifactType, artifact.ArtifactType)
		require.Equal(t, ocispec.MediaTypeEmptyJSON, artifact.Config.MediaType)
		require.Nil(t, artifact.Subject)
		require.Len(t, artifact.Layers, 1)
		require.Equal(t, artifactFileName, artifact.Layers[0].Annotations[ocispec.AnnotationTitle])
		require.Equal(t, testCommit, artifact.Annotations[ocispec.AnnotationRevision])
		require.NotContains(t, artifact.Annotations, ocispec.AnnotationCreated)
	})

	t.Run("same-data-same-artifact", func(t *testing.T) {
		t.Parallel()
		again, err := Push(t.Context(), repository, []string{"again"}, signed, registry, WithAnnotations(SourceAnnotations(idx)))
		require.NoError(t, err)
		require.Equal(t, manifestDigest, again)
	})

	t.Run("too-large", func(t *testing.T) {
		t.Parallel()
		_, err := Fetch(t.Context(), repository+":"+TagLatest, registry, WithMaxSize(10))
		require.Error(t, err)
	})

	t.Run("unknown-tag", func(t *testing.T) {
		t.Parallel()
		_, err := Fetch(t.Context(), repository+":missing", registry)
		require.Error(t, err)
	})
}

func TestPushForms(t *testing.T) {
	t.Parallel()
	repository, registry := startRegistry(t)
	idx := statedIndex()

	bare, err := MarshalJSON(idx)
	require.NoError(t, err)
	statement, err := Statement(idx)
	require.NoError(t, err)
	stated, err := statement.ToJson()
	require.NoError(t, err)

	for _, tc := range []struct {
		name      string
		data      []byte
		mediaType string
	}{
		{"bare", bare, mediaTypeJSON},
		{"statement", stated, mediaTypeStatement},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.mediaType, layerMediaType(tc.data))
			_, err := Push(t.Context(), repository, []string{tc.name}, tc.data, registry)
			require.NoError(t, err)
			opened, verification, err := Open(t.Context(), repository+":"+tc.name, []RegistryOptFn{registry})
			require.NoError(t, err)
			require.Nil(t, verification)
			require.True(t, proto.Equal(idx, opened))
		})
	}
}

func TestPushRefusals(t *testing.T) {
	t.Parallel()
	repository, registry := startRegistry(t)
	data := []byte(`{}`)
	for _, tc := range []struct {
		name       string
		repository string
		tags       []string
	}{
		{"no-tags", repository, nil},
		{"tag-in-repository", repository + ":latest", []string{"latest"}},
		{"digest-in-repository", repository + "@sha256:" + testCommit + "000000000000000000000000", []string{"latest"}},
		{"bad-repository", "not a repository", []string{"latest"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Push(t.Context(), tc.repository, tc.tags, data, registry)
			require.Error(t, err)
		})
	}
}

func TestFetchNotAnIndex(t *testing.T) {
	t.Parallel()
	repository, registry := startRegistry(t)

	// An artifact of another type, stored the same way
	r, err := ref.New(repository + ":other")
	require.NoError(t, err)
	rc := registryOptions([]RegistryOptFn{registry}).client()
	pushOther(t, rc, &r)

	_, err = Fetch(t.Context(), repository+":other", registry)
	require.ErrorIs(t, err, ErrNotAnIndex)
}
