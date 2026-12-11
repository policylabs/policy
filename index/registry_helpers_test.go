// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/regclient/regclient"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"
	"github.com/stretchr/testify/require"
)

// pushOther stores an artifact that is not an index at a reference.
func pushOther(t *testing.T, rc *regclient.RegClient, target *ref.Ref) {
	t.Helper()
	r := *target
	content := []byte(`{"some": "thing"}`)
	layer := descriptor.Descriptor{MediaType: mediaTypeJSON, Digest: digest.FromBytes(content), Size: int64(len(content))}
	_, err := rc.BlobPut(t.Context(), r, layer, bytes.NewReader(content))
	require.NoError(t, err)
	empty := ocispec.DescriptorEmptyJSON
	_, err = rc.BlobPut(
		t.Context(), r,
		descriptor.Descriptor{MediaType: empty.MediaType, Digest: empty.Digest, Size: empty.Size},
		bytes.NewReader(empty.Data),
	)
	require.NoError(t, err)

	m := ocispec.Manifest{
		MediaType:    ocispec.MediaTypeImageManifest,
		ArtifactType: "application/vnd.example.other+json",
		Config:       ocispec.Descriptor{MediaType: empty.MediaType, Digest: empty.Digest, Size: empty.Size},
		Layers:       []ocispec.Descriptor{{MediaType: layer.MediaType, Digest: layer.Digest, Size: layer.Size}},
	}
	m.SchemaVersion = 2
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	rcMan, err := manifest.New(manifest.WithRaw(raw))
	require.NoError(t, err)
	require.NoError(t, rc.ManifestPut(t.Context(), r, rcMan))
}
