// SPDX-FileCopyrightText: Copyright 2026 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package index

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/policylabs/attestation"
	"github.com/regclient/regclient"
	"github.com/regclient/regclient/types/descriptor"
	"github.com/regclient/regclient/types/manifest"
	"github.com/regclient/regclient/types/ref"

	api "github.com/policylabs/policy/api/v1"
	"github.com/policylabs/policy/options"
)

const (
	// ArtifactType is the artifact type of the OCI manifest of an index
	// stored in a registry.
	ArtifactType = "application/vnd.policylabs.policy-index.v0+json"

	// TagLatest is the tag of the index of the head of the default branch
	// of a collection.
	TagLatest = "latest"

	// artifactFileName names the index in the artifact, for the tools
	// that write its layer to a file.
	artifactFileName = "policy-index.json"

	mediaTypeJSON      = "application/json"
	mediaTypeStatement = "application/vnd.in-toto+json"

	// DefaultMaxIndexSize is the largest index read from a registry
	// unless the options say otherwise.
	DefaultMaxIndexSize int64 = 64 << 20
)

// ErrNotAnIndex is returned when fetching a reference that is not an index
// artifact.
var ErrNotAnIndex = errors.New("the reference is not a policy index artifact")

// RegistryOptions configure the access to an OCI registry.
type RegistryOptions struct {
	// Annotations are set on the manifest of a pushed index.
	Annotations map[string]string

	// MaxSize is the largest index read from a registry.
	MaxSize int64

	// ClientOptions configure the registry client. Without any, the
	// credentials and certificates of the docker configuration are used.
	ClientOptions []regclient.Opt
}

// RegistryOptFn is a functional option of the registry functions.
type RegistryOptFn func(*RegistryOptions)

// WithAnnotations adds annotations to the manifest of a pushed index.
func WithAnnotations(annotations map[string]string) RegistryOptFn {
	return func(o *RegistryOptions) {
		if o.Annotations == nil {
			o.Annotations = map[string]string{}
		}
		for k, v := range annotations {
			o.Annotations[k] = v
		}
	}
}

// WithMaxSize sets the largest index read from a registry.
func WithMaxSize(size int64) RegistryOptFn {
	return func(o *RegistryOptions) { o.MaxSize = size }
}

// WithClientOptions sets the options of the registry client.
func WithClientOptions(opts ...regclient.Opt) RegistryOptFn {
	return func(o *RegistryOptions) { o.ClientOptions = append(o.ClientOptions, opts...) }
}

func registryOptions(funcs []RegistryOptFn) *RegistryOptions {
	opts := &RegistryOptions{MaxSize: DefaultMaxIndexSize}
	for _, fn := range funcs {
		fn(opts)
	}
	return opts
}

func (o *RegistryOptions) client() *regclient.RegClient {
	if len(o.ClientOptions) == 0 {
		return regclient.New(regclient.WithDockerCreds(), regclient.WithDockerCerts())
	}
	return regclient.New(o.ClientOptions...)
}

// Tags returns the tags the index of a revision is pushed under: the commit
// and, when it is the head of the default branch of the collection, latest.
func Tags(rev *Revision) []string {
	tags := []string{rev.Commit}
	if rev.DefaultBranchHead {
		tags = append(tags, TagLatest)
	}
	return tags
}

// SourceAnnotations returns the standard OCI annotations describing where
// an index comes from: the repository of the collection and the revision.
func SourceAnnotations(idx *api.Index) map[string]string {
	annotations := map[string]string{}
	if uri := idx.GetSource().GetUri(); uri != "" {
		annotations[ocispec.AnnotationSource] = strings.TrimPrefix(uri, gitLocatorPrefix)
	}
	if commit := sourceCommit(idx.GetSource()); commit != "" {
		annotations[ocispec.AnnotationRevision] = commit
	}
	return annotations
}

// Push stores an index in an OCI registry as an artifact of its own, not
// attached to an image: a manifest with the index as its only layer, tagged
// with each of the tags. The data is the index in any of the forms Parse
// reads, usually the signed statement, and repository names where to store
// it without a tag or a digest (ghcr.io/org/policies/index). It returns the
// digest of the manifest.
//
// The manifest carries no creation date: pushing the same data again
// yields the same artifact.
func Push(ctx context.Context, repository string, tags []string, data []byte, funcs ...RegistryOptFn) (string, error) {
	opts := registryOptions(funcs)
	if len(tags) == 0 {
		return "", errors.New("no tags to push the index under")
	}
	repo, err := ref.New(repository)
	if err != nil {
		return "", fmt.Errorf("parsing repository %q: %w", repository, err)
	}
	// A reference without a tag parses with the default one, so an
	// explicit tag is told by how the repository was written.
	if repo.Digest != "" || (repo.Tag != "" && strings.HasSuffix(repository, ":"+repo.Tag)) {
		return "", fmt.Errorf("repository %q must not name a tag or a digest: tags are handed in apart", repository)
	}

	rc := opts.client()
	defer rc.Close(ctx, repo) //nolint:errcheck // nothing to do about it

	layer := descriptor.Descriptor{
		MediaType:   layerMediaType(data),
		Digest:      digest.FromBytes(data),
		Size:        int64(len(data)),
		Annotations: map[string]string{ocispec.AnnotationTitle: artifactFileName},
	}
	if _, err := rc.BlobPut(ctx, repo, layer, bytes.NewReader(data)); err != nil {
		return "", fmt.Errorf("pushing the index: %w", err)
	}

	config := descriptor.Descriptor{
		MediaType: ocispec.MediaTypeEmptyJSON,
		Digest:    ocispec.DescriptorEmptyJSON.Digest,
		Size:      ocispec.DescriptorEmptyJSON.Size,
	}
	if _, err := rc.BlobPut(ctx, repo, config, bytes.NewReader(ocispec.DescriptorEmptyJSON.Data)); err != nil {
		return "", fmt.Errorf("pushing the artifact configuration: %w", err)
	}

	m := ocispec.Manifest{
		MediaType:    ocispec.MediaTypeImageManifest,
		ArtifactType: ArtifactType,
		Config: ocispec.Descriptor{
			MediaType: config.MediaType,
			Digest:    config.Digest,
			Size:      config.Size,
		},
		Layers: []ocispec.Descriptor{{
			MediaType:   layer.MediaType,
			Digest:      layer.Digest,
			Size:        layer.Size,
			Annotations: layer.Annotations,
		}},
		Annotations: opts.Annotations,
	}
	m.SchemaVersion = 2

	manData, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("marshaling the manifest: %w", err)
	}
	rcMan, err := manifest.New(manifest.WithRaw(manData))
	if err != nil {
		return "", fmt.Errorf("building the manifest: %w", err)
	}
	for _, tag := range tags {
		if err := rc.ManifestPut(ctx, repo.SetTag(tag), rcMan); err != nil {
			return "", fmt.Errorf("pushing the manifest as %q: %w", tag, err)
		}
	}
	return digest.FromBytes(manData).String(), nil
}

// layerMediaType returns the media type of the data of an index: that of
// the sigstore bundle it comes in, of an in-toto statement or plain JSON.
func layerMediaType(data []byte) string {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(data, &fields); err != nil {
		return mediaTypeJSON
	}
	if _, ok := fields["_type"]; ok {
		return mediaTypeStatement
	}
	if raw, ok := fields["mediaType"]; ok {
		var mediaType string
		if err := json.Unmarshal(raw, &mediaType); err == nil && mediaType != "" {
			return mediaType
		}
	}
	return mediaTypeJSON
}

// Fetch reads the data of an index stored in an OCI registry with Push.
// The reference names the artifact by tag or by digest
// (ghcr.io/org/policies/index:latest). The data is returned as stored:
// Parse reads the index from it, verifying its signature.
func Fetch(ctx context.Context, reference string, funcs ...RegistryOptFn) ([]byte, error) {
	opts := registryOptions(funcs)
	r, err := ref.New(reference)
	if err != nil {
		return nil, fmt.Errorf("parsing reference %q: %w", reference, err)
	}

	rc := opts.client()
	defer rc.Close(ctx, r) //nolint:errcheck // nothing to do about it

	m, err := rc.ManifestGet(ctx, r)
	if err != nil {
		return nil, fmt.Errorf("fetching the manifest of %s: %w", reference, err)
	}
	var artifact ocispec.Manifest
	raw, err := m.RawBody()
	if err != nil {
		return nil, fmt.Errorf("reading the manifest of %s: %w", reference, err)
	}
	if err := json.Unmarshal(raw, &artifact); err != nil {
		return nil, fmt.Errorf("parsing the manifest of %s: %w", reference, err)
	}
	if artifact.ArtifactType != ArtifactType || len(artifact.Layers) != 1 {
		return nil, fmt.Errorf("%w: %s", ErrNotAnIndex, reference)
	}

	layer := artifact.Layers[0]
	if layer.Size > opts.MaxSize {
		return nil, fmt.Errorf("the index at %s is too large: %d bytes, the limit is %d", reference, layer.Size, opts.MaxSize)
	}
	blob, err := rc.BlobGet(ctx, r, descriptor.Descriptor{
		MediaType: layer.MediaType,
		Digest:    layer.Digest,
		Size:      layer.Size,
	})
	if err != nil {
		return nil, fmt.Errorf("fetching the index at %s: %w", reference, err)
	}
	defer blob.Close() //nolint:errcheck // read only

	data, err := io.ReadAll(io.LimitReader(blob, opts.MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading the index at %s: %w", reference, err)
	}
	if int64(len(data)) > opts.MaxSize {
		return nil, fmt.Errorf("the index at %s is too large, the limit is %d bytes", reference, opts.MaxSize)
	}
	if digest.FromBytes(data) != layer.Digest {
		return nil, fmt.Errorf("the index at %s does not match the digest in its manifest", reference)
	}
	return data, nil
}

// Open fetches an index from an OCI registry and parses it, verifying its
// signature as the options say (see Fetch and Parse). The registry is only
// where the index is kept: what makes an index trusted is naming, in the
// options, the identities allowed to sign it.
func Open(
	ctx context.Context, reference string, registry []RegistryOptFn, funcs ...options.OptFn,
) (*api.Index, attestation.Verification, error) {
	data, err := Fetch(ctx, reference, registry...)
	if err != nil {
		return nil, nil, err
	}
	return Parse(data, funcs...)
}
