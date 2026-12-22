// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	intoto "github.com/in-toto/attestation/go/v1"
	sapi "github.com/policylabs/signer/api/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	api "github.com/policylabs/policy/api/v1"
)

func TestExtractRemotePolicyGroupReferences(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		group       *api.PolicyGroup
		expectError bool
		errorMsg    string
		validate    func(t *testing.T, refs []api.RemoteReference)
	}{
		{
			name: "EmptyPolicyGroup",
			group: &api.PolicyGroup{
				Id:     "empty-group",
				Blocks: []*api.PolicyBlock{},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				assert.Empty(t, refs)
			},
		},
		{
			name: "NoRemoteReferences",
			group: &api.PolicyGroup{
				Id: "local-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Meta: &api.Meta{
									Description: "Local policy",
								},
								// No source - this is a local policy
							},
							{
								Id: "policy-2",
								Meta: &api.Meta{
									Description: "Another local policy",
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				assert.Empty(t, refs)
			},
		},
		{
			name: "SingleRemoteReference",
			group: &api.PolicyGroup{
				Id: "group-with-remote",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy-1",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy1.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				require.Len(t, refs, 1)
				assert.Equal(t, "remote-policy-1", refs[0].GetId())
				assert.Equal(t, int64(1), refs[0].GetVersion())
				assert.Equal(t, "https://example.com/policy1.json", refs[0].GetSourceURL())
			},
		},
		{
			name: "MultipleBlocksWithReferences",
			group: &api.PolicyGroup{
				Id: "multi-block-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy-1",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy1.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
						},
					},
					{
						Id: "block-2",
						Policies: []*api.Policy{
							{
								Id: "policy-2",
								Source: &api.PolicyRef{
									Id:      "remote-policy-2",
									Version: 2,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy2.json",
										Digest: map[string]string{
											"sha256": "def456",
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				require.Len(t, refs, 2)
				// References might be in any order
				urls := make(map[string]bool)
				for _, ref := range refs {
					urls[ref.GetSourceURL()] = true
				}
				assert.True(t, urls["https://example.com/policy1.json"])
				assert.True(t, urls["https://example.com/policy2.json"])
			},
		},
		{
			name: "MixedLocalAndRemotePolicies",
			group: &api.PolicyGroup{
				Id: "mixed-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "local-policy",
								Meta: &api.Meta{
									Description: "Local policy without source",
								},
							},
							{
								Id: "remote-policy",
								Source: &api.PolicyRef{
									Id:      "remote-ref",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/remote.json",
										Digest: map[string]string{
											"sha256": "xyz789",
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				require.Len(t, refs, 1)
				assert.Equal(t, "https://example.com/remote.json", refs[0].GetSourceURL())
			},
		},
		{
			name: "DuplicateReferences_SameVersion",
			group: &api.PolicyGroup{
				Id: "duplicate-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
							{
								Id: "policy-2",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				// Should be deduplicated to a single reference
				require.Len(t, refs, 1)
				assert.Equal(t, "https://example.com/policy.json", refs[0].GetSourceURL())
				assert.Equal(t, int64(1), refs[0].GetVersion())
			},
		},
		{
			name: "DuplicateReferences_VersionMerge",
			group: &api.PolicyGroup{
				Id: "version-merge-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 0, // No version specified
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
							{
								Id: "policy-2",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 1, // Version specified
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				require.Len(t, refs, 1)
				// Version should be merged to the non-zero version
				assert.Equal(t, int64(1), refs[0].GetVersion())
			},
		},
		{
			name: "DuplicateReferences_VersionConflict",
			group: &api.PolicyGroup{
				Id: "version-conflict-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
							{
								Id: "policy-2",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 2, // Different version
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: true,
			errorMsg:    "version clash",
		},
		{
			name: "DuplicateReferences_HashConflict",
			group: &api.PolicyGroup{
				Id: "hash-conflict-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
							{
								Id: "policy-2",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "def456", // Different hash
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: true,
			errorMsg:    "hash values clash",
		},
		{
			name: "ReferenceWithoutLocation",
			group: &api.PolicyGroup{
				Id: "no-location-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 1,
									// Location is nil
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				// Should be filtered out
				assert.Empty(t, refs)
			},
		},
		{
			name: "ReferenceWithEmptyURI",
			group: &api.PolicyGroup{
				Id: "empty-uri-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "", // Empty URI
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				// Should be filtered out
				assert.Empty(t, refs)
			},
		},
		{
			name: "MultipleDigestAlgorithms",
			group: &api.PolicyGroup{
				Id: "multi-digest-group",
				Blocks: []*api.PolicyBlock{
					{
						Id: "block-1",
						Policies: []*api.Policy{
							{
								Id: "policy-1",
								Source: &api.PolicyRef{
									Id:      "remote-policy-1",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha256": "abc123",
										},
									},
								},
							},
							{
								Id: "policy-2",
								Source: &api.PolicyRef{
									Id:      "remote-policy-2",
									Version: 1,
									Location: &intoto.ResourceDescriptor{
										Uri: "https://example.com/policy.json",
										Digest: map[string]string{
											"sha512": "xyz789",
										},
									},
								},
							},
						},
					},
				},
			},
			expectError: false,
			validate: func(t *testing.T, refs []api.RemoteReference) {
				require.Len(t, refs, 1)
				// Both digest algorithms should be merged
				digest := refs[0].GetLocation().GetDigest()
				assert.Equal(t, "abc123", digest["sha256"])
				assert.Equal(t, "xyz789", digest["sha512"])
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			impl := &defaultCompilerImpl{}
			opts := &CompilerOptions{}

			refs, err := impl.ExtractRemotePolicyGroupReferences(opts, tt.group)

			if tt.expectError {
				require.Error(t, err)
				if tt.errorMsg != "" {
					assert.Contains(t, err.Error(), tt.errorMsg)
				}
			} else {
				require.NoError(t, err)
				if tt.validate != nil {
					tt.validate(t, refs)
				}
			}
		})
	}
}

// groupStore is a storage backend that answers every group reference with
// the one group it holds.
type groupStore struct {
	StorageBackend
	group *api.PolicyGroup
}

func (gs *groupStore) GetReferencedGroup(api.RemoteReference) (*api.PolicyGroup, error) {
	return gs.group, nil
}

// TestAssemblePolicyGroupChain checks that a group referenced from another
// document keeps its chain: the evidence of its policies is about the
// subject the chain leads to, so a group assembled without it is evaluated
// on another subject. A chain set where the group is referenced stands.
func TestAssemblePolicyGroupChain(t *testing.T) {
	t.Parallel()

	link := func(predicateType string) *api.ChainLink {
		return &api.ChainLink{
			Source: &api.ChainLink_Predicate{
				Predicate: &api.ChainedPredicate{Type: predicateType, Selector: "predicate.data.subject"},
			},
		}
	}
	source := &api.PolicyGroupRef{
		Location: &intoto.ResourceDescriptor{Uri: "git+https://example.com/policies#group.json"},
	}
	remote := func() *api.PolicyGroup {
		return &api.PolicyGroup{
			Id:     "remote",
			Chain:  []*api.ChainLink{link("https://example.com/remote")},
			Blocks: []*api.PolicyBlock{{Id: "block"}},
		}
	}

	for _, tc := range []struct {
		name   string
		group  *api.PolicyGroup
		expect []string
	}{
		{
			name:   "inherited",
			group:  &api.PolicyGroup{Source: source},
			expect: []string{"https://example.com/remote"},
		},
		{
			name:   "local-chain-stands",
			group:  &api.PolicyGroup{Source: source, Chain: []*api.ChainLink{link("https://example.com/local")}},
			expect: []string{"https://example.com/local"},
		},
		{
			name:   "not-a-reference",
			group:  &api.PolicyGroup{Id: "local", Chain: []*api.ChainLink{link("https://example.com/local")}},
			expect: []string{"https://example.com/local"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			referenced := remote()
			assembled, err := (&defaultCompilerImpl{}).assemblePolicyGroup(
				&CompilerOptions{}, tc.group, &groupStore{group: referenced},
			)
			require.NoError(t, err)

			types := []string{}
			for _, l := range assembled.GetChain() {
				types = append(types, l.GetPredicate().GetType())
			}
			require.Equal(t, tc.expect, types)

			// The assembled group has its own copy of the chain.
			if tc.name == "inherited" {
				assembled.GetChain()[0].GetPredicate().Type = "changed"
				require.Equal(t, "https://example.com/remote", referenced.GetChain()[0].GetPredicate().GetType())
			}
		})
	}
}

// TestAssemblePolicyGroupCommon checks that a group referenced from another
// document keeps its common section: the context values its policies and
// its chain read, and the identities its evidence has to be signed by. What
// is set where the group is referenced stands: a context value of the same
// name, and the identities when there are any.
func TestAssemblePolicyGroupCommon(t *testing.T) {
	t.Parallel()

	source := &api.PolicyGroupRef{
		Location: &intoto.ResourceDescriptor{Uri: "git+https://example.com/policies#group.json"},
	}
	value := func(description string) *api.ContextVal {
		return &api.ContextVal{Type: api.ContextTypeString, Description: &description}
	}
	identity := func(id string) *sapi.Identity { return &sapi.Identity{Id: id} }
	remote := func() *api.PolicyGroup {
		return &api.PolicyGroup{
			Id: "remote",
			Common: &api.PolicySetCommon{
				Context:    map[string]*api.ContextVal{"org": value("remote org"), "branch": value("remote branch")},
				Identities: []*sapi.Identity{identity("remote-signer")},
			},
			Blocks: []*api.PolicyBlock{{Id: "block"}},
		}
	}

	for _, tc := range []struct {
		name       string
		group      *api.PolicyGroup
		context    map[string]string
		identities []string
	}{
		{
			name:       "inherited",
			group:      &api.PolicyGroup{Source: source},
			context:    map[string]string{"org": "remote org", "branch": "remote branch"},
			identities: []string{"remote-signer"},
		},
		{
			name: "local-values-stand",
			group: &api.PolicyGroup{
				Source: source,
				Common: &api.PolicySetCommon{
					Context:    map[string]*api.ContextVal{"org": value("local org"), "repo": value("local repo")},
					Identities: []*sapi.Identity{identity("local-signer")},
				},
			},
			context:    map[string]string{"org": "local org", "branch": "remote branch", "repo": "local repo"},
			identities: []string{"local-signer"},
		},
		{
			name: "local-context-alone",
			group: &api.PolicyGroup{
				Source: source,
				Common: &api.PolicySetCommon{Context: map[string]*api.ContextVal{"repo": value("local repo")}},
			},
			context:    map[string]string{"org": "remote org", "branch": "remote branch", "repo": "local repo"},
			identities: []string{"remote-signer"},
		},
		{
			name: "not-a-reference",
			group: &api.PolicyGroup{
				Id:     "local",
				Common: &api.PolicySetCommon{Context: map[string]*api.ContextVal{"repo": value("local repo")}},
			},
			context:    map[string]string{"repo": "local repo"},
			identities: []string{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			referenced := remote()
			assembled, err := (&defaultCompilerImpl{}).assemblePolicyGroup(
				&CompilerOptions{}, tc.group, &groupStore{group: referenced},
			)
			require.NoError(t, err)

			context := map[string]string{}
			for name, def := range assembled.GetCommon().GetContext() {
				context[name] = def.GetDescription()
			}
			require.Equal(t, tc.context, context)

			identities := []string{}
			for _, id := range assembled.GetCommon().GetIdentities() {
				identities = append(identities, id.GetId())
			}
			require.Equal(t, tc.identities, identities)

			// The assembled group has its own copy of what it inherits.
			if tc.name == "inherited" {
				changed := "changed"
				assembled.GetCommon().GetContext()["org"].Description = &changed
				assembled.GetCommon().GetIdentities()[0].Id = changed
				require.Equal(t, "remote org", referenced.GetCommon().GetContext()["org"].GetDescription())
				require.Equal(t, "remote-signer", referenced.GetCommon().GetIdentities()[0].GetId())
			}
		})
	}
}
