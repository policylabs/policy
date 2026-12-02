// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"cmp"
	"slices"

	"google.golang.org/protobuf/proto"
)

// SummarizeCompliance computes the set's compliance summary: the framework
// controls exercised by its policies and groups and the status each one
// ended in. Frameworks are resolved against the references in the set's
// meta. Call it once the results have their final status.
func (rs *ResultSet) SummarizeCompliance() {
	s := newComplianceSummarizer(rs.GetMeta().GetFrameworks())
	for _, r := range rs.GetResults() {
		s.addResult(r)
	}
	for _, rg := range rs.GetGroups() {
		s.addGroup(rg)
	}
	rs.Compliance = s.summary()
}

// SummarizeCompliance computes the compliance summary of a policy result:
// the framework controls the policy is bound to, with the policy's status.
// The frameworks are the references of the PolicySet the policy belongs to,
// if any; a control naming a framework not found among them is grouped by
// the name it uses.
func (r *Result) SummarizeCompliance(frameworks []*FrameworkRef) {
	s := newComplianceSummarizer(frameworks)
	s.addResult(r)
	r.Compliance = s.summary()
}

// SummarizeCompliance computes the compliance summary of a group result:
// the framework controls bound by the group, its blocks and their policies.
// See Result.SummarizeCompliance for the frameworks.
func (rg *ResultGroup) SummarizeCompliance(frameworks []*FrameworkRef) {
	s := newComplianceSummarizer(frameworks)
	s.addGroup(rg)
	rg.Compliance = s.summary()
}

// statusRank orders the statuses a control can end in. The status of a
// control is the highest ranked among the results bound to it: any FAIL
// fails the control and a SKIP only stands when nothing else was evaluated.
var statusRank = map[string]int{
	StatusSKIP:     1,
	StatusPASS:     2,
	StatusSOFTFAIL: 3,
	StatusFAIL:     4,
}

// rollup tracks the status and the sources of a control or an item.
type rollup struct {
	status   string
	policies []string
}

// add folds the status of one more result into the rollup. Statuses that
// are not an evaluation outcome are ignored.
func (ru *rollup) add(status, source string) {
	if statusRank[status] > statusRank[ru.status] {
		ru.status = status
	}
	if source != "" && !slices.Contains(ru.policies, source) {
		ru.policies = append(ru.policies, source)
	}
}

type itemRollup struct {
	rollup
	title string
}

type controlRollup struct {
	// direct tracks the results bound to the control itself
	direct rollup
	// overall tracks all the results, those bound to items included
	overall rollup
	control *Control
	items   map[string]*itemRollup
}

type frameworkRollup struct {
	ref      *FrameworkRef
	controls map[string]*controlRollup
}

// complianceSummarizer collects the controls bound by a tree of results
// and groups them by framework.
type complianceSummarizer struct {
	// keys maps the string a control uses to name its framework to the
	// key of the framework group.
	keys map[string]string
	// refs holds the reference representing each declared framework group.
	refs       map[string]*FrameworkRef
	frameworks map[string]*frameworkRollup
}

// Prefixes of the framework group keys. A framework is identified by its
// definition URI, then by its id and lastly by its name.
const (
	fwKeyURI  = "uri:"
	fwKeyID   = "id:"
	fwKeyName = "name:"
)

func newComplianceSummarizer(refs []*FrameworkRef) *complianceSummarizer {
	s := &complianceSummarizer{
		keys:       map[string]string{},
		refs:       map[string]*FrameworkRef{},
		frameworks: map[string]*frameworkRollup{},
	}

	// The definition is the source of truth: an id used by a reference
	// with a definition names that framework, also for the references
	// using the id without one. Of two definitions under one id, the
	// first declared gets the id.
	for _, ref := range refs {
		uri := ref.GetDefinition().GetUri()
		if uri == "" {
			continue
		}
		key := fwKeyURI + uri
		if _, ok := s.refs[key]; !ok {
			s.refs[key] = ref
		}
		if id := ref.GetId(); id != "" {
			if _, ok := s.keys[id]; !ok {
				s.keys[id] = key
			}
		}
	}

	for _, ref := range refs {
		if ref.GetDefinition().GetUri() != "" {
			continue
		}
		switch {
		case ref.GetId() != "":
			if _, ok := s.keys[ref.GetId()]; ok {
				continue
			}
			key := fwKeyID + ref.GetId()
			s.keys[ref.GetId()] = key
			s.refs[key] = ref
		case ref.GetName() != "":
			key := fwKeyName + ref.GetName()
			if _, ok := s.refs[key]; !ok {
				s.refs[key] = ref
			}
		}
	}

	// Controls name a framework by its id. The name is the last resort,
	// for references that have nothing else.
	for key, ref := range s.refs {
		if ref.GetId() != "" {
			continue
		}
		if _, ok := s.keys[ref.GetName()]; !ok && ref.GetName() != "" {
			s.keys[ref.GetName()] = key
		}
	}

	return s
}

// framework returns the group of the framework a control names.
func (s *complianceSummarizer) framework(name string) *frameworkRollup {
	key, ok := s.keys[name]
	if !ok {
		key = fwKeyID + name
	}
	if fw, ok := s.frameworks[key]; ok {
		return fw
	}

	fw := &frameworkRollup{controls: map[string]*controlRollup{}}
	if ref, ok := s.refs[key]; ok {
		if cloned, ok := proto.Clone(ref).(*FrameworkRef); ok {
			fw.ref = cloned
		}
	} else {
		fw.ref = &FrameworkRef{Id: name}
	}
	s.frameworks[key] = fw
	return fw
}

// add records the status a result gave to the controls it is bound to.
func (s *complianceSummarizer) add(controls []*Control, status, source string) {
	for _, ctl := range controls {
		// A control without an id binds to nothing (see Control.Label)
		if ctl.GetId() == "" {
			continue
		}

		fw := s.framework(ctl.GetFramework())
		key := ctl.GetClass() + "\x00" + ctl.GetId()
		cr, ok := fw.controls[key]
		if !ok {
			cr = &controlRollup{
				control: &Control{
					Id:        ctl.GetId(),
					Framework: ctl.GetFramework(),
					Class:     ctl.GetClass(),
				},
				items: map[string]*itemRollup{},
			}
			fw.controls[key] = cr
		}
		cr.overall.add(status, "")

		if ctl.GetItem() == "" {
			cr.direct.add(status, source)
			if cr.control.GetTitle() == "" {
				cr.control.Title = ctl.GetTitle()
			}
			continue
		}

		item, ok := cr.items[ctl.GetItem()]
		if !ok {
			item = &itemRollup{}
			cr.items[ctl.GetItem()] = item
		}
		item.add(status, source)
		if item.title == "" {
			item.title = ctl.GetTitle()
		}
	}
}

func (s *complianceSummarizer) addResult(r *Result) {
	s.add(r.GetMeta().GetControls(), r.GetStatus(), r.GetPolicy().GetId())
}

func (s *complianceSummarizer) addGroup(rg *ResultGroup) {
	s.add(rg.GetMeta().GetControls(), rg.GetStatus(), rg.GetGroup().GetId())
	for _, block := range rg.GetEvalResults() {
		s.add(block.GetMeta().GetControls(), block.GetStatus(), block.GetId())
		for _, r := range block.GetResults() {
			s.addResult(r)
		}
	}
}

// summary builds the summary of the controls collected. Frameworks, controls
// and items are sorted to get the same summary from the same results.
func (s *complianceSummarizer) summary() []*FrameworkSummary {
	if len(s.frameworks) == 0 {
		return nil
	}

	keys := make([]string, 0, len(s.frameworks))
	for key := range s.frameworks {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	ret := make([]*FrameworkSummary, 0, len(keys))
	for _, key := range keys {
		fw := s.frameworks[key]
		sum := &FrameworkSummary{
			Framework: fw.ref,
			Controls:  make([]*ControlSummary, 0, len(fw.controls)),
		}
		for _, cr := range fw.controls {
			cs := &ControlSummary{
				Control:  cr.control,
				Status:   cr.overall.status,
				Policies: cr.direct.policies,
				Items:    make([]*ItemSummary, 0, len(cr.items)),
			}
			for id, item := range cr.items {
				cs.Items = append(cs.Items, &ItemSummary{
					Id:       id,
					Title:    item.title,
					Status:   item.status,
					Policies: item.policies,
				})
			}
			slices.SortFunc(cs.Items, func(a, b *ItemSummary) int {
				return cmp.Compare(a.GetId(), b.GetId())
			})
			sum.Controls = append(sum.Controls, cs)
		}
		slices.SortFunc(sum.Controls, func(a, b *ControlSummary) int {
			return cmp.Or(
				cmp.Compare(a.GetControl().GetClass(), b.GetControl().GetClass()),
				cmp.Compare(a.GetControl().GetId(), b.GetControl().GetId()),
			)
		})
		ret = append(ret, sum)
	}
	return ret
}
