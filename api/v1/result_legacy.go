// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// legacyGroupErrorKey is the key the error of a group result was written
// under when it was a string.
const legacyGroupErrorKey = "Error"

// UpgradeLegacyResultJSON rewrites the JSON of a result set or of a group
// result written before the error of a group became an error message, so
// that it parses today.
//
// The error of a group was a string, in a field named Error:
//
//	{"status": "FAIL", "Error": "Evaluation failed by blocks [#0]"}
//
// It is now an error message as in the other results, in the error field:
//
//	{"status": "FAIL", "error": {"message": "Evaluation failed by blocks [#0]"}}
//
// The function upgrades the group at the top of the data and those in the
// groups of a result set. Data that has no legacy error is returned as it
// was given, byte for byte, so calling it on current results costs a scan.
// Parsers of results call it before they unmarshal.
func UpgradeLegacyResultJSON(data []byte) ([]byte, error) {
	// Nothing to do without the key. This spares decoding current results.
	if !bytes.Contains(data, []byte(`"`+legacyGroupErrorKey+`"`)) {
		return data, nil
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("reading result to upgrade it: %w", err)
	}

	changed, err := upgradeLegacyGroup(doc)
	if err != nil {
		return nil, err
	}

	if rawGroups, ok := doc["groups"]; ok {
		var groups []map[string]json.RawMessage
		// A groups field that is not a list of objects is not ours to fix:
		// the parser will say what is wrong with it.
		if err := json.Unmarshal(rawGroups, &groups); err == nil {
			groupsChanged := false
			for _, g := range groups {
				c, err := upgradeLegacyGroup(g)
				if err != nil {
					return nil, err
				}
				groupsChanged = groupsChanged || c
			}
			if groupsChanged {
				out, err := json.Marshal(groups)
				if err != nil {
					return nil, fmt.Errorf("writing upgraded groups: %w", err)
				}
				doc["groups"] = out
				changed = true
			}
		}
	}

	if !changed {
		return data, nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("writing upgraded result: %w", err)
	}
	return out, nil
}

// upgradeLegacyGroup moves the legacy string error of a group result to the
// message of its error. It reports if the group was changed. A group that
// already has an error keeps it, and an empty legacy error is dropped.
func upgradeLegacyGroup(group map[string]json.RawMessage) (bool, error) {
	raw, ok := group[legacyGroupErrorKey]
	if !ok {
		return false, nil
	}

	var message string
	if err := json.Unmarshal(raw, &message); err != nil {
		// Not a string: not the legacy field, leave it for the parser.
		return false, nil //nolint:nilerr // the parser reports what it does not know
	}

	delete(group, legacyGroupErrorKey)
	if _, has := group["error"]; has || message == "" {
		return true, nil
	}

	out, err := json.Marshal(&Error{Message: message})
	if err != nil {
		return false, fmt.Errorf("writing upgraded group error: %w", err)
	}
	group["error"] = out
	return true, nil
}
