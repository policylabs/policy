// SPDX-FileCopyrightText: Copyright 2025 The Policy Labs Project Contributors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"encoding/json"
	"fmt"

	api "github.com/policylabs/policy/api/v1"
)

// MinVersionError is the error of parsing data that is not a policy, a
// group or a set this library knows, when the data says the oldest version
// of AMPEL that can evaluate it. Policy material that uses what a newer
// version added does not parse in an older one: the version it asks for
// tells if that is why.
//
// The library does not know which AMPEL it is running in. Whoever calls it
// compares Version with its own: when it is later, the material needs a
// newer AMPEL; when it is not, the material is wrong and Err says how.
type MinVersionError struct {
	// Version is the latest min_ampel_version in the data, as written.
	Version string

	// Err is the error of parsing the data.
	Err error
}

func (e *MinVersionError) Error() string {
	return fmt.Sprintf(
		"%v (the data asks for AMPEL %s or later: it may use what an older version does not have)",
		e.Err, e.Version,
	)
}

func (e *MinVersionError) Unwrap() error {
	return e.Err
}

// withMinVersion returns the error of parsing policy data as a
// MinVersionError when the data says the oldest AMPEL that can evaluate
// it, and as it was given when it does not.
func withMinVersion(data []byte, err error) error {
	if err == nil {
		return nil
	}
	if version := declaredMinAmpelVersion(data); version != "" {
		return &MinVersionError{Version: version, Err: err}
	}
	return err
}

// declaredMinAmpelVersion reads the oldest version of AMPEL that can
// evaluate some policy data from the data itself, without parsing it as
// policy material: the latest min_ampel_version in the metadata of the
// material and of what it contains. It is how the version is read from
// data that does not parse, which is when it matters. Empty when the data
// is not JSON or says no version.
func declaredMinAmpelVersion(data []byte) string {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return ""
	}
	return laterMinAmpelVersion(doc, "")
}

// laterMinAmpelVersion walks decoded JSON and returns the later of the
// version given and those in the meta objects found in it, under either
// name the field is written with.
func laterMinAmpelVersion(node any, version string) string {
	switch v := node.(type) {
	case map[string]any:
		if meta, ok := v["meta"].(map[string]any); ok {
			for _, key := range []string{"min_ampel_version", "minAmpelVersion"} {
				if s, ok := meta[key].(string); ok {
					version = api.LaterVersion(version, s)
				}
			}
		}
		for _, child := range v {
			version = laterMinAmpelVersion(child, version)
		}
	case []any:
		for _, child := range v {
			version = laterMinAmpelVersion(child, version)
		}
	}
	return version
}
