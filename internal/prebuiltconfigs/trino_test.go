// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package prebuiltconfigs

import (
	"regexp"
	"strconv"
	"testing"
)

// firstIntSubmatch returns the first capture group of pattern in text as an int.
func firstIntSubmatch(t *testing.T, text, pattern string) int {
	t.Helper()
	match := regexp.MustCompile(pattern).FindStringSubmatch(text)
	if match == nil {
		t.Fatalf("pattern %q not found in the trino prebuilt config", pattern)
	}
	value, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatalf("pattern %q matched %q, which is not an integer: %v", pattern, match[1], err)
	}
	return value
}

// TestTrinoSampleTableLimitWithinMaxRowLimit checks that sample_table cannot
// ask for more rows than the source returns with its default maxRowLimit: a
// larger request would pass parameter validation and then fail on the result.
func TestTrinoSampleTableLimitWithinMaxRowLimit(t *testing.T) {
	config := string(getOrFatal(t, "trino"))
	defaultMaxRowLimit := firstIntSubmatch(t, config, `maxRowLimit: \$\{TRINO_SELECT_QUERY_MAX_LIMIT:(\d+)\}`)
	sampleTableMaxLimit := firstIntSubmatch(t, config, `(?s)name: sample_table.*?maxValue: (\d+)`)
	if sampleTableMaxLimit > defaultMaxRowLimit {
		t.Errorf("sample_table accepts a limit of up to %d rows, above the default maxRowLimit of %d", sampleTableMaxLimit, defaultMaxRowLimit)
	}
}
