// Copyright 2025 Google LLC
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

package trinoexecutesql

import (
	"context"
	"testing"

	"github.com/googleapis/mcp-toolbox/internal/sources"
	"github.com/googleapis/mcp-toolbox/internal/tools"
	"github.com/googleapis/mcp-toolbox/internal/util/parameters"
)

type mockTrinoSource struct {
	useClientAuth      bool
	authHeaderName     string
	runSQLCalled       bool
	runSQLAsUserCalled bool
	lastStatement      string
	lastParams         []any
	lastUser           string
	returnValue        any
	returnErr          error
}

func (m *mockTrinoSource) SourceType() string             { return "trino" }
func (m *mockTrinoSource) ToConfig() sources.SourceConfig { return nil }
func (m *mockTrinoSource) IsReadOnly() bool               { return false }
func (m *mockTrinoSource) UseClientAuthorization() bool   { return m.useClientAuth }
func (m *mockTrinoSource) GetAuthTokenHeaderName() string { return m.authHeaderName }

func (m *mockTrinoSource) RunSQL(ctx context.Context, stmt string, params []any) (any, error) {
	m.runSQLCalled = true
	m.lastStatement = stmt
	m.lastParams = params
	return m.returnValue, m.returnErr
}

func (m *mockTrinoSource) RunSQLAsUser(ctx context.Context, stmt string, params []any, user string) (any, error) {
	m.runSQLAsUserCalled = true
	m.lastStatement = stmt
	m.lastParams = params
	m.lastUser = user
	return m.returnValue, m.returnErr
}

func newToolWithSource(t *testing.T, sourceName string) tools.Tool {
	t.Helper()
	cfg := Config{
		ConfigBase: tools.ConfigBase{Name: "test-tool", Description: "test"},
		Type:       resourceType,
		Source:     sourceName,
	}
	tool, err := cfg.Initialize(context.Background())
	if err != nil {
		t.Fatalf("failed to initialize tool: %v", err)
	}
	return tool
}

func TestRequiresClientAuthorization(t *testing.T) {
	tests := []struct {
		name          string
		useClientAuth bool
		want          bool
	}{
		{name: "disabled", useClientAuth: false, want: false},
		{name: "enabled", useClientAuth: true, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := &mockTrinoSource{useClientAuth: tt.useClientAuth}
			tool := newToolWithSource(t, "src")

			got, err := tool.RequiresClientAuthorization(src)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("RequiresClientAuthorization() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetAuthTokenHeaderName(t *testing.T) {
	tests := []struct {
		name       string
		headerName string
		want       string
	}{
		{name: "default Authorization", headerName: "Authorization", want: "Authorization"},
		{name: "custom header", headerName: "X-Authenticated-User", want: "X-Authenticated-User"},
		{name: "another custom header", headerName: "X-Remote-User", want: "X-Remote-User"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := &mockTrinoSource{authHeaderName: tt.headerName}
			tool := newToolWithSource(t, "src")

			got, err := tool.GetAuthTokenHeaderName(src)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("GetAuthTokenHeaderName() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestInvokeRoutesToRunSQL(t *testing.T) {
	expected := []map[string]any{{"count": 42}}
	src := &mockTrinoSource{
		useClientAuth: false,
		returnValue:   expected,
	}
	tool := newToolWithSource(t, "src")
	params := parameters.ParamValues{{Name: "sql", Value: "SELECT count(*) FROM t"}}

	result, toolErr := tool.Invoke(context.Background(), src, params, "")
	if toolErr != nil {
		t.Fatalf("unexpected error: %v", toolErr)
	}
	if !src.runSQLCalled {
		t.Fatal("expected RunSQL to be called")
	}
	if src.runSQLAsUserCalled {
		t.Fatal("RunSQLAsUser should not be called when client auth is disabled")
	}
	if src.lastStatement != "SELECT count(*) FROM t" {
		t.Errorf("statement = %q, want %q", src.lastStatement, "SELECT count(*) FROM t")
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestInvokeRoutesToRunSQLAsUser(t *testing.T) {
	expected := []map[string]any{{"count": 42}}
	src := &mockTrinoSource{
		useClientAuth: true,
		returnValue:   expected,
	}
	tool := newToolWithSource(t, "src")
	params := parameters.ParamValues{{Name: "sql", Value: "SELECT count(*) FROM t"}}

	result, toolErr := tool.Invoke(context.Background(), src, params, tools.AccessToken("bob"))
	if toolErr != nil {
		t.Fatalf("unexpected error: %v", toolErr)
	}
	if !src.runSQLAsUserCalled {
		t.Fatal("expected RunSQLAsUser to be called")
	}
	if src.runSQLCalled {
		t.Fatal("RunSQL should not be called when client auth is enabled")
	}
	if src.lastUser != "bob" {
		t.Errorf("user = %q, want %q", src.lastUser, "bob")
	}
	if src.lastStatement != "SELECT count(*) FROM t" {
		t.Errorf("statement = %q, want %q", src.lastStatement, "SELECT count(*) FROM t")
	}
	if result == nil {
		t.Fatal("expected non-nil result")
	}
}

func TestInvokeRunSQLError(t *testing.T) {
	src := &mockTrinoSource{
		useClientAuth: false,
		returnErr:     context.DeadlineExceeded,
	}
	tool := newToolWithSource(t, "src")
	params := parameters.ParamValues{{Name: "sql", Value: "SELECT 1"}}

	_, toolErr := tool.Invoke(context.Background(), src, params, "")
	if toolErr == nil {
		t.Fatal("expected error from Invoke")
	}
}

func TestRequiresClientAuthorizationIncompatibleSource(t *testing.T) {
	tool := newToolWithSource(t, "missing-src")

	_, err := tool.RequiresClientAuthorization(nil)
	if err == nil {
		t.Fatal("expected error for incompatible source")
	}
}

func TestGetAuthTokenHeaderNameIncompatibleSource(t *testing.T) {
	tool := newToolWithSource(t, "missing-src")

	_, err := tool.GetAuthTokenHeaderName(nil)
	if err == nil {
		t.Fatal("expected error for incompatible source")
	}
}
