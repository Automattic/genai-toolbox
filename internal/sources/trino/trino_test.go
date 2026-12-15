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

package trino

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/googleapis/mcp-toolbox/internal/server"
	"github.com/googleapis/mcp-toolbox/internal/sources"
	"github.com/googleapis/mcp-toolbox/internal/testutils"
	"github.com/googleapis/mcp-toolbox/internal/util"
)

func TestBuildTrinoDSN(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		want    string
		wantErr bool
	}{
		{
			name: "basic configuration",
			cfg:  Config{Host: "localhost", Port: "8080", User: "testuser", Catalog: "hive", Schema: "default"},
			want: "http://testuser@localhost:8080?catalog=hive&schema=default",
		},
		{
			name: "with SSL cert path and cert",
			cfg:  Config{Host: "localhost", Port: "8443", User: "testuser", Catalog: "hive", Schema: "default", SSLEnabled: true, SSLCertPath: "/path/to/cert.pem", SSLCert: "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"},
			want: "https://testuser@localhost:8443?catalog=hive&schema=default&sslCert=-----BEGIN+CERTIFICATE-----%0A...%0A-----END+CERTIFICATE-----%0A&sslCertPath=%2Fpath%2Fto%2Fcert.pem",
		},
		{
			name: "with password",
			cfg:  Config{Host: "localhost", Port: "8080", User: "testuser", Password: "testpass", Catalog: "hive", Schema: "default"},
			want: "http://testuser:testpass@localhost:8080?catalog=hive&schema=default",
		},
		{
			name: "with SSL",
			cfg:  Config{Host: "localhost", Port: "8443", User: "testuser", Catalog: "hive", Schema: "default", SSLEnabled: true},
			want: "https://testuser@localhost:8443?catalog=hive&schema=default",
		},
		{
			name: "with access token",
			cfg:  Config{Host: "localhost", Port: "8080", User: "testuser", Catalog: "hive", Schema: "default", AccessToken: "jwt-token-here"},
			want: "http://testuser@localhost:8080?accessToken=jwt-token-here&catalog=hive&schema=default",
		},
		{
			name: "with kerberos",
			cfg:  Config{Host: "localhost", Port: "8080", User: "testuser", Catalog: "hive", Schema: "default", KerberosEnabled: true},
			want: "http://testuser@localhost:8080?KerberosEnabled=true&catalog=hive&schema=default",
		},
		{
			name: "with query timeout",
			cfg:  Config{Host: "localhost", Port: "8080", User: "testuser", Catalog: "hive", Schema: "default", QueryTimeout: "30m"},
			want: "http://testuser@localhost:8080?catalog=hive&queryTimeout=30m&schema=default",
		},
		{
			name: "with source",
			cfg:  Config{Host: "localhost", Port: "8080", User: "testuser", Catalog: "hive", Schema: "default", Source: "trino-mcp"},
			want: "http://testuser@localhost:8080?catalog=hive&schema=default&source=trino-mcp",
		},
		{
			name: "with client tags",
			cfg:  Config{Host: "localhost", Port: "8080", User: "testuser", Catalog: "hive", Schema: "default", ClientTags: "mcp,ai-assistant"},
			want: "http://testuser@localhost:8080?catalog=hive&clientTags=mcp%2Cai-assistant&schema=default",
		},
		{
			name: "anonymous access (empty user)",
			cfg:  Config{Host: "localhost", Port: "8080", Catalog: "hive", Schema: "default"},
			want: "http://localhost:8080?catalog=hive&schema=default",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildTrinoDSN(tt.cfg)
			if (err != nil) != tt.wantErr {
				t.Errorf("buildTrinoDSN() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("buildTrinoDSN() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestUseClientAuthorization(t *testing.T) {
	tests := []struct {
		name           string
		useClientAuth  string
		wantRequired   bool
		wantHeaderName string
	}{
		{name: "disabled when empty", useClientAuth: "", wantRequired: false, wantHeaderName: "Authorization"},
		{name: "disabled when false", useClientAuth: "false", wantRequired: false, wantHeaderName: "Authorization"},
		{name: "disabled when False", useClientAuth: "False", wantRequired: false, wantHeaderName: "Authorization"},
		{name: "disabled when FALSE", useClientAuth: "FALSE", wantRequired: false, wantHeaderName: "Authorization"},
		{name: "enabled with true uses default header", useClientAuth: "true", wantRequired: true, wantHeaderName: "X-Authenticated-User"},
		{name: "enabled with True uses default header", useClientAuth: "True", wantRequired: true, wantHeaderName: "X-Authenticated-User"},
		{name: "enabled with custom header", useClientAuth: "X-Authenticated-User", wantRequired: true, wantHeaderName: "X-Authenticated-User"},
		{name: "enabled with another header", useClientAuth: "X-Remote-User", wantRequired: true, wantHeaderName: "X-Remote-User"},
		{name: "trims whitespace from custom header", useClientAuth: "  X-Remote-User  ", wantRequired: true, wantHeaderName: "X-Remote-User"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Source{Config: Config{UseClientAuth: tt.useClientAuth}}
			if got := s.UseClientAuthorization(); got != tt.wantRequired {
				t.Errorf("UseClientAuthorization() = %v, want %v", got, tt.wantRequired)
			}
			if got := s.GetAuthTokenHeaderName(); got != tt.wantHeaderName {
				t.Errorf("GetAuthTokenHeaderName() = %q, want %q", got, tt.wantHeaderName)
			}
		})
	}
}

func TestResolveClientTags(t *testing.T) {
	tests := []struct {
		name        string
		clientTags  string
		headerValue string
		want        string
	}{
		{name: "static only", clientTags: "mcp", want: "mcp"},
		{name: "header only", headerValue: "claude-code", want: "claude-code"},
		{name: "merged", clientTags: "mcp", headerValue: "claude-code", want: "mcp,claude-code"},
		{name: "empty header value uses static", clientTags: "mcp", headerValue: "", want: "mcp"},
		{name: "no config no header returns empty", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Source{Config: Config{ClientTags: tt.clientTags}}
			ctx := util.WithClientTags(context.Background(), tt.headerValue)
			if got := s.resolveClientTags(ctx); got != tt.want {
				t.Errorf("resolveClientTags() = %q, want %q", got, tt.want)
			}
		})
	}
}

func Test_checkReadOnly(t *testing.T) {
	tests := []struct {
		name      string
		readOnly  bool
		statement string
		wantErr   bool
	}{
		// Read-only mode disabled: everything passes
		{name: "disabled allows INSERT", readOnly: false, statement: "INSERT INTO t VALUES (1)", wantErr: false},

		// Read-only mode enabled: allowed statements
		{name: "allows SELECT", readOnly: true, statement: "SELECT * FROM t", wantErr: false},
		{name: "allows select lowercase", readOnly: true, statement: "select * from t", wantErr: false},
		{name: "allows WITH (CTE)", readOnly: true, statement: "WITH cte AS (SELECT 1) SELECT * FROM cte", wantErr: false},
		{name: "allows SHOW", readOnly: true, statement: "SHOW CATALOGS", wantErr: false},
		{name: "allows DESCRIBE", readOnly: true, statement: "DESCRIBE my_table", wantErr: false},
		{name: "allows EXPLAIN", readOnly: true, statement: "EXPLAIN SELECT 1", wantErr: false},
		{name: "allows VALUES", readOnly: true, statement: "VALUES 1, 2, 3", wantErr: false},

		// EXPLAIN ANALYZE executes the inner statement and must be blocked
		{name: "blocks EXPLAIN ANALYZE SELECT", readOnly: true, statement: "EXPLAIN ANALYZE SELECT 1", wantErr: true},
		{name: "blocks EXPLAIN ANALYZE INSERT", readOnly: true, statement: "EXPLAIN ANALYZE INSERT INTO t VALUES (1)", wantErr: true},
		{name: "blocks EXPLAIN ANALYZE lowercase", readOnly: true, statement: "explain analyze select 1", wantErr: true},
		{name: "blocks EXPLAIN ANALYZE extra whitespace", readOnly: true, statement: "EXPLAIN   ANALYZE SELECT 1", wantErr: true},
		{name: "allows EXPLAIN ANALYZE inside identifier", readOnly: true, statement: "SELECT explain_analyze FROM t", wantErr: false},
		{name: "allows leading whitespace", readOnly: true, statement: "  SELECT 1", wantErr: false},

		// Read-only mode enabled: blocked statements
		{name: "blocks INSERT", readOnly: true, statement: "INSERT INTO t VALUES (1)", wantErr: true},
		{name: "blocks UPDATE", readOnly: true, statement: "UPDATE t SET x = 1", wantErr: true},
		{name: "blocks DELETE", readOnly: true, statement: "DELETE FROM t", wantErr: true},
		{name: "blocks MERGE", readOnly: true, statement: "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN UPDATE SET t.x = s.x", wantErr: true},
		{name: "blocks CREATE", readOnly: true, statement: "CREATE TABLE t (id INT)", wantErr: true},
		{name: "blocks ALTER", readOnly: true, statement: "ALTER TABLE t ADD COLUMN x INT", wantErr: true},
		{name: "blocks DROP", readOnly: true, statement: "DROP TABLE t", wantErr: true},
		{name: "blocks TRUNCATE", readOnly: true, statement: "TRUNCATE TABLE t", wantErr: true},
		{name: "blocks GRANT", readOnly: true, statement: "GRANT SELECT ON t TO user1", wantErr: true},
		{name: "blocks REVOKE", readOnly: true, statement: "REVOKE SELECT ON t FROM user1", wantErr: true},
		{name: "blocks SET", readOnly: true, statement: "SET SESSION query_max_run_time = '10m'", wantErr: true},
		{name: "blocks CALL", readOnly: true, statement: "CALL system.runtime.kill_query('abc')", wantErr: true},
		{name: "blocks USE", readOnly: true, statement: "USE hive.default", wantErr: true},
		{name: "blocks RENAME", readOnly: true, statement: "RENAME TABLE t TO t2", wantErr: true},

		// Comment-based bypass attempts
		{name: "blocks line comment hiding DELETE", readOnly: true, statement: "-- SELECT\nDELETE FROM t", wantErr: true},
		// Trino ends a line comment at a carriage return too, so what follows it runs
		{name: "blocks DELETE after a comment ended by a carriage return", readOnly: true, statement: "-- SELECT\rDELETE FROM t", wantErr: true},
		{name: "blocks EXPLAIN ANALYZE split by a comment ended by a carriage return", readOnly: true, statement: "EXPLAIN -- plan only\rANALYZE DELETE FROM t", wantErr: true},
		{name: "blocks semicolon after a comment ended by a carriage return", readOnly: true, statement: "SELECT 1 -- done\r; DELETE FROM t", wantErr: true},
		{name: "allows SELECT continued after a comment ended by a carriage return", readOnly: true, statement: "SELECT 1 -- one\rFROM t", wantErr: false},
		{name: "blocks block comment hiding DELETE", readOnly: true, statement: "/* SELECT */ DELETE FROM t", wantErr: true},
		{name: "allows SELECT with trailing comment", readOnly: true, statement: "SELECT 1 -- comment", wantErr: false},
		{name: "allows SELECT with block comment", readOnly: true, statement: "SELECT /* comment */ * FROM t", wantErr: false},

		// Multi-statement bypass attempts
		{name: "blocks semicolon multi-statement", readOnly: true, statement: "SELECT 1; DROP TABLE t", wantErr: true},
		{name: "blocks semicolon at end with mutation", readOnly: true, statement: "SELECT 1; DELETE FROM t;", wantErr: true},
		{name: "allows semicolon inside single-quoted literal", readOnly: true, statement: "SELECT * FROM t WHERE x = 'a;b'", wantErr: false},
		{name: "allows semicolon inside double-quoted identifier", readOnly: true, statement: `SELECT * FROM t WHERE "col;name" = 1`, wantErr: false},
		{name: "blocks semicolon outside quotes", readOnly: true, statement: "SELECT 'ok'; DROP TABLE t", wantErr: true},

		// Combined comment + semicolon
		{name: "blocks comment then semicolon", readOnly: true, statement: "-- safe\nSELECT 1; DROP TABLE t", wantErr: true},

		// String-literal-aware comment stripping (issue: -- inside quotes must not be treated as comment)
		{name: "blocks -- inside single quotes followed by semicolon", readOnly: true, statement: "SELECT '--'; DELETE FROM t", wantErr: true},
		{name: "blocks /* inside single quotes followed by semicolon", readOnly: true, statement: "SELECT '/*'; DELETE FROM t", wantErr: true},
		{name: "allows -- inside single-quoted string without semicolon", readOnly: true, statement: "SELECT '--' FROM t", wantErr: false},
		{name: "allows /* inside single-quoted string without semicolon", readOnly: true, statement: "SELECT '/* not a comment */' FROM t", wantErr: false},
		{name: "blocks block comment hiding mutation outside quotes", readOnly: true, statement: "SELECT 'ok' /* legit */ ; DELETE FROM t", wantErr: true},
		{name: "handles escaped single quotes", readOnly: true, statement: "SELECT 'it''s fine' FROM t", wantErr: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkReadOnly(tt.readOnly, tt.statement)
			if (err != nil) != tt.wantErr {
				t.Errorf("checkReadOnly(%v, %q) error = %v, wantErr %v", tt.readOnly, tt.statement, err, tt.wantErr)
			}
		})
	}
}

func TestNormalizeSQL(t *testing.T) {
	tests := []struct {
		name             string
		in               string
		wantSQL          string
		wantHasSemicolon bool
	}{
		{name: "no comments", in: "SELECT * FROM t", wantSQL: "SELECT * FROM t"},
		{name: "line comment", in: "SELECT 1 -- comment", wantSQL: "SELECT 1"},
		{name: "line comment before statement", in: "-- comment\nSELECT 1", wantSQL: "SELECT 1"},
		{name: "line comment ends at carriage return", in: "SELECT 1 -- comment\rFROM t", wantSQL: "SELECT 1 FROM t"},
		{name: "line comment ends at CRLF", in: "-- comment\r\nSELECT 1", wantSQL: "SELECT 1"},
		{name: "block comment", in: "SELECT /* inline */ 1", wantSQL: "SELECT 1"},
		{name: "block comment before statement", in: "/* header */ SELECT 1", wantSQL: "SELECT 1"},
		{name: "multiline block comment", in: "/* line1\nline2 */ SELECT 1", wantSQL: "SELECT 1"},
		{name: "multiple comments", in: "-- first\n/* second */ SELECT -- third\n1", wantSQL: "SELECT 1"},
		{name: "collapses whitespace", in: "  SELECT  *  FROM  t  ", wantSQL: "SELECT * FROM t"},
		{name: "preserves -- inside single quotes", in: "SELECT '--' FROM t", wantSQL: "SELECT '--' FROM t"},
		{name: "preserves /* inside single quotes", in: "SELECT '/* x */' FROM t", wantSQL: "SELECT '/* x */' FROM t"},
		{name: "preserves -- inside double quotes", in: `SELECT "--" FROM t`, wantSQL: `SELECT "--" FROM t`},
		{name: "handles escaped single quotes", in: "SELECT 'it''s' FROM t", wantSQL: "SELECT 'it''s' FROM t"},
		// semicolon detection
		{name: "no semicolon", in: "SELECT 1", wantHasSemicolon: false, wantSQL: "SELECT 1"},
		{name: "bare semicolon", in: "SELECT 1; DROP TABLE t", wantHasSemicolon: true, wantSQL: "SELECT 1; DROP TABLE t"},
		{name: "semicolon in single quotes", in: "SELECT 'a;b'", wantHasSemicolon: false, wantSQL: "SELECT 'a;b'"},
		{name: "semicolon in double quotes", in: `SELECT "a;b"`, wantHasSemicolon: false, wantSQL: `SELECT "a;b"`},
		{name: "semicolon outside after quote", in: "SELECT 'ok'; DROP TABLE t", wantHasSemicolon: true, wantSQL: "SELECT 'ok'; DROP TABLE t"},
		{name: "trailing semicolon", in: "SELECT 1;", wantHasSemicolon: true, wantSQL: "SELECT 1;"},
		{name: "semicolon in comment", in: "SELECT 1 -- ; comment", wantHasSemicolon: false, wantSQL: "SELECT 1"},
		// unterminated constructs
		{name: "unterminated block comment", in: "SELECT 1 /* oops", wantSQL: "SELECT 1"},
		{name: "unterminated single quote", in: "SELECT 'abc", wantSQL: "SELECT 'abc"},
		{name: "unterminated double quote", in: `SELECT "abc`, wantSQL: `SELECT "abc`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeSQL(tt.in)
			if got.normalized != tt.wantSQL {
				t.Errorf("normalizeSQL(%q).sql = %q, want %q", tt.in, got.normalized, tt.wantSQL)
			}
			if got.hasSemicolon != tt.wantHasSemicolon {
				t.Errorf("normalizeSQL(%q).hasSemicolon = %v, want %v", tt.in, got.hasSemicolon, tt.wantHasSemicolon)
			}
		})
	}
}

func TestPrepareImpersonatedParams(t *testing.T) {
	tests := []struct {
		name     string
		params   []any
		user     string
		wantUser string // expected value in the named arg
		wantErr  bool
	}{
		// Valid users
		{name: "valid user appends named arg", user: "alice", wantUser: "alice"},
		{name: "trims whitespace", user: "  alice  ", wantUser: "alice"},
		{name: "user with dots and dashes", user: "alice.bob-test", wantUser: "alice.bob-test"},
		{name: "user with underscores", user: "svc_account", wantUser: "svc_account"},
		{name: "preserves existing params", user: "alice", params: []any{42}, wantUser: "alice"},
		{name: "exactly 64 chars (max allowed)", user: "abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", wantUser: "abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},

		// Invalid users — empty
		{name: "empty string", user: "", wantErr: true},
		{name: "whitespace only", user: "   ", wantErr: true},

		// Invalid users — pattern mismatch
		{name: "too short", user: "ab", wantErr: true},
		{name: "starts with digit", user: "1alice", wantErr: true},
		{name: "rejects uppercase", user: "Alice", wantErr: true},
		{name: "contains space", user: "alice bob", wantErr: true},
		{name: "contains slash", user: "alice/bob", wantErr: true},
		{name: "65 chars exceeds max", user: "abbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := prepareImpersonatedParams(tt.params, tt.user)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			// The last element must be the sql.Named arg
			last := got[len(got)-1]
			named, ok := last.(sql.NamedArg)
			if !ok {
				t.Fatalf("last param is %T, want sql.NamedArg", last)
			}
			if named.Name != trinoUserHeader {
				t.Errorf("named arg name = %q, want %q", named.Name, trinoUserHeader)
			}
			if named.Value != tt.wantUser {
				t.Errorf("named arg value = %q, want %q", named.Value, tt.wantUser)
			}

			// Original params should be preserved before the named arg
			for i, p := range tt.params {
				if got[i] != p {
					t.Errorf("params[%d] = %v, want %v", i, got[i], p)
				}
			}

			// Result must be a fresh slice (no aliasing)
			if len(tt.params) > 0 && &got[0] == &tt.params[0] {
				t.Error("returned slice aliases input params backing array")
			}
		})
	}
}

// TestTrinoDriverSendsImpersonationHeader verifies that the trino-go-client
// actually sends X-Trino-User as an HTTP header when sql.Named("X-Trino-User", ...)
// is passed as a query arg. This is a regression guard for client library upgrades.
func TestTrinoDriverSendsImpersonationHeader(t *testing.T) {
	var mu sync.Mutex
	var capturedUser string

	// Minimal fake Trino server that captures X-Trino-User and returns an empty result set.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if v := r.Header.Get("X-Trino-User"); v != "" {
			capturedUser = v
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "test_query_1",
			"infoUri": "http://localhost/query/test_query_1",
			"stats": map[string]any{
				"state":              "FINISHED",
				"progressPercentage": 100.0,
			},
			"columns": []map[string]any{
				{"name": "dummy", "type": "integer"},
			},
		})
	}))
	t.Cleanup(ts.Close)

	db, err := sql.Open("trino", ts.URL+"?catalog=test&schema=default")
	if err != nil {
		t.Fatalf("failed to open trino connection: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	rows, err := db.Query("SELECT 1", sql.Named("X-Trino-User", "impersonated_user"))
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	rows.Close()

	mu.Lock()
	defer mu.Unlock()
	if capturedUser != "impersonated_user" {
		t.Errorf("X-Trino-User header = %q, want %q", capturedUser, "impersonated_user")
	}
}

func TestResolveExtraCredential(t *testing.T) {
	tests := []struct {
		name        string
		headerValue string
		want        string
	}{
		{name: "header value", headerValue: "ai-tool=ai-opers", want: "ai-tool=ai-opers"},
		{name: "trims whitespace", headerValue: "  ai-tool=ai-opers  ", want: "ai-tool=ai-opers"},
		{name: "no header returns empty", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := util.WithExtraCredential(context.Background(), tt.headerValue)
			if got := resolveExtraCredential(ctx); got != tt.want {
				t.Errorf("resolveExtraCredential() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAppendExtraCredential(t *testing.T) {
	t.Run("empty credential leaves params unchanged", func(t *testing.T) {
		params := []any{42}
		got := appendExtraCredential(params, "")
		if len(got) != 1 || got[0] != 42 {
			t.Errorf("appendExtraCredential() = %v, want [42]", got)
		}
	})

	t.Run("non-empty credential appends named arg", func(t *testing.T) {
		params := []any{42}
		got := appendExtraCredential(params, "ai-tool=ai-opers")

		last := got[len(got)-1]
		named, ok := last.(sql.NamedArg)
		if !ok {
			t.Fatalf("last param is %T, want sql.NamedArg", last)
		}
		if named.Name != trinoExtraCredentialHeader {
			t.Errorf("named arg name = %q, want %q", named.Name, trinoExtraCredentialHeader)
		}
		if named.Value != "ai-tool=ai-opers" {
			t.Errorf("named arg value = %q, want %q", named.Value, "ai-tool=ai-opers")
		}
		if got[0] != 42 {
			t.Errorf("params[0] = %v, want 42", got[0])
		}
		// Result must be a fresh slice (no aliasing).
		if &got[0] == &params[0] {
			t.Error("returned slice aliases input params backing array")
		}
	})
}

// TestTrinoDriverSendsExtraCredentialHeader verifies that the trino-go-client
// actually sends X-Trino-Extra-Credential as an HTTP header when
// sql.Named("X-Trino-Extra-Credential", ...) is passed as a query arg. This is
// a regression guard for client library upgrades.
func TestTrinoDriverSendsExtraCredentialHeader(t *testing.T) {
	var mu sync.Mutex
	var capturedCred string

	// Minimal fake Trino server that captures X-Trino-Extra-Credential and returns an empty result set.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if v := r.Header.Get("X-Trino-Extra-Credential"); v != "" {
			capturedCred = v
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "test_query_1",
			"infoUri": "http://localhost/query/test_query_1",
			"stats": map[string]any{
				"state":              "FINISHED",
				"progressPercentage": 100.0,
			},
			"columns": []map[string]any{
				{"name": "dummy", "type": "integer"},
			},
		})
	}))
	t.Cleanup(ts.Close)

	db, err := sql.Open("trino", ts.URL+"?catalog=test&schema=default")
	if err != nil {
		t.Fatalf("failed to open trino connection: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	rows, err := db.Query("SELECT 1", sql.Named("X-Trino-Extra-Credential", "ai-tool=ai-opers"))
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	rows.Close()

	mu.Lock()
	defer mu.Unlock()
	if capturedCred != "ai-tool=ai-opers" {
		t.Errorf("X-Trino-Extra-Credential header = %q, want %q", capturedCred, "ai-tool=ai-opers")
	}
}

func TestParseFromYamlTrino(t *testing.T) {
	tcs := []struct {
		desc string
		in   string
		want server.SourceConfigs
	}{
		{
			desc: "basic example",
			in: `
			kind: source
			name: my-trino-instance
			type: trino
			host: localhost
			port: "8080"
			user: testuser
			catalog: hive
			schema: default
			`,
			want: map[string]sources.SourceConfig{
				"my-trino-instance": Config{
					Name:    "my-trino-instance",
					Type:    SourceType,
					Host:    "localhost",
					Port:    "8080",
					User:    "testuser",
					Catalog: "hive",
					Schema:  "default",
				},
			},
		},
		{
			desc: "example with result limits",
			in: `
			kind: source
			name: my-trino-instance
			type: trino
			host: localhost
			port: "8080"
			catalog: hive
			schema: default
			defaultRowLimit: 1000
			maxRowLimit: 10000
			`,
			want: map[string]sources.SourceConfig{
				"my-trino-instance": Config{
					Name:            "my-trino-instance",
					Type:            SourceType,
					Host:            "localhost",
					Port:            "8080",
					Catalog:         "hive",
					Schema:          "default",
					DefaultRowLimit: 1000,
					MaxRowLimit:     10000,
				},
			},
		},
		{
			desc: "example with optional fields",
			in: `
			kind: source
			name: my-trino-instance
			type: trino
			host: localhost
			port: "8443"
			user: testuser
			password: testpass
			catalog: hive
			schema: default
			queryTimeout: "30m"
			accessToken: "jwt-token-here"
			kerberosEnabled: true
			sslEnabled: true
			`,
			want: map[string]sources.SourceConfig{
				"my-trino-instance": Config{
					Name:            "my-trino-instance",
					Type:            SourceType,
					Host:            "localhost",
					Port:            "8443",
					User:            "testuser",
					Password:        "testpass",
					Catalog:         "hive",
					Schema:          "default",
					QueryTimeout:    "30m",
					AccessToken:     "jwt-token-here",
					KerberosEnabled: true,
					SSLEnabled:      true,
				},
			},
		},
		{
			desc: "example with trino-specific options",
			in: `
			kind: source
			name: my-trino-options
			type: trino
			host: localhost
			port: "8080"
			user: testuser
			catalog: hive
			schema: default
			source: trino-mcp
			clientTags: mcp,ai-assistant
			readOnlyMode: true
			useClientAuth: X-Authenticated-User
			`,
			want: map[string]sources.SourceConfig{
				"my-trino-options": Config{
					Name:          "my-trino-options",
					Type:          SourceType,
					Host:          "localhost",
					Port:          "8080",
					User:          "testuser",
					Catalog:       "hive",
					Schema:        "default",
					Source:        "trino-mcp",
					ClientTags:    "mcp,ai-assistant",
					ReadOnlyMode:  true,
					UseClientAuth: "X-Authenticated-User",
				},
			},
		},
		{
			desc: "anonymous access without user",
			in: `
			kind: source
			name: my-trino-anonymous
			type: trino
			host: localhost
			port: "8080"
			catalog: hive
			schema: default
			`,
			want: map[string]sources.SourceConfig{
				"my-trino-anonymous": Config{
					Name:    "my-trino-anonymous",
					Type:    SourceType,
					Host:    "localhost",
					Port:    "8080",
					Catalog: "hive",
					Schema:  "default",
				},
			},
		},
		{
			desc: "example with SSL cert path and cert",
			in: `
			kind: source
			name: my-trino-ssl-cert
			type: trino
			host: localhost
			port: "8443"
			user: testuser
			catalog: hive
			schema: default
			sslEnabled: true
			sslCertPath: /path/to/cert.pem
			sslCert: |-
						-----BEGIN CERTIFICATE-----
						...
						-----END CERTIFICATE-----
			disableSslVerification: true
			`,
			want: map[string]sources.SourceConfig{
				"my-trino-ssl-cert": Config{
					Name:                   "my-trino-ssl-cert",
					Type:                   SourceType,
					Host:                   "localhost",
					Port:                   "8443",
					User:                   "testuser",
					Catalog:                "hive",
					Schema:                 "default",
					SSLEnabled:             true,
					SSLCertPath:            "/path/to/cert.pem",
					SSLCert:                "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
					DisableSslVerification: true,
				},
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			got, _, _, _, _, _, _, _, err := server.UnmarshalPrimitiveConfig(context.Background(), testutils.FormatYaml(tc.in))
			if err != nil {
				t.Fatalf("unable to unmarshal: %s", err)
			}
			if !cmp.Equal(tc.want, got) {
				t.Fatalf("incorrect parse: want %v, got %v", tc.want, got)
			}
		})
	}
}

func TestResultLimitsFor(t *testing.T) {
	tcs := []struct {
		desc      string
		cfg       Config
		statement string
		want      resultLimits
	}{
		{
			desc:      "no limits configured",
			cfg:       Config{},
			statement: "SELECT * FROM t",
			want:      resultLimits{},
		},
		{
			desc:      "query without LIMIT gets the default",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t",
			want:      resultLimits{maxRows: 1000, defaultApplied: true, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "query with LIMIT gets the maximum",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t LIMIT 5000",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "lowercase limit followed by a comment",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "select * from t limit 50 -- first rows",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "FETCH FIRST counts as a limit",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t ORDER BY a FETCH FIRST 20 ROWS ONLY",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "LIMIT only in a subquery does not count",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM (SELECT * FROM t LIMIT 10) a CROSS JOIN b",
			want:      resultLimits{maxRows: 1000, defaultApplied: true, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "LIMIT inside a string literal does not count",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t WHERE note = 'LIMIT 10'",
			want:      resultLimits{maxRows: 1000, defaultApplied: true, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "WITH query without LIMIT gets the default",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "WITH a AS (SELECT 1) SELECT * FROM a",
			want:      resultLimits{maxRows: 1000, defaultApplied: true, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "SHOW cannot take a LIMIT so it gets the maximum",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SHOW TABLES FROM s",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000},
		},
		{
			desc:      "LIMIT with a bound parameter counts as a limit",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t WHERE a = ? LIMIT ?",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "FETCH FIRST with a bound parameter counts as a limit",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t ORDER BY a FETCH FIRST ? ROWS ONLY",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "LIMIT followed by a statement terminator counts as a limit",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t LIMIT 5000 ;",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "terminated query without LIMIT gets the default",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t;",
			want:      resultLimits{maxRows: 1000, defaultApplied: true, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "LIMIT ALL does not bound the result",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t LIMIT ALL",
			want:      resultLimits{maxRows: 1000, defaultApplied: true, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "EXPLAIN cannot take a LIMIT so it gets the maximum",
			cfg:       Config{DefaultRowLimit: 1000, MaxRowLimit: 10000},
			statement: "EXPLAIN SELECT * FROM t",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000},
		},
		{
			desc:      "maximum without a default",
			cfg:       Config{MaxRowLimit: 10000},
			statement: "SELECT * FROM t",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000, acceptsLimit: true},
		},
		{
			desc:      "default without a maximum",
			cfg:       Config{DefaultRowLimit: 1000},
			statement: "SELECT * FROM t",
			want:      resultLimits{maxRows: 1000, defaultApplied: true, acceptsLimit: true},
		},
		{
			desc:      "default above the maximum is ignored",
			cfg:       Config{DefaultRowLimit: 20000, MaxRowLimit: 10000},
			statement: "SELECT * FROM t",
			want:      resultLimits{maxRows: 10000, hardMaxRows: 10000, acceptsLimit: true},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.desc, func(t *testing.T) {
			s := &Source{Config: tc.cfg}
			got := s.resultLimitsFor(tc.statement)
			if got != tc.want {
				t.Errorf("resultLimitsFor(%q) = %+v, want %+v", tc.statement, got, tc.want)
			}
		})
	}
}

// fakeTrinoPages serves a result set of pages*rowsPerPage single-column rows,
// one page per request, and counts the requests served and the cancel (DELETE)
// requests it receives.
func fakeTrinoPages(t *testing.T, pages, rowsPerPage int, value string) (*sql.DB, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var served, cancelled atomic.Int32
	var ts *httptest.Server
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			cancelled.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// Like Trino, the response to the initial POST and the final response
		// carry no rows; the data pages come in between.
		request := int(served.Add(1)) - 1
		body := map[string]any{
			"id":      "test_query_1",
			"infoUri": "http://localhost/query/test_query_1",
			"stats":   map[string]any{"state": "RUNNING"},
			"columns": []map[string]any{{
				"name": "v", "type": "varchar",
				"typeSignature": map[string]any{"rawType": "varchar", "arguments": []any{}},
			}},
		}
		if request >= 1 && request <= pages {
			data := make([][]any, rowsPerPage)
			for i := range data {
				data[i] = []any{value}
			}
			body["data"] = data
		}
		if request <= pages {
			body["nextUri"] = fmt.Sprintf("%s/v1/statement/executing/test_query_1/x/%d", ts.URL, request+1)
		} else {
			body["stats"] = map[string]any{"state": "FINISHED"}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(ts.Close)

	db, err := sql.Open("trino", ts.URL+"?catalog=test&schema=default")
	if err != nil {
		t.Fatalf("failed to open trino connection: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db, &served, &cancelled
}

func TestExecuteQueryResultLimits(t *testing.T) {
	const pages, rowsPerPage = 50, 10

	t.Run("no limits returns every row", func(t *testing.T) {
		db, _, _ := fakeTrinoPages(t, pages, rowsPerPage, "x")
		got, err := executeQuery(context.Background(), db, "SELECT v FROM t", nil, resultLimits{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if n := len(got.([]any)); n != pages*rowsPerPage {
			t.Errorf("got %d rows, want %d", n, pages*rowsPerPage)
		}
	})

	t.Run("result at the row limit is returned", func(t *testing.T) {
		db, _, _ := fakeTrinoPages(t, 2, rowsPerPage, "x")
		got, err := executeQuery(context.Background(), db, "SELECT v FROM t", nil, resultLimits{maxRows: 2 * rowsPerPage})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if n := len(got.([]any)); n != 2*rowsPerPage {
			t.Errorf("got %d rows, want %d", n, 2*rowsPerPage)
		}
	})

	t.Run("row limit stops reading and cancels the query", func(t *testing.T) {
		db, served, cancelled := fakeTrinoPages(t, pages, rowsPerPage, "x")
		limits := resultLimits{maxRows: 25, hardMaxRows: 25, acceptsLimit: true}
		got, err := executeQuery(context.Background(), db, "SELECT v FROM t LIMIT 1000", nil, limits)
		if err == nil {
			t.Fatalf("expected an error, got %d rows", len(got.([]any)))
		}
		if !strings.Contains(err.Error(), "exceeds the maximum of 25 rows") {
			t.Errorf("unexpected error: %v", err)
		}
		if n := served.Load(); n >= pages {
			t.Errorf("read %d of %d pages, expected reading to stop early", n, pages)
		}
		if cancelled.Load() == 0 {
			t.Errorf("expected the query to be cancelled on the server")
		}
	})

	t.Run("default row limit asks for a LIMIT clause", func(t *testing.T) {
		db, _, _ := fakeTrinoPages(t, pages, rowsPerPage, "x")
		limits := resultLimits{maxRows: 25, defaultApplied: true, hardMaxRows: 100, acceptsLimit: true}
		_, err := executeQuery(context.Background(), db, "SELECT v FROM t", nil, limits)
		if err == nil {
			t.Fatal("expected an error")
		}
		for _, want := range []string{"no LIMIT clause", "exceeds 25 rows", "up to 100 rows"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		}
	})

	t.Run("statement that cannot take a LIMIT is not told to lower it", func(t *testing.T) {
		db, _, _ := fakeTrinoPages(t, pages, rowsPerPage, "x")
		limits := resultLimits{maxRows: 25, hardMaxRows: 25}
		_, err := executeQuery(context.Background(), db, "SHOW TABLES FROM s", nil, limits)
		if err == nil {
			t.Fatal("expected an error")
		}
		for _, want := range []string{"exceeds the maximum of 25 rows", "cannot take a LIMIT clause"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not contain %q", err, want)
			}
		}
		if strings.Contains(err.Error(), "lower the LIMIT") {
			t.Errorf("error %q suggests lowering a LIMIT the statement cannot have", err)
		}
	})
}
