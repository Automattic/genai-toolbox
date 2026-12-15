---
title: "Trino Source"
linkTitle: "Source"
type: docs
weight: 1
description: >
  Trino is a distributed SQL query engine for big data analytics.
no_list: true
---

## About

[Trino][trino-docs] is a distributed SQL query engine designed for fast analytic
queries against data of any size. It allows you to query data where it lives,
including Hive, Cassandra, relational databases or even proprietary data stores.

[trino-docs]: https://trino.io/docs/



## Available Tools

{{< list-tools >}}

## Requirements

### Trino Cluster

You need access to a running Trino cluster with appropriate user permissions for
the catalogs and schemas you want to query.

## Example

```yaml
kind: source
name: my-trino-source
type: trino
host: trino.example.com
port: "8080"
user: ${TRINO_USER}  # Optional for anonymous access
password: ${TRINO_PASSWORD}  # Optional; required for service-account auth in impersonation setups
catalog: hive
schema: default
readOnlyMode: true
useClientAuth: X-Authenticated-User
```

{{< notice tip >}}
Use environment variable replacement with the format ${ENV_NAME}
instead of hardcoding your secrets into the configuration file.
{{< /notice >}}

## Reference

| **field**              | **type** | **required** | **description**                                                              |
| ---------------------- | :------: | :----------: | ---------------------------------------------------------------------------- |
| type                   |  string  |     true     | Must be "trino".                                                             |
| host                   |  string  |     true     | Trino coordinator hostname (e.g. "trino.example.com")                        |
| port                   |  string  |     true     | Trino coordinator port (e.g. "8080", "8443")                                 |
| user                   |  string  |    false     | Username for Trino authentication. In impersonation setups, this should be the service account principal (e.g. "mcp_service"). Optional for anonymous access. |
| password               |  string  |    false     | Password for basic authentication. Typically required with `user` in service-account impersonation setups. |
| catalog                |  string  |     true     | Default catalog to use for queries (e.g. "hive")                             |
| schema                 |  string  |     true     | Default schema to use for queries (e.g. "default")                           |
| queryTimeout           |  string  |    false     | Query timeout duration (e.g. "30m", "1h")                                    |
| accessToken            |  string  |    false     | JWT access token for authentication                                          |
| kerberosEnabled        | boolean  |    false     | Enable Kerberos authentication (default: false)                              |
| sslEnabled             | boolean  |    false     | Enable SSL/TLS (default: false)                                              |
| disableSslVerification | boolean  |    false     | Skip SSL/TLS certificate verification (default: false)                       |
| sslCertPath            |  string  |    false     | Path to a custom SSL/TLS certificate file                                    |
| sslCert                |  string  |    false     | Custom SSL/TLS certificate content                                           |
| source                 |  string  |    false     | Trino source name for query attribution (maps to `X-Trino-Source` header)    |
| clientTags             |  string  |    false     | Static client tags (comma-separated) attached to every query via `X-Trino-Client-Tags`. Merged with the per-request `X-Trino-Client-Tags` header. See [Client tag forwarding](#client-tag-forwarding). |
| readOnlyMode           | boolean  |    false     | Block DML/DDL statements, allowing only SELECT, WITH, SHOW, DESCRIBE, EXPLAIN, and VALUES (default: false). See [Read-only mode](#read-only-mode). |
| useClientAuth          |  string  |    false     | HTTP header name to read the per-user identity from (e.g. "X-Authenticated-User"). When set, Toolbox sets the Trino session user via `X-Trino-User` per query. When empty or "false", per-user mode is disabled and static source auth is used. See [Per-user identity propagation](#per-user-identity-propagation). |
| defaultRowLimit        | integer  |    false     | Most rows a `SELECT`, `WITH` or `VALUES` query without a top-level `LIMIT` clause can return (default: 0, not enforced). See [Result limits](#result-limits). |
| maxRowLimit            | integer  |    false     | Most rows any statement can return (default: 0, not enforced). See [Result limits](#result-limits). |

### Read-only mode

When `readOnlyMode: true`, Toolbox enforces a client-side allowlist before
forwarding any SQL to Trino:

1. **Comment stripping** — `--` line comments and `/* */` block comments are
   removed before analysis (string literals are preserved, so `SELECT '--'` is
   not treated as a comment).
2. **Multi-statement rejection** — semicolons outside string literals are
   rejected, blocking `SELECT 1; DROP TABLE t` style attacks.
3. **Prefix allowlist** — after normalization, only statements starting with
   `SELECT`, `WITH`, `SHOW`, `DESCRIBE`, `EXPLAIN`, or `VALUES` are allowed.

This is a best-effort client-side guard. For defense in depth, configure
Trino-side role-based access control to restrict the user to read-only catalogs.

### Result limits

Toolbox reads a whole result set into memory before it answers, so an
unbounded query can use a large amount of memory. Two optional fields bound
the number of rows in a result:

- `maxRowLimit` applies to every statement.
- `defaultRowLimit` applies to `SELECT`, `WITH` and `VALUES` queries that do
  not end with a `LIMIT` or `FETCH FIRST` clause. The row count can be a number
  or a `?` parameter. A `LIMIT` inside a subquery and `LIMIT ALL` do not count.
  A caller that needs more rows adds an explicit `LIMIT`, up to
  `maxRowLimit`. It is ignored when it is not lower than `maxRowLimit`.

When a result exceeds a limit, Toolbox stops reading, cancels the query on
Trino and returns an error that says which limit was exceeded. It does not
return a partial result, so a truncated result is never mistaken for a
complete one. A result with exactly `maxRowLimit` rows is returned.

### Per-user identity propagation

When `useClientAuth` is set, each MCP/REST request must carry the user identity
in the configured HTTP header. Toolbox authenticates to Trino with the configured
source credentials (typically a service account) over a shared connection pool,
then sets the effective query user per request via `sql.Named("X-Trino-User", "<user>")`,
which the trino-go-client maps to the `X-Trino-User` request header for that
query. This enables Trino impersonation without per-user connection pools.

Trino must be configured to allow impersonation from the authenticated service
principal to the target users. The trusted-header model assumes the header is set
by an upstream authenticating proxy (e.g. nginx with LDAP/OAuth); direct client
access without a proxy would allow header spoofing. User identities are validated
against `^[a-z][a-z0-9._-]{2,63}$` before use.

### Client tag forwarding

Toolbox reads the `X-Trino-Client-Tags` header from each incoming MCP/REST request
and merges its value with the static `clientTags` config, sending the result to
Trino as `X-Trino-Client-Tags` per query. This lets different MCP clients (e.g.
Claude Code, Cursor) identify themselves in Trino query logs and resource group
rules. The header value is untrusted input appended to the tag list — it extends
the static tags, it cannot override them.

### Extra credential forwarding

Toolbox reads the `X-Trino-Extra-Credential` header from each incoming MCP/REST
request and forwards its value to Trino as `X-Trino-Extra-Credential` per query
(via `sql.Named`, the same mechanism the trino-go-client uses for per-query
headers). The value is passed through verbatim in the Trino wire format
(`name=value`, comma-separated for multiple credentials). When the header is
absent, no extra credential is attached.

Extra credentials are consumed by Trino plugins — for example an access-control
plugin (such as OPA via `opa.identity.extra-credentials-keys`) can branch its
authorization decision on a credential like `ai-tool=ai-opers`, letting a client
opt into a restricted, read-only access profile.

{{< notice warning >}}
The forwarded value is **client-asserted**, not authenticated. A client chooses
which extra credentials to send (or to send none), so per-request forwarding is
appropriate for clients that voluntarily scope themselves down. It is **not** a
security boundary you can use to confine an untrusted client — a client can omit
the header to avoid the restriction. To force every connection into a given
profile regardless of the client, set the credential statically on the source
(server side) instead.
{{< /notice >}}
