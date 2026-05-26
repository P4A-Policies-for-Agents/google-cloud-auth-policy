# Credential Injection - GCP JWT Bearer (OIDC & OAuth 2.0) Policy

This policy mints a Google Cloud credential — either an **OIDC identity token** or an **OAuth 2.0 access token** — using the [JWT Bearer flow (RFC 7523)](https://datatracker.ietf.org/doc/html/rfc7523) and a service-account private key, then injects it as a `Bearer` token on outbound requests to the upstream service.

## Overview

The policy signs a short-lived JWT assertion with the configured service account, exchanges it at Google's OAuth 2.0 token endpoint, and attaches the resulting token to the request before it leaves the gateway. Tokens are cached and reused until shortly before expiry to avoid signing and round-tripping on every call.

Typical use cases:

- Calling **Cloud Run**, **IAP**-protected services, **API Gateway**, or any Google service that accepts OIDC identity tokens (`tokenType: identity_token`).
- Calling **Google Cloud APIs** that accept OAuth 2.0 access tokens scoped to specific Google APIs (`tokenType: access_token`).
- **Outbound credential injection for agents and MCP servers** routed through Omni Gateway, so the agent or tool runtime never has to handle the service-account key directly.

## How it Works

1. The policy intercepts the outbound request as it leaves the gateway.
2. It checks the cache for a still-valid token matching the request's `(tokenType, audience-or-scope, clientEmail, privateKeyId)` signature. If hit, it injects the cached token and skips token exchange.
3. On a cache miss, it builds a JWT assertion with the configured `clientEmail` as `iss`/`sub`, the `tokenUri` as `aud`, and either:
   - `target_audience` claim — when `tokenType: identity_token`. The audience defaults to the upstream URL but can be overridden via `targetAudience`.
   - `scope` claim — when `tokenType: access_token`, using the configured `scope`.
4. The assertion is signed with `privateKey` (RSA PKCS#8 PEM) and identified by `privateKeyId` in the JWT header (`kid`).
5. The signed assertion is POSTed to `tokenUri`. The response token is cached and injected as `Authorization: Bearer <token>` on the outbound request.
6. Failures (network, signing, error responses from Google) surface as 5xx to the caller; the upstream is not invoked.

## Configuration

| Property | Required | Description |
|---|---|---|
| `tokenType` | yes | `identity_token` (Cloud Run, IAP, API Gateway) or `access_token` (Google Cloud APIs). |
| `clientEmail` | yes | Service-account email; used as `iss` and `sub` in the JWT assertion. |
| `privateKey` | yes | Service-account RSA private key in PKCS#8 PEM format. Newlines may be escaped (`\n`) or literal. Marked `security:sensitive`. |
| `privateKeyId` | yes | Service-account key ID; written into the JWT header as `kid`. Marked `security:sensitive`. |
| `tokenUri` | yes | OAuth 2.0 token endpoint, e.g. `https://oauth2.googleapis.com/token`. Used as the JWT `aud` claim. |
| `targetAudience` | no | Identity-token audience (e.g. `https://my-service-hash-uc.a.run.app`). When set, overrides the upstream URL. Visible only when `tokenType: identity_token`. |
| `scope` | no | Space-separated OAuth 2.0 scopes for access-token mode. Defaults to `https://www.googleapis.com/auth/cloud-platform`. Visible only when `tokenType: access_token`. |

`privateKey` and `privateKeyId` are flagged with the `security:sensitive` characteristic so Anypoint Platform treats them as secrets.

## Token Caching

Tokens are cached under a key derived from `tokenType`, the audience-or-scope, `clientEmail`, and `privateKeyId`, so changing any of these invalidates the cached entry. Entries are evicted shortly before their advertised expiry to avoid serving an expired token. See [`docs/caching.md`](./docs/caching.md) for the cache-key construction and eviction details, and [`docs/jwt_bearer_flow.md`](./docs/jwt_bearer_flow.md) for the full assertion / exchange flow.

## Project Structure

This is a split-model PDK policy with two subprojects:

```
google-cloud-auth-definition/   # Policy schema, Exchange metadata
google-cloud-auth-flex/         # Rust/WASM implementation
docs/                           # Technical documentation
```

- **Definition** (`gcl.yaml`, `exchange.json`) — defines the policy's configuration schema and Exchange asset metadata. Declared at injection point `outbound` with asset-type capabilities `a2a,mcp,llm`.
- **Implementation** (`src/lib.rs`) — Rust code compiled to WASM, executed by Omni Gateway's Envoy runtime.

## Version Information

- **Policy Version**: 1.0.0
- **PDK Version**: 1.7.0
- **Rust Version**: 1.87.0
- **Rust Edition**: 2018

This policy was created with the Omni Gateway Policy Development Kit (PDK). To find the complete PDK documentation, see [PDK Overview](https://docs.mulesoft.com/pdk/latest/policies-pdk-overview) on the Mulesoft documentation site.
