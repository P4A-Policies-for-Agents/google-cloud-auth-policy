# Credential Injection - GCP JWT Bearer (OIDC & OAuth 2.0) (RFC 7523 + Google OIDC Extension)

## Overview

This policy implements the OAuth 2.0 JWT Bearer Flow using a signed JWT assertion to obtain either an **ID token** (Google-specific OIDC extension when using `target_audience`) or an **access token** (standard OAuth2 when using `scope`).

**ID tokens** are required for authenticating to:
- Cloud Run services
- Cloud Run functions
- Applications secured by Identity-Aware Proxy (IAP)
- APIs deployed with API Gateway or Cloud Endpoints

**Access tokens** are used for:
- Google Cloud APIs (e.g., Cloud Storage, BigQuery, Compute Engine)
- Any OAuth2-protected Google service

This implementation is compatible with `gcloud auth print-identity-token` (for ID tokens) and standard OAuth2 flows (for access tokens). The policy uses service account credentials directly.

---

## JWT Assertion

The client constructs a signed JWT (RS256) containing the required claims.

The JWT is then exchanged at Google's OAuth 2.0 Token endpoint:

**POST** `https://oauth2.googleapis.com/token`

---

## Required JWT Claims (RFC 7523 Standard)

These claims are mandated by the standard OAuth 2.0 JWT Bearer Grant (RFC 7523) and are **identical for both token types**:

| Claim   | Description                                                           |
| ------- | --------------------------------------------------------------------- |
| **iss** | Issuer — the Service Account email                                    |
| **sub** | Subject — usually the same as `iss`                                   |
| **aud** | Must be exactly the Token URI (`https://oauth2.googleapis.com/token`) - **same for both ID tokens and access tokens** |
| **iat** | Issued-at timestamp (adjusted: `current_time - 10 seconds` to account for clock skew) |
| **exp** | Expiration timestamp (calculated: `current_time + 10 seconds + 3600 seconds` = ≤ 1 hour) |

---

## Token Type-Specific Claims

Google extends RFC 7523 with additional claims that control the type of token returned. The policy uses **one of these claims** based on the `tokenType` configuration:

| Claim               | Token Type      | Purpose                                                |
| ------------------- | --------------- | ------------------------------------------------------ |
| **target_audience** | ID Token        | Used to obtain an **ID token** (Google OIDC extension) |
| **scope**           | Access Token    | Used to obtain an **access token** (standard OAuth2)    |

**Important Notes:**

- `target_audience` is *not part of RFC 7523*. When present, Google returns an **ID token**.
- `scope` is part of the standard OAuth2 flow. When present (and `target_audience` is absent), Google returns an **access token**.
- These claims are **mutually exclusive** - the JWT should contain either `target_audience` OR `scope`, but not both.
- For ID tokens, `target_audience` is constructed from the upstream request headers:
  - **Scheme**: Retrieved from `:scheme` header, defaults to `https` if not present
  - **Host**: Retrieved from `host` header, or falls back to `:authority` header if `host` is not present
  - Format: `{scheme}://{host}` (e.g., `https://my-service.run.app`)
  - If the host cannot be determined, the policy returns a 500 error
  - The `target_audience` is only constructed when `tokenType` is `identity_token`
- For access tokens, `scope` is **required** in the policy configuration when `tokenType` is `access_token`:
  - Must be a non-empty, space-separated list of OAuth2 scopes
  - If missing or empty, the policy returns a 500 error
  - Example: `https://www.googleapis.com/auth/cloud-platform`

---

## Two-Step Process

### 1. Create the JWT Assertion

Signed using RS256 with the Service Account's private key.

The JWT header includes:
- **Algorithm**: `RS256` (RSA Signature with SHA-256)
- **Key ID**: The `private_key_id` from configuration (set in `kid` header claim)

**Timestamp Adjustments:**
- The `iat` (issued-at) claim is set to `current_time - 10 seconds` to account for clock skew
- The `exp` (expiration) claim is set to `current_time + 10 seconds + 3600 seconds` (1 hour)
- These adjustments ensure tokens are valid even with small clock differences between systems

### 2. Exchange the JWT at the Token Endpoint

**POST** `https://oauth2.googleapis.com/token`  
**Content-Type:** `application/x-www-form-urlencoded`

**Note:** The `tokenUri` configuration must include the full path `/token` (e.g., `https://oauth2.googleapis.com/token`). The policy does not append `/token` automatically.

**Form parameters:**

* `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`
* `assertion=<signed_jwt>` (URL-encoded)

**Google Behavior:**

* If the JWT contains **target_audience** (and no `scope`) → Google returns an **id_token** (Google OIDC extension)
* If the JWT contains **scope** (and no `target_audience`) → Google returns an **access_token** (standard OAuth2)

The `aud` claim remains the same (`https://oauth2.googleapis.com/token`) for both token types.

---

## Token Endpoint Response Format

### ID Token Response (`target_audience` claim)

When the JWT contains `target_audience`, Google returns:

```json
{
  "id_token": "eyJhbGciOiJSUzI1NiIsImtpZCI6Ij..."
}
```

The ID token is a JWT issued by Google that can be decoded and validated by the target service.

**Important:** The returned ID token's `aud` claim will be set to the `target_audience` value (the upstream service URL), not the token endpoint URL. This allows the target service to validate that the token was issued specifically for it.

**Error Handling:**
- If the response body cannot be read or parsed, the policy returns a 500 error
- If the `id_token` field is missing or empty in the response, the policy returns a 500 error
- HTTP client errors (network failures, timeouts) result in a 500 error response

### Access Token Response (`scope` claim)

When the JWT contains `scope`, Google returns:

```json
{
  "access_token": "ya29.a0Af...",
  "expires_in": 3600,
  "token_type": "Bearer"
}
```

The access token is an opaque string that can be used to authenticate to Google Cloud APIs. The `expires_in` field indicates the token lifetime in seconds (typically 3600 seconds = 1 hour).

**Error Handling:**
- If the response body cannot be read or parsed, the policy returns a 500 error
- If the `access_token` field is missing or empty in the response, the policy returns a 500 error
- HTTP client errors (network failures, timeouts) result in a 500 error response
- Note: The policy uses the `exp` timestamp from the JWT assertion for caching purposes, not the `expires_in` value from the response

---

## Token Validity

Tokens typically have a **1-hour lifetime**.

To validate locally:

* Decode the JWT
* Ensure `exp` > current time
* Verify signature using Google public keys: `https://www.googleapis.com/oauth2/v1/certs`

---

## Token Caching

This policy implements token caching to improve performance. Tokens are cached using a key that includes:
- Token type (`identity_token` or `access_token`)
- For ID tokens: the target audience (upstream service URL)
- For access tokens: the scope value

This ensures that different token types and configurations are cached separately, preventing collisions. For detailed information about the caching mechanism, see [caching.md](./caching.md).

---

## Summary

| Use Case                              | Required Claim    | Token Type   | Configuration        | Validation Requirements |
| ------------------------------------- | ----------------- | ------------ | -------------------- | ----------------------- |
| OIDC Identity Token (Cloud Run / IAP) | `target_audience` | `id_token`   | `tokenType: identity_token` | `host` or `:authority` header must be present |
| OAuth2 Access Token (Google APIs)     | `scope`           | `access_token` | `tokenType: access_token`, `scope: <scopes>` | `scope` must be non-empty |

**Key Points:**

- The `aud` claim in the JWT assertion is **always** the token endpoint URL (`https://oauth2.googleapis.com/token`) for both token types
- Only the additional claim (`target_audience` or `scope`) differs between token types
- The token endpoint, grant type, and signing process are identical for both flows
- The policy automatically adds the generated token to the `Authorization` header as `Bearer <token>` for upstream requests
- Both `iat` and `exp` claims are adjusted by ±10 seconds to account for clock skew between systems
- Empty tokens (from malformed responses) are detected and cause a 500 error response

This policy abstracts the entire process, enabling authentication to Google Cloud services (e.g., Cloud Run, Cloud Functions, IAP, API Gateway) and Google Cloud APIs using signed JWT assertions based on RFC 7523 with Google-specific OIDC extensions.

---

## References

### Standards

- **[RFC 7523](https://tools.ietf.org/html/rfc7523)**: JSON Web Token (JWT) Profile for OAuth 2.0 Client Authentication and Authorization Grants
- **[RFC 7519](https://tools.ietf.org/html/rfc7519)**: JSON Web Token (JWT)
- **[RFC 7515](https://tools.ietf.org/html/rfc7515)**: JSON Web Signature (JWS)

### Google Cloud Documentation

- [Get an ID token](https://docs.cloud.google.com/docs/authentication/get-id-token): Official guide on acquiring Google-signed ID tokens
- [Token types - Service account JWT assertions](https://docs.cloud.google.com/docs/authentication/token-types#sa-jwt-assertions)
- [Using OAuth 2.0 for Server to Server Applications](https://developers.google.com/identity/protocols/oauth2/service-account)
- [Authenticating service accounts](https://cloud.google.com/docs/authentication/service-accounts)
- [Creating and managing service account keys](https://cloud.google.com/iam/docs/creating-managing-service-account-keys)

### Related Documentation

- [Token Caching Implementation](./caching.md): Details about the token caching mechanism used by this policy
- [Policy README](../README.md): General information about the policy and development workflow
