# Token Caching Implementation

## Overview

The Credential Injection - GCP JWT Bearer policy implements a token caching mechanism to improve performance by avoiding unnecessary token generation requests to Google's OAuth2 token endpoint. The policy supports caching for both **identity tokens** and **access tokens**. Tokens are cached in memory using PDK's DataStorage API and are automatically validated against their expiration timestamps before use.

## Architecture

### Storage Type

The policy uses **local in-memory storage** (`LocalDataStorage`) provided by PDK's DataStorage API. This storage:
- Is per-replica (not shared across multiple replicas)
- Persists for the lifetime of the policy instance
- Provides thread-safe operations
- Does not support TTL (Time-To-Live) - expiration is checked manually

### Cache Key

The cache key format depends on the token type:

**For ID Tokens (`identity_token`):**
- Format: `id_token:{scheme}://{host}`
- The target audience URL is constructed from the request headers:
  - Scheme: Retrieved from `:scheme` header, defaults to `https` if not present
  - Host: Retrieved from `host` header, or falls back to `:authority` header if `host` is not present
  - The target audience is only constructed when `tokenType` is `identity_token`
- Example: `id_token:https://example-service.run.app`

**For Access Tokens (`access_token`):**
- Format: `access_token:{scope}`
- The scope is taken from the policy configuration
- Example: `access_token:https://www.googleapis.com/auth/cloud-platform`

This design ensures:
- Different tokens are cached for different upstream services (ID tokens)
- Different tokens are cached for different OAuth2 scopes (access tokens)
- No collisions between ID tokens and access tokens
- Tokens with different scopes are cached separately

### Cache Value

The cache stores a `CachedToken` struct containing:
- `token: String` - The token string (ID token or access token)
- `exp: i64` - The expiration timestamp (Unix timestamp in seconds) from the JWT assertion

## Token Flow

### 1. Cache Lookup

When a request arrives, the policy first generates a cache key and checks the cache:

```rust
let cache_key = generate_cache_key(token_type, target_audience, scope);
get_cached_token(storage, &cache_key)
```

**Process:**
1. Generates a cache key based on token type:
   - For ID tokens: `id_token:{target_audience}` (where target_audience is `{scheme}://{host}` from request headers)
   - For access tokens: `access_token:{scope}` (from policy configuration)
2. Retrieves the cached token from storage using the cache key
3. Validates the token structure (ensures it's not empty - empty tokens are treated as invalid)
4. Checks expiration by comparing `exp` timestamp with current time
5. Returns the token if valid, or `None` if missing/expired/invalid

### 2. Expiration Check

The expiration check compares the stored `exp` timestamp with the current Unix timestamp:

```rust
let now = Utc::now().timestamp();
if cached_token.exp <= now {
    // Token is expired
}
```

**Important:** The `exp` timestamp comes from the JWT assertion we create (not from the token response itself), which is calculated as:
```
exp = current_time + CLOCK_SKEW_FUDGE_SECONDS + DEFAULT_TOKEN_TIMEOUT_SECONDS
```

Additionally, the `iat` (issued-at) claim is also adjusted to account for clock skew:
```
iat = current_time - CLOCK_SKEW_FUDGE_SECONDS
```

Where:
- `CLOCK_SKEW_FUDGE_SECONDS = 10` (accounts for clock skew between systems)
- `DEFAULT_TOKEN_TIMEOUT_SECONDS = 3600` (1 hour)

This adjustment ensures that both `iat` and `exp` account for potential clock differences between the policy and Google's token servers.

### 3. Expired Token Deletion

If a token is expired, it is **immediately deleted** from the cache without attempting to use it:

```rust
storage.delete(cache_key).await
```

This prevents cache bloat and ensures expired tokens are never used.

### 4. Token Generation

If no valid cached token exists, a new token is generated based on the token type:

**For ID Tokens:**
```rust
generate_id_token(...) -> (token, exp)
```

**For Access Tokens:**
```rust
generate_access_token(...) -> (token, exp)
```

Both functions:
1. Create a JWT assertion with the calculated `exp` timestamp
2. Exchange it with Google's OAuth2 token endpoint for the appropriate token type
3. Return both the token and the `exp` timestamp

The appropriate function is called based on the `tokenType` configuration.

### 5. Cache Storage

After generating a new token, it is stored in the cache:

```rust
store_cached_token(storage, &cache_key, token, exp)
```

**Error Handling:** If storage fails, a warning is logged but the request continues (the token will be regenerated on the next request).

## Key Features

### Automatic Expiration Management

- Tokens are checked for expiration before every use
- Expired tokens are automatically deleted from cache
- No manual cleanup required

### Fallback Logic

The implementation includes robust fallback logic:

1. **Storage Errors:** If cache retrieval fails, a new token is generated
2. **Invalid Tokens:** If a cached token is empty or malformed, a new token is generated
3. **Expired Tokens:** Expired tokens are deleted and new ones are generated
4. **Storage Failures:** If storing a new token fails, the request continues (token will be regenerated next time)

This ensures the policy never fails due to caching issues - it always falls back to generating a new token.

### Thread Safety

PDK's DataStorage API provides thread-safe operations, ensuring concurrent requests can safely access the cache without race conditions.

## Logging

The policy provides detailed logging for cache operations. The log messages use format strings with dynamic values, so the actual cache keys and token types will vary based on the request and configuration. The examples below are illustrative:

### Cache Hit (ID Token)
```
INFO: Token retrieved from cache for key: id_token:https://example-service.run.app
INFO: Valid ID token retrieved from cache and authorization header added
```

### Cache Hit (Access Token)
```
INFO: Token retrieved from cache for key: access_token:https://www.googleapis.com/auth/cloud-platform
INFO: Valid access token retrieved from cache and authorization header added
```

### Cache Miss / New Token Generation (ID Token)
```
INFO: Generated new ID token for cache key: id_token:https://example-service.run.app
INFO: GCP authentication completed and authorization header added
```

### Cache Miss / New Token Generation (Access Token)
```
INFO: Generated new access token for cache key: access_token:https://www.googleapis.com/auth/cloud-platform
INFO: GCP authentication completed and authorization header added
```

### Expired Token Deletion
```
INFO: Deleted expired token from cache for key: id_token:https://example-service.run.app
```

### Storage Errors
```
WARN: Storage error retrieving cached token for key {key}: {error}
WARN: Failed to store token in cache for key {key}: {error}
```

## Implementation Details

### Data Structures

```rust
#[derive(Serialize, Deserialize, Debug)]
struct CachedToken {
    token: String,
    exp: i64,
}
```

### Helper Functions

#### `generate_cache_key`
- **Purpose:** Generate a cache key based on token type and configuration
- **Parameters:**
  - `token_type`: `"identity_token"` or `"access_token"`
  - `target_audience`: Optional target audience URL (for ID tokens)
  - `scope`: Optional scope string (for access tokens)
- **Returns:** `String` - The cache key
- **Format:**
  - ID tokens: `id_token:{target_audience}`
  - Access tokens: `access_token:{scope}`

#### `get_cached_token`
- **Purpose:** Retrieve and validate cached tokens
- **Parameters:** `cache_key` - The cache key generated by `generate_cache_key`
- **Returns:** `Option<String>` - The token if valid, `None` otherwise
- **Behavior:**
  - Handles storage errors gracefully (returns `None` to trigger new token generation)
  - Validates token structure (ensures token string is not empty)
  - Checks expiration by comparing `exp` timestamp with current time
  - Deletes expired tokens automatically from cache
  - Logs cache hits when valid tokens are retrieved

#### `store_cached_token`
- **Purpose:** Store tokens in cache with expiration timestamp
- **Parameters:** `cache_key`, `token`, `exp`
- **Returns:** `Result<()>` - Success or error
- **Behavior:**
  - Validates token is not empty
  - Stores token with `StoreMode::Always`
  - Logs errors but doesn't fail requests

### Storage Namespace

The storage uses the namespace: `"google-cloud-auth-tokens"`

This isolates the token cache from other data that might be stored in the same storage instance.

## Performance Considerations

### Benefits

1. **Reduced API Calls:** Cached tokens eliminate unnecessary calls to Google's OAuth2 endpoint
2. **Lower Latency:** Cache hits are much faster than token generation
3. **Reduced Load:** Less load on Google's token servers

### Cache Invalidation

Tokens are automatically invalidated when:
- They expire (checked on every cache lookup)
- Storage errors occur (fallback to new token)
- Token structure is invalid (fallback to new token)

### Memory Usage

- Each cached token stores: token string + expiration timestamp
- Memory is automatically freed when tokens expire and are deleted
- Cache size is limited by:
  - The number of unique target audiences (for ID tokens)
  - The number of unique scope combinations (for access tokens)

## Limitations

1. **Per-Replica Storage:** Cache is not shared across multiple replicas. Each replica maintains its own cache.
2. **No TTL Support:** Local storage doesn't support automatic TTL, so expiration is checked manually.
3. **In-Memory Only:** Cache is lost when the policy instance restarts.

## Future Enhancements

Potential improvements:
- Support for shared storage (Redis) for multi-replica deployments
- Configurable cache TTL
- Cache statistics/metrics
- Cache size limits

## Error Handling

All error scenarios are handled gracefully:

| Scenario | Behavior |
|----------|----------|
| Cache retrieval fails | Generate new token |
| Token is expired | Delete and generate new token |
| Token is empty/invalid | Generate new token (empty tokens are detected during validation) |
| Storage write fails | Log warning, continue with token |
| Token generation fails | Return 500 error response |
| Target audience cannot be determined (ID tokens only) | Return 500 error response |
| Empty target audience after trimming (ID tokens only) | Omit target_audience claim from JWT (may cause token generation to fail) |

This ensures the caching mechanism never causes request failures - it only optimizes the happy path.

