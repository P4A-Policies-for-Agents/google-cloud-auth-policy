// Copyright 2026 Salesforce, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
mod generated;

use anyhow::{anyhow, Result};
use chrono::Utc;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};

use pdk::data_storage::{DataStorage, DataStorageBuilder, StoreMode};
use pdk::hl::*;
use pdk::logger;
use std::time::Duration;

use crate::generated::config::Config;

const AUTHORIZATION_HEADER: &str = "Authorization";
const BEARER: &str = "Bearer";

// Clock skew fudge: 10 seconds margin to avoid clock skew problems
const CLOCK_SKEW_FUDGE_SECONDS: i64 = 10;
const DEFAULT_TOKEN_TIMEOUT_SECONDS: i64 = 3600;

/// Defines the custom errors to handle them in a unified way
pub enum FilterError {
    InvalidAudience,
    TokenGenerationFailed(anyhow::Error),
    HttpClientError(anyhow::Error),
}

#[derive(Serialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_audience: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    iat: i64,
    exp: i64,
}

/// Cached token structure storing both the token and its expiration timestamp
#[derive(Serialize, Deserialize, Debug)]
struct CachedToken {
    token: String,
    exp: i64,
}

// Normalize private key PEM format
// Normalize private key PEM format to handle common formatting issues:
// - Omni Gateway escapes \n as literal \n
// - YAML multiline values add leading whitespace/tabs
// - Windows line endings (\r\n) and bare carriage returns (\r)
pub(crate) fn normalize_private_key(pem: &str) -> String {
    pem.replace("\\n", "\n")
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\t', " ")
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

// Build an EncodingKey from a PEM private key string (PKCS#8 format)
// Uses jsonwebtoken's from_rsa_pem which handles PKCS#8 PEM directly
pub(crate) fn build_encoding_key(private_key: &str) -> anyhow::Result<EncodingKey> {
    let normalized_pem = normalize_private_key(private_key);
    EncodingKey::from_rsa_pem(normalized_pem.as_bytes())
        .map_err(|e| anyhow!("Failed to parse RSA private key PEM: {}", e))
}

// Generate JWT assertion (without HTTP exchange) - fallback when HttpClient unavailable
#[allow(dead_code)]
async fn generate_jwt_assertion(
    client_email: &str,
    private_key: &str,
    private_key_id: &str,
    token_uri: &str,
) -> anyhow::Result<String> {
    let now = Utc::now().timestamp();
    // Apply clock skew fudge: subtract 10 seconds from iat to avoid clock skew issues
    let iat = now - CLOCK_SKEW_FUDGE_SECONDS;
    let exp = now + CLOCK_SKEW_FUDGE_SECONDS + DEFAULT_TOKEN_TIMEOUT_SECONDS;
    
    let claims = Claims {
        iss: client_email.to_string(),
        sub: client_email.to_string(),
        aud: token_uri.to_string(),
        target_audience: None, // Not used for access tokens
        scope: None, // Not used in this fallback function
        iat,
        exp,
    };
    let encoding_key = build_encoding_key(private_key)?;
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(private_key_id.to_string());
    encode(&header, &claims, &encoding_key)
        .map_err(|e| anyhow!("Failed to encode JWT: {}", e))
}


// Generate ID token using service account credentials (with HttpClient)
// This emulates gcloud auth print-identity-token behavior
// Returns both the ID token and the expiration timestamp from the JWT assertion
async fn generate_id_token(
    http_client: &HttpClient,
    service: &Service,
    client_email: &str,
    private_key: &str,
    private_key_id: &str,
    target_audience: &str,
    token_uri: &str,
    token_uri_path: &str,
) -> anyhow::Result<(String, i64)> {
    // 1️⃣ Generate JWT assertion for ID token exchange
    // For ID tokens:
    // - aud claim must be the token URI (OAuth2 token server)
    // - target_audience claim contains the target service URL (e.g., Cloud Run URL)
    let now = Utc::now().timestamp();
    // Apply clock skew fudge: subtract 10 seconds from iat to avoid clock skew issues
    let iat = now - CLOCK_SKEW_FUDGE_SECONDS;
    let exp = now + CLOCK_SKEW_FUDGE_SECONDS + DEFAULT_TOKEN_TIMEOUT_SECONDS;
    
    let claims = Claims {
        iss: client_email.to_string(),
        sub: client_email.to_string(),
        aud: token_uri.to_string(), // OAuth2 token server
        target_audience: {
            let trimmed = target_audience.trim();
            if trimmed.is_empty() {
                None // No target audience specified - will be omitted from JWT
            } else {
                Some(trimmed.to_string()) // Target service URL
            }
        },
        scope: None, // Omit scope for ID tokens
        iat,
        exp,
    };

    let encoding_key = build_encoding_key(private_key)?;

    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(private_key_id.to_string());

    let assertion = encode(&header, &claims, &encoding_key)
        .map_err(|e| anyhow!("Failed to encode JWT: {}", e))?;

    logger::debug!(
        "JWT assertion prepared for target audience: {}, kid: {}, iss: {}, aud: {}",
        target_audience, private_key_id, client_email, token_uri
    );

    // 2️⃣ Prepare Omni Gateway HTTP request
    // Use the service parameter from config (PDK creates the Service object internally)

    // For ID tokens, Google reads the target_audience from the JWT claim
    // The aud claim is set to the OAuth2 token server URL
    // Note: The target_audience in the JWT must be a valid service URL (e.g., Cloud Run URL)
    // Form data format: key=value&key=value
    // Both grant_type and assertion need URL encoding
    const JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    let form_data = format!(
        "grant_type={}&assertion={}",
        urlencoding::encode(JWT_BEARER_GRANT_TYPE),
        urlencoding::encode(&assertion)
    );

    let form_bytes = form_data.into_bytes();
    
    // Ensure body is not empty
    if form_bytes.is_empty() {
        return Err(anyhow!("Form data is empty, cannot send POST request"));
    }

    // Note: Content-Length is automatically set by PDK when body is provided
    let mut headers = vec![("User-Agent", "Flex")];
    headers.push(("content-type", "application/x-www-form-urlencoded"));
    
    #[derive(Deserialize)]
    struct IdTokenResponse {
        id_token: String,
    }

    // Extract raw response bytes from the token endpoint
    let mut request_builder = http_client
        .request(&service)
        .headers(headers)
        .body(&form_bytes)
        .timeout(Duration::from_secs(30));

    if !token_uri_path.is_empty() {
        request_builder = request_builder.path(token_uri_path);
    }

    let response_bytes = request_builder
        .extract_with(|_response, buffers| -> Vec<u8> {
            buffers.body(0, usize::MAX).unwrap_or_default()
        })
        .send("POST")
        .await
        .map_err(|e| {
            logger::error!("HTTP client request to token endpoint failed: {}", e);
            anyhow!("HTTP client error: {}", e)
        })?;

    if response_bytes.is_empty() {
        return Err(anyhow!("Empty response from token endpoint"));
    }

    // Parse token response outside extract_with so logging works reliably
    let id_token = match serde_json::from_slice::<IdTokenResponse>(&response_bytes) {
        Ok(token_response) if !token_response.id_token.is_empty() => {
            logger::debug!("ID token retrieved from Google OAuth2 token endpoint");
            token_response.id_token
        }
        Ok(_) => {
            return Err(anyhow!("Token endpoint returned empty id_token"));
        }
        Err(e) => {
            let body_str = String::from_utf8_lossy(&response_bytes);
            logger::error!(
                "Failed to parse id_token response: {}. Response body: {}",
                e,
                body_str
            );
            return Err(anyhow!(
                "Failed to parse id_token response: {}. Body: {}",
                e,
                body_str
            ));
        }
    };

    // Return both the token and the expiration timestamp
    Ok((id_token, exp))
}

// Generate access token using service account credentials (with HttpClient)
// Standard OAuth2 JWT Bearer flow with scope claim
// Returns both the access token and the expiration timestamp from the JWT assertion
async fn generate_access_token(
    http_client: &HttpClient,
    service: &Service,
    client_email: &str,
    private_key: &str,
    private_key_id: &str,
    scope: &str,
    token_uri: &str,
    token_uri_path: &str,
) -> anyhow::Result<(String, i64)> {
    // 1️⃣ Generate JWT assertion for access token exchange
    // For access tokens:
    // - aud claim must be the token URI (OAuth2 token server)
    // - scope claim contains space-separated OAuth2 scopes
    let now = Utc::now().timestamp();
    // Apply clock skew fudge: subtract 10 seconds from iat to avoid clock skew issues
    let iat = now - CLOCK_SKEW_FUDGE_SECONDS;
    let exp = now + CLOCK_SKEW_FUDGE_SECONDS + DEFAULT_TOKEN_TIMEOUT_SECONDS;
    
    let claims = Claims {
        iss: client_email.to_string(),
        sub: client_email.to_string(),
        aud: token_uri.to_string(), // OAuth2 token server
        target_audience: None, // Omit target_audience for access tokens
        scope: {
            let trimmed = scope.trim();
            if trimmed.is_empty() {
                None // No scope specified - will be omitted from JWT
            } else {
                Some(trimmed.to_string()) // Space-separated OAuth2 scopes
            }
        },
        iat,
        exp,
    };

    let encoding_key = build_encoding_key(private_key)?;

    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some(private_key_id.to_string());

    let assertion = encode(&header, &claims, &encoding_key)
        .map_err(|e| anyhow!("Failed to encode JWT: {}", e))?;

    logger::debug!("JWT assertion prepared with scope: {}", scope);

    // 2️⃣ Prepare Omni Gateway HTTP request
    // Use the service parameter from config (PDK creates the Service object internally)

    // For access tokens, Google reads the scope from the JWT claim
    // The aud claim is set to the OAuth2 token server URL
    // Form data format: key=value&key=value
    // Both grant_type and assertion need URL encoding
    const JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
    let form_data = format!(
        "grant_type={}&assertion={}",
        urlencoding::encode(JWT_BEARER_GRANT_TYPE),
        urlencoding::encode(&assertion)
    );

    let form_bytes = form_data.into_bytes();
    
    // Ensure body is not empty
    if form_bytes.is_empty() {
        return Err(anyhow!("Form data is empty, cannot send POST request"));
    }

    // Note: Content-Length is automatically set by PDK when body is provided
    let mut headers = vec![("User-Agent", "Flex")];
    headers.push(("content-type", "application/x-www-form-urlencoded"));
    
    #[derive(Deserialize)]
    struct AccessTokenResponse {
        access_token: String,
        #[allow(dead_code)]
        expires_in: Option<i64>,
        #[allow(dead_code)]
        token_type: Option<String>,
    }

    // Extract raw response bytes from the token endpoint
    let mut request_builder = http_client
        .request(&service)
        .headers(headers)
        .body(&form_bytes)
        .timeout(Duration::from_secs(30));

    if !token_uri_path.is_empty() {
        request_builder = request_builder.path(token_uri_path);
    }

    let response_bytes = request_builder
        .extract_with(|_response, buffers| -> Vec<u8> {
            buffers.body(0, usize::MAX).unwrap_or_default()
        })
        .send("POST")
        .await
        .map_err(|e| {
            logger::error!("HTTP client request to token endpoint failed: {}", e);
            anyhow!("HTTP client error: {}", e)
        })?;

    if response_bytes.is_empty() {
        return Err(anyhow!("Empty response from token endpoint"));
    }

    // Parse token response outside extract_with so logging works reliably
    let access_token = match serde_json::from_slice::<AccessTokenResponse>(&response_bytes) {
        Ok(token_response) if !token_response.access_token.is_empty() => {
            logger::debug!("Access token retrieved from Google OAuth2 token endpoint");
            token_response.access_token
        }
        Ok(_) => {
            return Err(anyhow!("Token endpoint returned empty access_token"));
        }
        Err(e) => {
            let body_str = String::from_utf8_lossy(&response_bytes);
            logger::error!(
                "Failed to parse access_token response: {}. Response body: {}",
                e,
                body_str
            );
            return Err(anyhow!(
                "Failed to parse access_token response: {}. Body: {}",
                e,
                body_str
            ));
        }
    };

    // Return both the token and the expiration timestamp
    Ok((access_token, exp))
}

/// Extracts the path component from a URI string.
/// PDK Service objects represent host:port only, so the path must be passed separately via .path().
/// Example: "https://oauth2.googleapis.com/token" -> "/token"
pub(crate) fn extract_uri_path(uri: &str) -> String {
    // Find the start of the path after the scheme and authority
    // Skip "scheme://" then find the next '/'
    if let Some(after_scheme) = uri.find("://") {
        if let Some(path_start) = uri[after_scheme + 3..].find('/') {
            return uri[after_scheme + 3 + path_start..].to_string();
        }
    }
    String::new()
}

/// Generates a standard early response that indicates an internal server error
fn server_error_response() -> Flow<()> {
    Flow::Break(Response::new(500))
}

/// Generates a cache key that includes token type and scope (for access tokens) to prevent collisions
pub(crate) fn generate_cache_key(token_type: &str, target_audience: Option<&str>, scope: Option<&str>) -> String {
    if token_type == "identity_token" {
        format!("id_token:{}", target_audience.unwrap_or(""))
    } else {
        format!("access_token:{}", scope.unwrap_or(""))
    }
}

/// Retrieves a cached token from storage if it exists and is not expired
/// Returns None if token is missing, expired, invalid, or any error occurs
async fn get_cached_token(
    storage: &impl DataStorage,
    cache_key: &str,
) -> anyhow::Result<Option<String>> {
    match storage.get::<CachedToken>(cache_key).await {
        Ok(Some((cached_token, _))) => {
            // Validate token structure
            if cached_token.token.is_empty() {
                logger::warn!("Cached token is empty for cache key: {}", cache_key);
                return Ok(None);
            }

            // Check if token is expired
            let now = Utc::now().timestamp();
            if cached_token.exp <= now {
                // Token is expired, delete it from cache
                if let Err(e) = storage.delete(cache_key).await {
                    logger::warn!(
                        "Failed to delete expired token from cache for key {}: {:?}",
                        cache_key,
                        e
                    );
                } else {
                    logger::info!(
                        "Deleted expired token from cache for key: {}",
                        cache_key
                    );
                }
                return Ok(None);
            }

            // Token is valid and not expired
            logger::info!(
                "Token retrieved from cache for key: {}",
                cache_key
            );
            Ok(Some(cached_token.token))
        }
        Ok(None) => {
            // Token not found in cache
            Ok(None)
        }
        Err(e) => {
            // Storage error - log and return None to trigger new token generation
            logger::warn!(
                "Storage error retrieving cached token for key {}: {:?}",
                cache_key,
                e
            );
            Ok(None)
        }
    }
}

/// Stores a token in cache with its expiration timestamp
/// Logs errors but doesn't fail the request if storage fails
async fn store_cached_token(
    storage: &impl DataStorage,
    cache_key: &str,
    token: String,
    exp: i64,
) -> anyhow::Result<()> {
    // Validate token is not empty before storing
    if token.is_empty() {
        return Err(anyhow!("Cannot store empty token"));
    }

    let cached_token = CachedToken { token, exp };

    match storage
        .store(cache_key, &StoreMode::Always, &cached_token)
        .await
    {
        Ok(_) => {
            logger::debug!(
                "Token stored in cache for key: {}",
                cache_key
            );
            Ok(())
        }
        Err(e) => {
            logger::warn!(
                "Failed to store token in cache for key {}: {:?}",
                cache_key,
                e
            );
            // Don't fail the request if storage fails - token will be regenerated on next request
            Err(anyhow!("Storage error: {:?}", e))
        }
    }
}

/// Defines a filter function that works as a wrapper for the real filter function that enables simplified error handling
async fn request_filter(
    request_state: RequestState,
    config: &Config,
    token_uri_string: &str,
    token_uri_path: &str,
    http_client: &HttpClient,
    storage: &impl DataStorage,
) -> Flow<()> {
    let headers_state = request_state.into_headers_state().await;
    let header_handler = headers_state.handler();
    
    let token_type = &config.token_type;
    
    // Validate scope is provided for access tokens
    if token_type == "access_token" {
        if config.scope.is_none() || config.scope.as_ref().unwrap().trim().is_empty() {
            logger::error!("scope is required when tokenType is 'access_token'");
            return server_error_response();
        }
    }
    
    // Get scope value (empty string for identity_token, validated value for access_token)
    let scope = config.scope.as_deref().unwrap_or("");
    
    // Construct target audience for identity tokens, or use None for access tokens
    let target_audience = if token_type == "identity_token" {
        // Check if target_audience is configured and not empty
        let configured_audience = config.target_audience.as_deref().map(|s| s.trim()).filter(|s| !s.is_empty());
        
        if let Some(audience) = configured_audience {
             Some(audience.to_string())
        } else {
            // Get upstream scheme from headers
            let upstream_scheme = header_handler.header(":scheme")
                .unwrap_or_else(|| "https".to_string()); // Default to https if not found
            
            // Get upstream host from headers
            let upstream_host = match header_handler.header("host")
                .or_else(|| header_handler.header(":authority"))
            {
                Some(host) => host,
                None => {
                    logger::error!("Unable to determine upstream host from request headers");
                    return server_error_response();
                }
            };
             Some(format!("{}://{}", upstream_scheme, upstream_host))
        }
    } else {
        None
    };
    
    if let Some(ref ta) = target_audience {
        logger::debug!("Using upstream URL as target audience: {}", ta);
    }
    
    // Get the token URI from config (PDK creates the Service object internally)
    let token_uri = &config.token_uri;
    
    // Generate cache key based on token type
    let cache_key = generate_cache_key(
        token_type,
        target_audience.as_deref(),
        Some(scope),
    );
    
    // Check cache first before generating a new token
    let (token, from_cache) = match get_cached_token(storage, &cache_key).await {
        Ok(Some(cached_token)) => {
            // Use cached token
            (cached_token, true)
        }
        Ok(None) | Err(_) => {
            // Cache miss or error - generate new token
            let (new_token, exp) = if token_type == "identity_token" {
                match generate_id_token(
                    http_client,
                    token_uri,
                    &config.client_email,
                    &config.private_key,
                    &config.private_key_id,
                    target_audience.as_ref().unwrap(),
                    token_uri_string,
                    token_uri_path,
                )
                .await
                {
                    Ok((token, exp)) => {
                        logger::info!(
                            "Generated new identity token for cache key: {}",
                            cache_key
                        );
                        (token, exp)
                    }
                    Err(e) => {
                        logger::error!("Failed to generate GCP identity token: {}", e);
                        return server_error_response();
                    }
                }
            } else {
                match generate_access_token(
                    http_client,
                    token_uri,
                    &config.client_email,
                    &config.private_key,
                    &config.private_key_id,
                    scope,
                    token_uri_string,
                    token_uri_path,
                )
                .await
                {
                    Ok((token, exp)) => {
                        logger::info!(
                            "Generated new access token for cache key: {}",
                            cache_key
                        );
                        (token, exp)
                    }
                    Err(e) => {
                        logger::error!("Failed to generate GCP access token: {}", e);
                        return server_error_response();
                    }
                }
            };

            // Store the new token in cache (log warning if storage fails but continue)
            if let Err(e) = store_cached_token(storage, &cache_key, new_token.clone(), exp).await {
                logger::warn!(
                    "Failed to cache token for key {}: {}",
                    cache_key,
                    e
                );
            }

            (new_token, false)
        }
    };
    
    // Set the Authorization header with the GCP token for upstream requests
    header_handler.remove_header(AUTHORIZATION_HEADER);
    let auth_header_value = format!("{BEARER} {token}");
    header_handler.add_header(AUTHORIZATION_HEADER, auth_header_value.as_str());
    
    logger::debug!("Authorization header added to upstream request");
    if from_cache {
        let token_type_name = if token_type == "identity_token" { "identity token" } else { "access token" };
        logger::info!("Valid {} retrieved from cache and authorization header added", token_type_name);
    } else {
        logger::info!("GCP authentication completed and authorization header added");
    }
    
    Flow::Continue(())
}

#[entrypoint]
async fn configure(
    launcher: Launcher,
    store_builder: DataStorageBuilder,
    Configuration(bytes): Configuration,
    _client: HttpClient,
) -> Result<()> {
    let config: Config = serde_json::from_slice(&bytes).map_err(|err| {
        anyhow!(
            "Failed to parse configuration '{}'. Cause: {}",
            String::from_utf8_lossy(&bytes),
            err
        )
    })?;
    
    // Extract token URI string from raw configuration JSON
    let config_json: serde_json::Value = serde_json::from_slice(&bytes).map_err(|err| {
        anyhow!("Failed to parse configuration JSON: {}", err)
    })?;
    
    let token_uri_string = config_json
        .get("tokenUri")
        .or_else(|| config_json.get("token_uri"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow!("tokenUri field is missing or not a string"))?
        .to_string();

    // Extract path from token URI for the HTTP client .path() call
    // PDK Service represents host:port only; the path must be passed separately
    let token_uri_path = extract_uri_path(&token_uri_string);

    // Initialize local storage for token caching
    let storage = store_builder.local("google-cloud-auth-tokens");

    launcher
        .launch(on_request({
            let storage_ref = &storage;
            move |request, http_client| {
                let config_clone = config.clone();
                let token_uri_string_clone = token_uri_string.clone();
                let token_uri_path_clone = token_uri_path.clone();
                let storage = storage_ref;
                async move {
                    request_filter(
                        request,
                        &config_clone,
                        &token_uri_string_clone,
                        &token_uri_path_clone,
                        &http_client,
                        storage,
                    )
                    .await
                }
            }
        }))
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- normalize_private_key tests ---

    #[test]
    fn test_normalize_private_key_escaped_newlines() {
        let input = "-----BEGIN PRIVATE KEY-----\\nMIIEvQ\\nbase64data\\n-----END PRIVATE KEY-----";
        let result = normalize_private_key(input);
        assert!(result.contains("\nMIIEvQ\n"));
        assert!(!result.contains("\\n"));
    }

    #[test]
    fn test_normalize_private_key_windows_line_endings() {
        let input = "-----BEGIN PRIVATE KEY-----\r\nMIIEvQ\r\ndata\r\n-----END PRIVATE KEY-----";
        let result = normalize_private_key(input);
        assert!(!result.contains("\r\n"));
        assert!(result.contains("\nMIIEvQ\n"));
    }

    #[test]
    fn test_normalize_private_key_bare_carriage_returns() {
        let input = "line1\rline2\rline3";
        let result = normalize_private_key(input);
        assert_eq!(result, "line1\nline2\nline3");
    }

    #[test]
    fn test_normalize_private_key_already_normalized() {
        let input = "-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----";
        let result = normalize_private_key(input);
        assert_eq!(result, input);
    }

    #[test]
    fn test_normalize_private_key_mixed_line_endings() {
        let input = "line1\\nline2\r\nline3\rline4";
        let result = normalize_private_key(input);
        // All line endings should be \n
        assert_eq!(result, "line1\nline2\nline3\nline4");
    }

    #[test]
    fn test_normalize_private_key_empty() {
        assert_eq!(normalize_private_key(""), "");
    }

    #[test]
    fn test_normalize_private_key_yaml_indentation() {
        let input = "-----BEGIN PRIVATE KEY-----\n              MIIEvQ\n              base64data\n              -----END PRIVATE KEY-----";
        let result = normalize_private_key(input);
        assert_eq!(
            result,
            "-----BEGIN PRIVATE KEY-----\nMIIEvQ\nbase64data\n-----END PRIVATE KEY-----"
        );
    }

    #[test]
    fn test_normalize_private_key_tabs() {
        let input = "-----BEGIN PRIVATE KEY-----\n\t\tMIIEvQ\n\t\tdata\n\t\t-----END PRIVATE KEY-----";
        let result = normalize_private_key(input);
        assert_eq!(
            result,
            "-----BEGIN PRIVATE KEY-----\nMIIEvQ\ndata\n-----END PRIVATE KEY-----"
        );
    }

    #[test]
    fn test_normalize_private_key_mixed_whitespace_and_cr() {
        let input = "-----BEGIN PRIVATE KEY-----\r\n\t  MIIEvQ\r\n\t  data\r\n\t  -----END PRIVATE KEY-----";
        let result = normalize_private_key(input);
        assert_eq!(
            result,
            "-----BEGIN PRIVATE KEY-----\nMIIEvQ\ndata\n-----END PRIVATE KEY-----"
        );
    }

    // --- build_encoding_key tests ---

    // Test RSA private key in PKCS#8 PEM format (generated for testing only)
    const TEST_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCmYAZfM2h7IoWY\nAU+1P0n/LE44BYQk2Ob1CzvmNo+x8sMxxjky7xhPXNsSwhvamszgyR+shfGdn8bb\n6zj7nFt56h0tbsPC5EBAfzwdT0ev8j58ARQ8j8HKzkBzb3E1N8QTGhyKp1Eg/gTs\nvGgpDqt5l3iI7OI5pS1CmYYJuVVUBb2yZRpVVMVLozE476VABI5rZ5AYSWJKYvJW\njBSE9U3vk3XN+6YKImFL0OqUjuNI+7VzXtzmaEooRMsDMjsyrSyfmp1r0tZ2Xj8I\nINISlwgouT5o3oKyKdfVmXvwP2mj9KjpWwI+fJgDetBpTB1DzKpzmZCOt+O51jcs\nnM47GOUTAgMBAAECggEAD6G3B4vPdb5FGgaJhCh5ndl+UeImy8V7UauoCZW3w4rh\nDxSmPCRdvtslFCqbrlrcBASxjqaZEGu6JeCAXpeOurIl4qZlCzMh3E14CvLvc9cJ\nSuJZEeWZ2iGtyYq/crYWHItYAij9ROHI+assCCuCLe7u2sKS8MKVsYu2HcTFgRrQ\nKBku9CLS0bawE8ZeqwI/vCObBclmAGqrXNCHpSD15ubFU8GDDeYC3pCTwRppQ15b\nahs3MYLZx9Q/4qGZcQkyLImQSyX2n5J/UNP1T2dkWwlMIbdwznXg4ejyOsH1bJeW\nnYSbYmPxrnGSdUhG/ArMFkdjlTHxXZ6wUXMSg3tpgQKBgQDYgNyVHjTsB+3q3ikl\nwhZ6XRfbKjErDBfFjzRqTEG2hIy+29CSgondY1BOZ+8o2GmitOHs0eGXA35cySbc\n/yilqTjP4kr5LuqKTsUy2gGDhxbSvRMlXWOqnsR1DLrCRyLfIiXJoS+qCGOBcPL7\nqjfbRM9w0UhXRAwQICJDrrLLkwKBgQDEuhLBkcSSaymscb95Yqj4VG9MGjWTpvPQ\nRjbH0Qdyloxj+zezyRL8KWIEpUTEXVZGsagZ7+WACkUEu/0ax/+KMhMGUf8HWhKc\niNP/XqNKHfrYI/b/NXB/FbQn5Bz6aDs8QFlf/IPeT8T4/5fgyqDhrj1bEICM6jLC\nM7r2tFBwgQKBgEgOe1vV9d8otHKbBi7e7gRDv5Dd9gdRuwexpcxLHQPWEdHj7wMU\nFzZru2qdBOgfPuk8MoVTRTWxn/jZqembsreQHqxxsGpGxyDJHrDSBfb0mxAAhcLF\n1koPFWuvlOjcLCr/fnwg/XAl4phOM1C3UmfT+wadYOpKZ4lmaIEGP9OpAoGBAKr7\nDlIu3ypi+VVnh4N4vGMY/6KlJOuvrzjVzcbdZhuxvVMohME9gcKoNQjUm3APr2zB\n+9iPKGighFwZB2K/cNorq11S5tT89DAYvCi3mDRS2jIBECu/xoat1mbVXFpHPTSg\nuQ0z62jM6+V+QAKgGjQLvEfpj9DpvDQNwfGpxkABAoGBANgJQ+/fa9u308c67m6o\nxSQk7AbDSo8ew5NxsEaIMKXUeRGx8irtAcMVNhRMKShbmcCHsHMF7J56NRTpkrir\n8FENdzi4jMdRlp+uAioRKaTkt+NpYIfjFjC/vq8IsL8ntfyNma8JcGSXU8YV/hgm\nLS0jAhu92ogKqG+Hq0C4+kuE\n-----END PRIVATE KEY-----\n";

    #[test]
    fn test_build_encoding_key_valid_pem() {
        let result = build_encoding_key(TEST_PEM);
        assert!(result.is_ok(), "Should parse valid PKCS#8 PEM: {:?}", result.err());
    }

    #[test]
    fn test_build_encoding_key_escaped_newlines() {
        // Simulates how Omni Gateway stores the key (escaped \n)
        let escaped = TEST_PEM.replace('\n', "\\n");
        let result = build_encoding_key(&escaped);
        assert!(result.is_ok(), "Should handle escaped newlines: {:?}", result.err());
    }

    #[test]
    fn test_build_encoding_key_yaml_indented() {
        // Simulates YAML multiline with leading whitespace
        let indented = TEST_PEM.replace('\n', "\n              ");
        let result = build_encoding_key(&indented);
        assert!(result.is_ok(), "Should handle YAML-indented key: {:?}", result.err());
    }

    #[test]
    fn test_build_encoding_key_tabs_and_cr() {
        // Simulates tabs + carriage returns
        let messy = TEST_PEM.replace('\n', "\r\n\t\t");
        let result = build_encoding_key(&messy);
        assert!(result.is_ok(), "Should handle tabs + CR: {:?}", result.err());
    }

    #[test]
    fn test_build_encoding_key_invalid_pem() {
        let result = build_encoding_key("not-a-valid-key");
        assert!(result.is_err());
    }

    #[test]
    fn test_build_encoding_key_empty() {
        let result = build_encoding_key("");
        assert!(result.is_err());
    }

    // --- extract_uri_path tests ---

    #[test]
    fn test_extract_uri_path_with_path() {
        assert_eq!(extract_uri_path("https://oauth2.googleapis.com/token"), "/token");
    }

    #[test]
    fn test_extract_uri_path_no_path() {
        assert_eq!(extract_uri_path("https://oauth2.googleapis.com"), "");
    }

    #[test]
    fn test_extract_uri_path_http() {
        assert_eq!(extract_uri_path("http://backend:80/token"), "/token");
    }

    #[test]
    fn test_extract_uri_path_deep_path() {
        assert_eq!(extract_uri_path("https://example.com/a/b/c"), "/a/b/c");
    }

    #[test]
    fn test_extract_uri_path_empty() {
        assert_eq!(extract_uri_path(""), "");
    }

    #[test]
    fn test_extract_uri_path_no_scheme() {
        assert_eq!(extract_uri_path("oauth2.googleapis.com/token"), "");
    }

    // --- generate_cache_key tests ---

    #[test]
    fn test_cache_key_identity_token_with_audience() {
        let key = generate_cache_key("identity_token", Some("https://my-service.run.app"), None);
        assert_eq!(key, "id_token:https://my-service.run.app");
    }

    #[test]
    fn test_cache_key_identity_token_no_audience() {
        let key = generate_cache_key("identity_token", None, None);
        assert_eq!(key, "id_token:");
    }

    #[test]
    fn test_cache_key_access_token_with_scope() {
        let key = generate_cache_key(
            "access_token",
            None,
            Some("https://www.googleapis.com/auth/cloud-platform"),
        );
        assert_eq!(
            key,
            "access_token:https://www.googleapis.com/auth/cloud-platform"
        );
    }

    #[test]
    fn test_cache_key_access_token_no_scope() {
        let key = generate_cache_key("access_token", None, None);
        assert_eq!(key, "access_token:");
    }

    #[test]
    fn test_cache_key_access_token_multiple_scopes() {
        let key = generate_cache_key(
            "access_token",
            None,
            Some("https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/compute"),
        );
        assert!(key.starts_with("access_token:"));
        assert!(key.contains("cloud-platform"));
        assert!(key.contains("compute"));
    }

    #[test]
    fn test_cache_key_different_types_no_collision() {
        let id_key = generate_cache_key("identity_token", Some("audience"), None);
        let access_key = generate_cache_key("access_token", None, Some("scope"));
        assert_ne!(id_key, access_key);
    }

    #[test]
    fn test_cache_key_different_audiences_no_collision() {
        let key1 = generate_cache_key("identity_token", Some("https://service-a.run.app"), None);
        let key2 = generate_cache_key("identity_token", Some("https://service-b.run.app"), None);
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_cache_key_different_scopes_no_collision() {
        let key1 = generate_cache_key("access_token", None, Some("scope-a"));
        let key2 = generate_cache_key("access_token", None, Some("scope-b"));
        assert_ne!(key1, key2);
    }

    // --- CachedToken serialization tests ---

    #[test]
    fn test_cached_token_roundtrip() {
        let token = CachedToken {
            token: "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.test".to_string(),
            exp: 1700000000,
        };
        let json = serde_json::to_string(&token).unwrap();
        let deserialized: CachedToken = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.token, token.token);
        assert_eq!(deserialized.exp, token.exp);
    }

    #[test]
    fn test_cached_token_empty_token_serializes() {
        let token = CachedToken {
            token: String::new(),
            exp: 0,
        };
        let json = serde_json::to_string(&token).unwrap();
        let deserialized: CachedToken = serde_json::from_str(&json).unwrap();
        assert!(deserialized.token.is_empty());
    }

    // --- Claims serialization tests ---

    #[test]
    fn test_claims_omits_none_target_audience() {
        let claims = Claims {
            iss: "test@test.iam.gserviceaccount.com".to_string(),
            sub: "test@test.iam.gserviceaccount.com".to_string(),
            aud: "https://oauth2.googleapis.com/token".to_string(),
            target_audience: None,
            scope: None,
            iat: 1000,
            exp: 2000,
        };
        let json = serde_json::to_string(&claims).unwrap();
        assert!(!json.contains("target_audience"));
        assert!(!json.contains("scope"));
    }

    #[test]
    fn test_claims_includes_target_audience_when_set() {
        let claims = Claims {
            iss: "test@test.iam.gserviceaccount.com".to_string(),
            sub: "test@test.iam.gserviceaccount.com".to_string(),
            aud: "https://oauth2.googleapis.com/token".to_string(),
            target_audience: Some("https://my-service.run.app".to_string()),
            scope: None,
            iat: 1000,
            exp: 2000,
        };
        let json = serde_json::to_string(&claims).unwrap();
        assert!(json.contains("target_audience"));
        assert!(json.contains("https://my-service.run.app"));
        assert!(!json.contains("scope"));
    }

    #[test]
    fn test_claims_includes_scope_when_set() {
        let claims = Claims {
            iss: "test@test.iam.gserviceaccount.com".to_string(),
            sub: "test@test.iam.gserviceaccount.com".to_string(),
            aud: "https://oauth2.googleapis.com/token".to_string(),
            target_audience: None,
            scope: Some("https://www.googleapis.com/auth/cloud-platform".to_string()),
            iat: 1000,
            exp: 2000,
        };
        let json = serde_json::to_string(&claims).unwrap();
        assert!(json.contains("scope"));
        assert!(json.contains("cloud-platform"));
        assert!(!json.contains("target_audience"));
    }

    #[test]
    fn test_claims_iss_equals_sub() {
        let email = "test@project.iam.gserviceaccount.com";
        let claims = Claims {
            iss: email.to_string(),
            sub: email.to_string(),
            aud: "https://oauth2.googleapis.com/token".to_string(),
            target_audience: None,
            scope: None,
            iat: 1000,
            exp: 2000,
        };
        let json: serde_json::Value = serde_json::to_value(&claims).unwrap();
        assert_eq!(json["iss"], json["sub"]);
    }
}
