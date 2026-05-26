// Copyright 2026 Salesforce, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/// Returns a Google OAuth2 ID token response JSON string
#[allow(dead_code)]
pub fn id_token_response(token: &str) -> String {
    serde_json::json!({
        "id_token": token
    })
    .to_string()
}

/// Returns a Google OAuth2 access token response JSON string
#[allow(dead_code)]
pub fn access_token_response(token: &str) -> String {
    serde_json::json!({
        "access_token": token,
        "expires_in": 3600,
        "token_type": "Bearer"
    })
    .to_string()
}

/// Returns a Google OAuth2 error response JSON string
#[allow(dead_code)]
pub fn token_error_response() -> String {
    serde_json::json!({
        "error": "invalid_grant",
        "error_description": "Invalid JWT Signature."
    })
    .to_string()
}
