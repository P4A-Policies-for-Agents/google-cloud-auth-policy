// Copyright 2026 Salesforce, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod common;

use common::mock_responses::*;
use common::setup::*;
use pdk_test::pdk_test;

/// Test access token flow with scope parameter
#[pdk_test]
async fn access_token_with_scope() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "access_token",
            "scope": "https://www.googleapis.com/auth/cloud-platform"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &access_token_response("mock-access-token-123")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// Test access token flow with multiple scopes (space-separated)
#[pdk_test]
async fn access_token_with_multiple_scopes() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "access_token",
            "scope": "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/compute"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &access_token_response("mock-multi-scope-token")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// Test access token flow without scope returns 500
#[pdk_test]
async fn access_token_without_scope_returns_500() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "access_token"
        }))
        .await?;

    // No mock needed - should fail before reaching token endpoint
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 500);

    Ok(())
}

/// Test access token flow with empty scope returns 500
#[pdk_test]
async fn access_token_with_empty_scope_returns_500() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "access_token",
            "scope": "   "
        }))
        .await?;

    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 500);

    Ok(())
}
