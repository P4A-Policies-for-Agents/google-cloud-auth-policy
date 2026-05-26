// Copyright 2026 Salesforce, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod common;

use common::mock_responses::*;
use common::setup::*;
use pdk_test::pdk_test;

/// Test that a token endpoint error returns 500 to the client
#[pdk_test]
async fn token_endpoint_error_returns_500() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    // Mock token endpoint returning an error
    mock_token_endpoint_error(&mock_server, 400, &token_error_response()).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 500);

    Ok(())
}

/// Test that a token endpoint returning invalid JSON returns 500
#[pdk_test]
async fn token_endpoint_invalid_json_returns_500() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    // Mock token endpoint returning invalid JSON
    mock_token_endpoint(&mock_server, "not-valid-json").await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 500);

    Ok(())
}

/// Test that a token endpoint returning empty id_token returns 500
#[pdk_test]
async fn token_endpoint_empty_token_returns_500() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    // Mock token endpoint returning empty id_token
    mock_token_endpoint(&mock_server, &id_token_response("")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 500);

    Ok(())
}
