// Copyright 2026 Salesforce, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod common;

use common::mock_responses::*;
use common::setup::*;
use pdk_test::pdk_test;

/// Test identity token flow: token endpoint is called, upstream receives Bearer token
#[pdk_test]
async fn identity_token_passthrough() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    // Mock the Google OAuth2 token endpoint returning an ID token
    mock_token_endpoint(&mock_server, &id_token_response("mock-id-token-12345")).await;

    // Mock the upstream backend
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// Test identity token flow with explicit target audience
#[pdk_test]
async fn identity_token_with_target_audience() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://custom-audience.example.com"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &id_token_response("mock-id-token-audience")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// Test identity token flow without explicit target audience (derives from upstream)
#[pdk_test]
async fn identity_token_without_target_audience() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &id_token_response("mock-id-token-derived")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 200);

    Ok(())
}
