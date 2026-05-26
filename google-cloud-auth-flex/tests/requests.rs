// Copyright 2026 Salesforce, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod common;

use common::mock_responses::*;
use common::setup::*;
use pdk_test::pdk_test;

/// Basic integration test: identity token flow with token endpoint mock
#[pdk_test]
async fn hello() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &id_token_response("mock-id-token")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// Test access token flow with scope parameter
#[pdk_test]
async fn access_token_flow() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "access_token",
            "scope": "https://www.googleapis.com/auth/cloud-platform"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &access_token_response("mock-access-token")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 200);

    Ok(())
}
