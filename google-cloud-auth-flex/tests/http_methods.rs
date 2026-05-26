// Copyright 2026 Salesforce, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

mod common;

use common::mock_responses::*;
use common::setup::*;
use pdk_test::pdk_test;

/// Test that GET requests are processed (token injected)
#[pdk_test]
async fn get_request_injects_token() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &id_token_response("mock-token-get")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let response = reqwest::get(format!("{flex_url}/hello")).await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// Test that POST requests are processed (token injected)
#[pdk_test]
async fn post_request_injects_token() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &id_token_response("mock-token-post")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let client = reqwest::Client::new();
    let response = client
        .post(format!("{flex_url}/hello"))
        .header("content-type", "application/json")
        .body(r#"{"data":"test"}"#)
        .send()
        .await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// Test that PUT requests are processed (token injected)
#[pdk_test]
async fn put_request_injects_token() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &id_token_response("mock-token-put")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let client = reqwest::Client::new();
    let response = client
        .put(format!("{flex_url}/hello"))
        .header("content-type", "application/json")
        .body(r#"{"data":"test"}"#)
        .send()
        .await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// Test that DELETE requests are processed (token injected)
#[pdk_test]
async fn delete_request_injects_token() -> anyhow::Result<()> {
    let (_composite, flex_url, mock_server) =
        setup_test(serde_json::json!({
            "tokenType": "identity_token",
            "targetAudience": "https://my-service.run.app"
        }))
        .await?;

    mock_token_endpoint(&mock_server, &id_token_response("mock-token-delete")).await;
    mock_backend(&mock_server, "/hello", "World!").await;

    let client = reqwest::Client::new();
    let response = client
        .delete(format!("{flex_url}/hello"))
        .send()
        .await?;
    assert_eq!(response.status(), 200);

    Ok(())
}
