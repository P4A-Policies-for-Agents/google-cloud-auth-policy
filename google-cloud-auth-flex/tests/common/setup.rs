// Copyright 2026 Salesforce, Inc. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use httpmock::MockServer;
use pdk_test::port::Port;
use pdk_test::services::flex::{ApiConfig, Flex, FlexConfig, PolicyConfig};
use pdk_test::services::httpmock::{HttpMock, HttpMockConfig};
use pdk_test::TestComposite;

use super::{COMMON_CONFIG_DIR, POLICY_DIR, POLICY_NAME};

// Omni Gateway port for the internal test network
const FLEX_PORT: Port = 8081;

// Default test values for service account credentials
const TEST_CLIENT_EMAIL: &str = "test@test-project.iam.gserviceaccount.com";
const TEST_PRIVATE_KEY_ID: &str = "dummy1234567890abcdef1234567890abcdef123456";

// This is a test-only RSA private key in PKCS#8 format - NOT used in any real environment
// Uses escaped \\n (literal backslash-n) instead of actual newlines, matching how Omni Gateway
// stores PEM keys in YAML configuration. The normalize_private_key function handles unescaping.
const TEST_PRIVATE_KEY: &str = "-----BEGIN PRIVATE KEY-----\\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCmYAZfM2h7IoWY\\nAU+1P0n/LE44BYQk2Ob1CzvmNo+x8sMxxjky7xhPXNsSwhvamszgyR+shfGdn8bb\\n6zj7nFt56h0tbsPC5EBAfzwdT0ev8j58ARQ8j8HKzkBzb3E1N8QTGhyKp1Eg/gTs\\nvGgpDqt5l3iI7OI5pS1CmYYJuVVUBb2yZRpVVMVLozE476VABI5rZ5AYSWJKYvJW\\njBSE9U3vk3XN+6YKImFL0OqUjuNI+7VzXtzmaEooRMsDMjsyrSyfmp1r0tZ2Xj8I\\nINISlwgouT5o3oKyKdfVmXvwP2mj9KjpWwI+fJgDetBpTB1DzKpzmZCOt+O51jcs\\nnM47GOUTAgMBAAECggEAD6G3B4vPdb5FGgaJhCh5ndl+UeImy8V7UauoCZW3w4rh\\nDxSmPCRdvtslFCqbrlrcBASxjqaZEGu6JeCAXpeOurIl4qZlCzMh3E14CvLvc9cJ\\nSuJZEeWZ2iGtyYq/crYWHItYAij9ROHI+assCCuCLe7u2sKS8MKVsYu2HcTFgRrQ\\nKBku9CLS0bawE8ZeqwI/vCObBclmAGqrXNCHpSD15ubFU8GDDeYC3pCTwRppQ15b\\nahs3MYLZx9Q/4qGZcQkyLImQSyX2n5J/UNP1T2dkWwlMIbdwznXg4ejyOsH1bJeW\\nnYSbYmPxrnGSdUhG/ArMFkdjlTHxXZ6wUXMSg3tpgQKBgQDYgNyVHjTsB+3q3ikl\\nwhZ6XRfbKjErDBfFjzRqTEG2hIy+29CSgondY1BOZ+8o2GmitOHs0eGXA35cySbc\\n/yilqTjP4kr5LuqKTsUy2gGDhxbSvRMlXWOqnsR1DLrCRyLfIiXJoS+qCGOBcPL7\\nqjfbRM9w0UhXRAwQICJDrrLLkwKBgQDEuhLBkcSSaymscb95Yqj4VG9MGjWTpvPQ\\nRjbH0Qdyloxj+zezyRL8KWIEpUTEXVZGsagZ7+WACkUEu/0ax/+KMhMGUf8HWhKc\\niNP/XqNKHfrYI/b/NXB/FbQn5Bz6aDs8QFlf/IPeT8T4/5fgyqDhrj1bEICM6jLC\\nM7r2tFBwgQKBgEgOe1vV9d8otHKbBi7e7gRDv5Dd9gdRuwexpcxLHQPWEdHj7wMU\\nFzZru2qdBOgfPuk8MoVTRTWxn/jZqembsreQHqxxsGpGxyDJHrDSBfb0mxAAhcLF\\n1koPFWuvlOjcLCr/fnwg/XAl4phOM1C3UmfT+wadYOpKZ4lmaIEGP9OpAoGBAKr7\\nDlIu3ypi+VVnh4N4vGMY/6KlJOuvrzjVzcbdZhuxvVMohME9gcKoNQjUm3APr2zB\\n+9iPKGighFwZB2K/cNorq11S5tT89DAYvCi3mDRS2jIBECu/xoat1mbVXFpHPTSg\\nuQ0z62jM6+V+QAKgGjQLvEfpj9DpvDQNwfGpxkABAoGBANgJQ+/fa9u308c67m6o\\nxSQk7AbDSo8ew5NxsEaIMKXUeRGx8irtAcMVNhRMKShbmcCHsHMF7J56NRTpkrir\\n8FENdzi4jMdRlp+uAioRKaTkt+NpYIfjFjC/vq8IsL8ntfyNma8JcGSXU8YV/hgm\\nLS0jAhu92ogKqG+Hq0C4+kuE\\n-----END PRIVATE KEY-----";

/// Builds a PolicyConfig with defaults merged with the provided overrides.
pub fn build_policy_config(
    httpmock_config: &HttpMockConfig,
    overrides: serde_json::Value,
) -> PolicyConfig {
    let mut config = serde_json::json!({
        "tokenType": "identity_token",
        "clientEmail": TEST_CLIENT_EMAIL,
        "privateKey": TEST_PRIVATE_KEY,
        "privateKeyId": TEST_PRIVATE_KEY_ID,
        "tokenUri": format!("http://{}:{}/token", httpmock_config.hostname(), httpmock_config.port()),
    });

    if let serde_json::Value::Object(overrides_map) = overrides {
        if let serde_json::Value::Object(ref mut config_map) = config {
            for (k, v) in overrides_map {
                config_map.insert(k, v);
            }
        }
    }

    PolicyConfig::builder()
        .name(POLICY_NAME)
        .configuration(config)
        .build()
}

/// Sets up the test environment with Omni Gateway, HttpMock backend, and policy configuration.
/// Returns (TestComposite, flex_url, MockServer).
pub async fn setup_test(
    config_overrides: serde_json::Value,
) -> anyhow::Result<(TestComposite, String, MockServer)> {
    // Configure an HttpMock service (serves as both backend and token endpoint)
    let httpmock_config = HttpMockConfig::builder()
        .port(80)
        .version("latest")
        .hostname("backend")
        .build();

    let policy_config = build_policy_config(&httpmock_config, config_overrides);

    let api_config = ApiConfig::builder()
        .name("myApi")
        .upstream(&httpmock_config)
        .path("/")
        .port(FLEX_PORT)
        .policies([policy_config])
        .build();

    let flex_config = FlexConfig::builder()
        .version("1.12.1")
        .hostname("local-flex")
        .with_api(api_config)
        .config_mounts([(POLICY_DIR, "policy"), (COMMON_CONFIG_DIR, "common")])
        .build();

    let composite = TestComposite::builder()
        .with_service(flex_config)
        .with_service(httpmock_config)
        .build()
        .await?;

    let flex: Flex = composite.service()?;
    let flex_url = flex.external_url(FLEX_PORT).unwrap();

    let httpmock: HttpMock = composite.service()?;
    let mock_server = MockServer::connect_async(httpmock.socket()).await;

    Ok((composite, flex_url, mock_server))
}

/// Registers a mock for the Google OAuth2 token endpoint returning an ID token
pub async fn mock_token_endpoint(mock_server: &MockServer, response_body: &str) {
    mock_server
        .mock_async(|when, then| {
            when.path_contains("/token");
            then.status(200)
                .header("content-type", "application/json")
                .body(response_body);
        })
        .await;
}

/// Registers a mock for the Google OAuth2 token endpoint returning an error
#[allow(dead_code)]
pub async fn mock_token_endpoint_error(mock_server: &MockServer, status: u16, response_body: &str) {
    mock_server
        .mock_async(|when, then| {
            when.path_contains("/token");
            then.status(status)
                .header("content-type", "application/json")
                .body(response_body);
        })
        .await;
}

/// Registers a mock for the upstream backend
pub async fn mock_backend(mock_server: &MockServer, path: &str, response_body: &str) {
    mock_server
        .mock_async(|when, then| {
            when.path_contains(path);
            then.status(200).body(response_body);
        })
        .await;
}
