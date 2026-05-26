use serde::Deserialize;
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(alias = "clientEmail")]
    pub client_email: String,
    #[serde(alias = "privateKey")]
    pub private_key: String,
    #[serde(alias = "privateKeyId")]
    pub private_key_id: String,
    #[serde(alias = "scope")]
    pub scope: Option<String>,
    #[serde(alias = "targetAudience")]
    pub target_audience: Option<String>,
    #[serde(alias = "tokenType")]
    pub token_type: String,
    #[serde(alias = "tokenUri", deserialize_with = "pdk::serde::deserialize_service")]
    pub token_uri: pdk::hl::Service,
}
#[pdk::hl::entrypoint_flex]
fn init(abi: &dyn pdk::flex_abi::api::FlexAbi) -> Result<(), anyhow::Error> {
    let config: Config = serde_json::from_slice(abi.get_configuration())
        .map_err(|err| {
            anyhow::anyhow!(
                "Failed to parse configuration '{}'. Cause: {}",
                String::from_utf8_lossy(abi.get_configuration()), err
            )
        })?;
    abi.service_create(config.token_uri)?;
    abi.setup()?;
    Ok(())
}
