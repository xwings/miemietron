use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A rule string from the config, e.g. "DOMAIN-SUFFIX,google.com,Proxy"
pub type RuleString = String;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RuleProviderConfig {
    #[serde(rename = "type")]
    pub provider_type: String,

    #[serde(default)]
    pub behavior: Option<String>,

    #[serde(default)]
    pub url: Option<String>,

    #[serde(default)]
    pub path: Option<String>,

    #[serde(
        default,
        deserialize_with = "super::proxy::deserialize_update_interval"
    )]
    pub interval: Option<u64>,

    #[serde(default)]
    pub format: Option<String>,

    /// The outbound to download through, whatever the rules say.
    #[serde(default)]
    pub proxy: Option<String>,

    /// Extra request headers for the download.
    #[serde(default)]
    pub header: HashMap<String, Vec<String>>,

    /// The most bytes to download; 0 for any number.
    #[serde(default)]
    pub size_limit: usize,

    /// The rules of an `inline` provider, and what stands in for a list that
    /// is not there yet.
    #[serde(default)]
    pub payload: Vec<String>,

    // Catch-all
    #[serde(flatten)]
    pub extra: HashMap<String, serde_yaml::Value>,
}
