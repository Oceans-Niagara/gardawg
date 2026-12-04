pub mod audit;
pub mod analyzer;
pub mod budgets;
pub mod chaos;
pub mod config;
pub mod fix;
pub mod gate;
pub mod mcp;
pub mod physics;
pub mod proxy;
pub mod sarif;
pub mod scaffold;
pub mod verify;

use crate::config::GardawgConfig;
use crate::physics::LinkProfile;
use crate::sarif::Finding;
use std::path::Path;

/// Extension points implemented by commercial editions (e.g. `gardawg-pro`).
/// The Apache-2.0 open-source binary uses `OpenEditionHooks` (no-ops).
pub trait EditionHooks: Send + Sync {
    /// Extra AST findings / custom rules (`[agents].custom_rules`).
    fn extra_ast_findings(
        &self,
        _path: &Path,
        _source: &str,
        _cfg: &GardawgConfig,
    ) -> Vec<Finding> {
        Vec::new()
    }

    /// Extra physical-layer link profiles (e.g. custom `profiles.toml`).
    fn extra_link_profiles(
        &self,
        _custom_path: Option<&Path>,
    ) -> Result<Vec<LinkProfile>, String> {
        Ok(Vec::new())
    }

    /// Optional SARIF organization audit header stamp.
    fn sarif_org_stamp(&self) -> Option<String> {
        None
    }
}

/// Default no-op hooks for the Apache-2.0 CLI.
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenEditionHooks;

impl EditionHooks for OpenEditionHooks {}
