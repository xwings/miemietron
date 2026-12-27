//! In place of the TUN on Windows, where it would take a driver of its own.

use std::sync::Arc;

use tracing::error;

use crate::config::MiemieConfig;
use crate::conn::ConnectionManager;

#[derive(Default)]
pub struct Tun;

impl Tun {
    pub async fn update(&mut self, config: &MiemieConfig, _: &Arc<ConnectionManager>) {
        if config.tun.enable {
            error!("Start TUN listening error: not supported on current platform");
        }
    }

    pub async fn close(&mut self) {}
}
