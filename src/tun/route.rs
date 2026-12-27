use std::process::Stdio;

use anyhow::{Context, Result};
use ipnet::IpNet;
use tokio::io::AsyncWriteExt;
use tracing::info;

use crate::config::TunConfig;

/// Set up routing rules to direct traffic through the TUN device.
pub async fn setup_routes(config: &TunConfig) -> Result<()> {
    let table = config.ip_route2_table_index.to_string();
    let dev = &config.device;
    let mark = "0x162";

    // mihomo compat: sing-tun's BuildAutoRouteRanges leaves these networks out
    // of the table. With `throw` a lookup goes on with the next rule, as if they
    // were. Such routes outlast the device: a killed process leaves its own.
    let _ = run_ip(&["route", "flush", "table", &table, "type", "throw"]).await;
    let excluded = IpNet::aggregate(&config.route_exclude_address);
    let excluded = excluded.iter().filter(|network| network.addr().is_ipv4());
    // One process for all of them: there may be thousands. The table comes first, as
    // `ip` takes a line for whole that is cut off when this process ends.
    let routes = excluded.map(|network| format!("route add table {table} throw {network}\n"));
    run_ip_with(&["-force", "-batch", "-"], &routes.collect::<String>()).await?;
    run_ip(&["route", "add", "default", "dev", dev, "table", &table]).await?;

    let rule_prio = config.ip_route2_rule_index.to_string();
    run_ip(&[
        "rule", "add", "not", "fwmark", mark, "table", &table, "priority", &rule_prio,
    ])
    .await?;

    let mark_prio = (config.ip_route2_rule_index - 1).to_string();
    run_ip(&[
        "rule", "add", "fwmark", mark, "lookup", "main", "priority", &mark_prio,
    ])
    .await?;

    info!("Routes configured: table={}, mark={}", table, mark);
    Ok(())
}

pub async fn cleanup_routes(config: &TunConfig) {
    let table = config.ip_route2_table_index.to_string();
    let mark = "0x162";

    let _ = run_ip(&["route", "flush", "table", &table, "type", "throw"]).await;
    // The default route goes with the device, unless that was there before.
    let dev = &config.device;
    let _ = run_ip(&["route", "del", "default", "dev", dev, "table", &table]).await;
    let _ = run_ip(&["rule", "del", "not", "fwmark", mark, "table", &table]).await;
    let _ = run_ip(&["rule", "del", "fwmark", mark, "lookup", "main"]).await;

    info!("Routes cleaned up");
}

async fn run_ip(args: &[&str]) -> Result<()> {
    run_ip_with(args, "").await
}

/// Run `ip` with something to read.
async fn run_ip_with(args: &[&str], input: &str) -> Result<()> {
    let mut ip = tokio::process::Command::new("ip")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = ip.stdin.take().context("no way to write to ip")?;
    let write = async move { stdin.write_all(input.as_bytes()).await };
    // What goes wrong it says itself.
    let (_, output) = tokio::join!(write, ip.wait_with_output());
    let output = output?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.contains("File exists") && !stderr.contains("No such process") {
            return Err(anyhow::anyhow!("ip {} failed: {}", args.join(" "), stderr));
        }
    }
    Ok(())
}
