use std::collections::BTreeMap;

#[cfg(target_os = "linux")]
use anyhow::Result;
use serde::Serialize;

use super::peer_overlay_name;

pub(crate) const SCRIPT: &str = include_str!("../../assets/mesh-firewall.py");

#[derive(Debug, Serialize)]
pub(crate) struct Mesh {
    interface: String,
    listen: Option<u16>,
    overlays: BTreeMap<String, String>,
}

impl Mesh {
    pub(crate) fn new<'a>(
        interface: &str,
        listen: Option<u16>,
        peers: impl Iterator<Item = (&'a aegis_dto::HostId, &'a str)>,
    ) -> Self {
        Self {
            interface: interface.to_owned(),
            listen,
            overlays: peers
                .map(|(id, key)| (peer_overlay_name(id), key.to_owned()))
                .collect(),
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn apply(meshes: &[Mesh]) -> Result<()> {
    let output = capulus::process::CaptureOptions {
        timeout: std::time::Duration::from_secs(20),
        ..Default::default()
    }
    .validate()?
    .run(
        std::process::Command::new("/usr/bin/python3").args([
            "-I",
            "-",
            &serde_json::to_string(meshes)?,
        ]),
        Some(SCRIPT.as_bytes()),
    )?;
    anyhow::ensure!(
        output.status.success(),
        "mesh firewall reconciliation failed ({}): {}",
        output.status,
        output.stderr.trim()
    );
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn unreachable(meshes: &[Mesh]) -> Result<std::collections::BTreeSet<String>> {
    let probe = capulus::process::CaptureOptions {
        timeout: std::time::Duration::from_secs(3),
        max_output_bytes: 1024 * 1024,
        ..Default::default()
    }
    .validate()?;
    let run = |program: &str, args: &[&str]| -> Result<String> {
        let output = probe.run(std::process::Command::new(program).args(args), None)?;
        anyhow::ensure!(
            output.status.success(),
            "{program}: {}",
            output.stderr.trim()
        );
        Ok(output.stdout)
    };
    let neighbors = run("birdc", &["-r", "show babel neighbors"])?;
    if !neighbors.contains("65535") {
        return Ok(Default::default());
    }
    let handshakes = run("wg", &["show", "all", "latest-handshakes"])?;
    Ok(blocked_overlays(
        meshes,
        &neighbors,
        &handshakes,
        super::now_unix(),
    ))
}

#[cfg(any(target_os = "linux", test))]
fn blocked_overlays(
    meshes: &[Mesh],
    neighbors: &str,
    handshakes: &str,
    now: u64,
) -> std::collections::BTreeSet<String> {
    let live = handshakes
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let pair = (fields.next()?, fields.next()?);
            let stamp = fields.next()?.parse::<u64>().ok()?;
            (stamp > 0 && stamp <= now && now - stamp <= 180).then_some(pair)
        })
        .collect::<std::collections::BTreeSet<_>>();
    neighbors
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            fields.next()?.parse::<std::net::Ipv6Addr>().ok()?;
            let name = fields.next()?;
            (fields.next()? == "65535"
                && meshes.iter().any(|mesh| {
                    mesh.overlays
                        .get(name)
                        .is_some_and(|key| live.contains(&(mesh.interface.as_str(), key.as_str())))
                }))
            .then(|| name.to_owned())
        })
        .collect()
}

#[test]
fn infinite_metrics_must_match_recent_handshakes_on_the_same_mesh() {
    let mesh = Mesh {
        interface: "wg-aegis".into(),
        listen: None,
        overlays: BTreeMap::from([("agxe137caf48d".into(), "peer".into())]),
    };
    let neighbors = "fe80::68e2:50ff:fee9:4334 agxe137caf48d  65535  2  16  1.020 No 0.000";
    let check =
        |rows: &str, wg: &str| blocked_overlays(std::slice::from_ref(&mesh), rows, wg, 1000);
    assert!(check(neighbors, "wg-aegis peer 990").contains("agxe137caf48d"));
    for row in [
        "wg-other peer 999",
        "wg-aegis other 999",
        "wg-aegis peer 0",
        "wg-aegis peer 700",
    ] {
        assert!(check(neighbors, row).is_empty());
    }
    assert!(check(&neighbors.replace("65535", "96"), "wg-aegis peer 990").is_empty());
}
