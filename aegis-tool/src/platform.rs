use std::fs;

#[cfg(target_os = "macos")]
use std::process::Command;

use aegis_dto::platform::{Architecture, HostPlatform, OperatingSystem};
use anyhow::{Context, Result, bail, ensure};

pub(crate) fn detect() -> Result<HostPlatform> {
    identify(
        std::env::consts::OS,
        std::env::consts::ARCH,
        if cfg!(target_os = "linux") {
            Some(fs::read_to_string("/etc/os-release").context("read operating system identity")?)
        } else {
            None
        }
        .as_deref(),
    )
}

pub(crate) fn identify(
    kernel: &str,
    architecture: &str,
    os_release: Option<&str>,
) -> Result<HostPlatform> {
    let operating_system = match kernel {
        "macos" | "Darwin" => OperatingSystem::MacOs,
        "linux" | "Linux" => {
            let release = os_release.context("missing Linux operating system identity")?;
            let field = |prefix| {
                release
                    .lines()
                    .rev()
                    .find_map(|line| line.trim().strip_prefix(prefix))
                    .unwrap_or_default()
                    .trim_matches(['"', '\''])
            };
            let id = field("ID=");
            let like = field("ID_LIKE=");
            std::iter::once(id)
                .chain(like.split_ascii_whitespace())
                .find_map(|candidate| match candidate {
                    "ubuntu" => Some(OperatingSystem::Ubuntu),
                    "arch" => Some(OperatingSystem::ArchLinux),
                    _ => None,
                })
                .with_context(|| format!("unsupported Linux distribution {id} (ID_LIKE={like})"))?
        }
        _ => bail!("unsupported operating system `{kernel}`"),
    };
    let architecture = match architecture {
        "x86_64" => Architecture::X86_64,
        "aarch64" | "arm64" => Architecture::Aarch64,
        _ => bail!("unsupported architecture `{architecture}`"),
    };
    HostPlatform {
        operating_system,
        architecture,
    }
    .validate()
}

pub const LINUX_FAMILY_SCRIPT: &str = include_str!("../assets/linux-family.sh");

pub(crate) const IDENTIFICATION_SCRIPT: &str = concat!(
    r#"
printf 'PLATFORM_KERNEL=%s\n' "$(uname -s)"
printf 'PLATFORM_ARCH=%s\n' "$(uname -m)"
if [ "$(uname -s)" = Linux ]; then
"#,
    include_str!("../assets/linux-family.sh"),
    r#"
    printf 'PLATFORM_DISTRO=%s\n' "$aegis_distro"
fi
"#
);

pub(crate) fn parse_identification(output: &str) -> Result<HostPlatform> {
    let fields = output
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect::<std::collections::BTreeMap<_, _>>();
    identify(
        fields
            .get("PLATFORM_KERNEL")
            .context("platform probe omitted kernel")?,
        fields
            .get("PLATFORM_ARCH")
            .context("platform probe omitted architecture")?,
        fields
            .get("PLATFORM_DISTRO")
            .map(|distro| format!("ID={distro}"))
            .as_deref(),
    )
}

pub(crate) fn boot_id() -> Result<String> {
    #[cfg(target_os = "linux")]
    let value = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("failed to read kernel boot ID")?;
    #[cfg(target_os = "macos")]
    let value = {
        let output = crate::command::run_capture(
            Command::new("/usr/sbin/sysctl").args(["-n", "kern.bootsessionuuid"]),
        )?;
        ensure!(
            output.status.success(),
            "failed to read kernel boot ID: {}",
            output.stderr.trim()
        );
        output.stdout
    };
    let value = value.trim();
    ensure!(
        uuid::Uuid::parse_str(value).is_ok(),
        "kernel boot ID is not a UUID"
    );
    Ok(value.to_owned())
}

pub(crate) fn bird_config_path(platform: HostPlatform) -> Result<&'static str> {
    match platform.operating_system {
        OperatingSystem::Ubuntu => Ok("/etc/bird/bird.conf"),
        OperatingSystem::ArchLinux => Ok("/etc/bird.conf"),
        OperatingSystem::MacOs => bail!("BIRD configuration is only used on Linux"),
    }
}

#[cfg(target_os = "linux")]
pub(crate) const SYSTEM_BINARY_PATH: &str = "/usr/local/bin/aegis";
#[cfg(target_os = "macos")]
pub(crate) const SYSTEM_BINARY_PATH: &str = "/Library/PrivilegedHelperTools/aegis";

pub(crate) const fn system_binary_path(platform: HostPlatform) -> &'static str {
    match platform.operating_system {
        OperatingSystem::MacOs => "/Library/PrivilegedHelperTools/aegis",
        OperatingSystem::Ubuntu | OperatingSystem::ArchLinux => "/usr/local/bin/aegis",
    }
}

pub(crate) const BINARY_SHELL_ASSIGNMENT: &str = "case $(uname -s) in Darwin) system_aegis=/Library/PrivilegedHelperTools/aegis ;; Linux) system_aegis=/usr/local/bin/aegis ;; *) exit 1 ;; esac";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_native_targets() {
        assert_eq!(
            identify("Linux", "x86_64", Some("ID=arch\n"))
                .unwrap()
                .operating_system,
            OperatingSystem::ArchLinux
        );
        assert_eq!(
            identify("Darwin", "arm64", None).unwrap().architecture,
            Architecture::Aarch64
        );
        assert!(identify("Linux", "x86_64", Some("ID=debian\n")).is_err());
        assert!(identify("Darwin", "i386", None).is_err());
    }

    #[test]
    fn local_and_shell_detection_agree_on_distribution_families() {
        use OperatingSystem::{ArchLinux, Ubuntu};
        for (release, expected) in [
            ("ID=omarchy\nID_LIKE=arch", Some(ArchLinux)),
            ("ID='mint'\nID_LIKE=\"debian ubuntu\"", Some(Ubuntu)),
            ("ID=ubuntu\nID_LIKE=arch", Some(Ubuntu)),
            ("ID=manjaro\nID_LIKE='arch ubuntu'", Some(ArchLinux)),
            ("ID=unknown\nID_LIKE='archlinux debian'", None),
            ("ID=unknown", None),
        ] {
            assert_eq!(
                identify("Linux", "x86_64", Some(release))
                    .ok()
                    .map(|p| p.operating_system),
                expected
            );
            let script = LINUX_FAMILY_SCRIPT.replace(". /etc/os-release", release);
            let output = std::process::Command::new("/bin/bash")
                .args([
                    "-ceu",
                    &format!("{script}\necho PLATFORM_DISTRO=$aegis_distro"),
                ])
                .env("ID_LIKE", "arch")
                .output()
                .unwrap();
            assert_eq!(output.status.success(), expected.is_some(), "{release}");
            if output.status.success() {
                let result = format!(
                    "PLATFORM_KERNEL=Linux\nPLATFORM_ARCH=x86_64\n{}",
                    String::from_utf8(output.stdout).unwrap()
                );
                assert_eq!(
                    Some(parse_identification(&result).unwrap().operating_system),
                    expected
                );
            }
        }
    }
}
