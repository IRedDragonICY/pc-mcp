use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use pc_core::{MountMode, PcConfig};

use crate::CliResult;

/// Parameters for generating a hardened systemd user service unit for PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUnitConfig {
    pub binary_path: PathBuf,
    pub config_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub read_write_paths: Vec<PathBuf>,
    pub working_directory: Option<PathBuf>,
}

impl SystemdUnitConfig {
    /// Builds a `SystemdUnitConfig` from the active `PcConfig`, including `data_dir`
    /// and all `ReadWrite` workspace mounts in `ReadWritePaths`.
    pub fn from_pc_config(
        binary_path: PathBuf,
        config_path: Option<PathBuf>,
        config: &PcConfig,
    ) -> Self {
        let mut rw_paths = Vec::new();
        rw_paths.push(config.data_dir.clone());
        for mount in &config.workspaces {
            if mount.mode == MountMode::ReadWrite {
                rw_paths.push(mount.path.clone());
            }
        }
        Self {
            binary_path,
            config_path,
            data_dir: config.data_dir.clone(),
            read_write_paths: rw_paths,
            working_directory: Some(config.data_dir.clone()),
        }
    }
}

/// Returns the default user systemd unit path (`~/.config/systemd/user/pc.service`).
pub fn default_unit_path() -> CliResult<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Ok(PathBuf::from(xdg)
            .join("systemd")
            .join("user")
            .join("pc.service"));
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "neither XDG_CONFIG_HOME nor HOME is set".to_string())?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("systemd")
        .join("user")
        .join("pc.service"))
}

/// Renders a hardened systemd user unit file for `pc up`.
pub fn render_unit(cfg: &SystemdUnitConfig) -> String {
    let mut exec_parts = vec![quote_systemd_arg(&cfg.binary_path)];
    if let Some(ref config_path) = cfg.config_path {
        exec_parts.push("--config".to_string());
        exec_parts.push(quote_systemd_arg(config_path));
    }
    exec_parts.push("up".to_string());
    let exec_start = exec_parts.join(" ");

    let mut unique_rw: BTreeSet<String> = BTreeSet::new();
    unique_rw.insert(quote_systemd_arg(&cfg.data_dir));
    for path in &cfg.read_write_paths {
        unique_rw.insert(quote_systemd_arg(path));
    }
    let rw_line = unique_rw.into_iter().collect::<Vec<_>>().join(" ");

    let working_dir_line = cfg
        .working_directory
        .as_ref()
        .map(|dir| format!("WorkingDirectory={}\n", quote_systemd_arg(dir)))
        .unwrap_or_default();

    format!(
        "[Unit]\n\
         Description=PC Remote MCP & Computer Use Bridge\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         {working_dir_line}\
         ExecStart={exec_start}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         TimeoutStopSec=15\n\
         \n\
         # Zero-Trust Sandboxing\n\
         NoNewPrivileges=yes\n\
         PrivateTmp=yes\n\
         ProtectSystem=strict\n\
         ReadWritePaths={rw_line}\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectControlGroups=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         \n\
         [Install]\n\
         WantedBy=default.target\n"
    )
}

/// Writes the hardened systemd unit file and optionally runs `systemctl --user daemon-reload`
/// and `enable --now`.
pub fn install_user_service(
    cfg: &SystemdUnitConfig,
    unit_path: &Path,
    enable_now: bool,
) -> CliResult<Vec<String>> {
    let parent = unit_path
        .parent()
        .ok_or_else(|| "systemd unit path has no parent directory".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;

    let rendered = render_unit(cfg);
    std::fs::write(unit_path, &rendered)
        .map_err(|err| format!("failed to write systemd unit to {}: {err}", unit_path.display()))?;

    let mut notes = vec![format!("Wrote hardened unit to {}", unit_path.display())];

    match Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output()
    {
        Ok(out) if out.status.success() => {
            notes.push("Ran `systemctl --user daemon-reload`".to_string());
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            notes.push(format!(
                "Warning: `systemctl --user daemon-reload` exited with {}: {}",
                out.status, stderr
            ));
        }
        Err(err) => {
            notes.push(format!(
                "Note: skipped `systemctl --user daemon-reload` ({err})"
            ));
            return Ok(notes);
        }
    }

    if enable_now {
        let out = Command::new("systemctl")
            .args(["--user", "enable", "--now", "pc.service"])
            .output()
            .map_err(|err| {
                format!("failed to execute `systemctl --user enable --now pc.service`: {err}")
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!(
                "`systemctl --user enable --now pc.service` failed ({}): {}",
                out.status, stderr
            ));
        }
        notes.push("Enabled and started `pc.service`".to_string());
    } else {
        notes.push("Run `systemctl --user enable --now pc.service` to start it".to_string());
    }

    Ok(notes)
}

fn quote_systemd_arg(path: &Path) -> String {
    let s = path.display().to_string();
    if s.chars().any(|c| c.is_whitespace() || c == '"' || c == '\\') {
        let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pc_core::WorkspaceMount;

    #[test]
    fn renders_hardened_systemd_unit_with_required_directives() {
        let cfg = SystemdUnitConfig {
            binary_path: PathBuf::from("/usr/local/bin/pc"),
            config_path: Some(PathBuf::from("/home/alice/.config/pc/config.toml")),
            data_dir: PathBuf::from("/home/alice/.local/share/pc"),
            read_write_paths: vec![
                PathBuf::from("/home/alice/.local/share/pc"),
                PathBuf::from("/home/alice/projects/repo"),
            ],
            working_directory: Some(PathBuf::from("/home/alice/.local/share/pc")),
        };

        let unit = render_unit(&cfg);

        assert!(unit.contains("NoNewPrivileges=yes"));
        assert!(unit.contains("PrivateTmp=yes"));
        assert!(unit.contains("ProtectSystem=strict"));
        assert!(unit.contains(
            "ReadWritePaths=/home/alice/.local/share/pc /home/alice/projects/repo"
        ));
        assert!(unit.contains(
            "ExecStart=/usr/local/bin/pc --config /home/alice/.config/pc/config.toml up"
        ));
        assert!(unit.contains("WantedBy=default.target"));
    }

    #[test]
    fn excludes_read_only_workspaces_from_read_write_paths() {
        let mut pc_cfg = PcConfig::default();
        pc_cfg.data_dir = PathBuf::from("/var/lib/pc");
        pc_cfg.workspaces = vec![
            WorkspaceMount {
                alias: "docs".to_string(),
                path: PathBuf::from("/srv/docs"),
                mode: MountMode::ReadOnly,
            },
            WorkspaceMount {
                alias: "code".to_string(),
                path: PathBuf::from("/srv/my code"),
                mode: MountMode::ReadWrite,
            },
        ];

        let unit_cfg = SystemdUnitConfig::from_pc_config(
            PathBuf::from("/usr/bin/pc"),
            None,
            &pc_cfg,
        );
        let unit = render_unit(&unit_cfg);

        assert!(unit.contains("ExecStart=/usr/bin/pc up"));
        assert!(unit.contains("\"/srv/my code\""));
        assert!(unit.contains("/var/lib/pc"));
        assert!(!unit.contains("/srv/docs"));
    }
}
