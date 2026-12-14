#![forbid(unsafe_code)]

mod admin_ipc;
mod systemd;
mod tui;
mod tunnel;

use std::io::IsTerminal;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pc_auth::AuthService;
use pc_computer::ComputerEngine;
use pc_core::{
    AuditLogger, ComputerScope, MountMode, PcConfig, PcState, SecurityProfile, ShutdownSignal,
    StateStore, WorkspaceMount, pc_error, pc_info,
};
use pc_exec::ExecEngine;
use pc_mcp::McpServer;
use pc_workspace::WorkspaceEngine;

use crate::admin_ipc::{AdminClient, AdminContext, ensure_loopback, serve_admin};
use crate::systemd::{SystemdUnitConfig, default_unit_path, install_user_service, render_unit};
use crate::tunnel::{
    TunnelController, TunnelProvider, detect_providers, guide_instructions,
    verify_public_endpoint,
};

/// Zero-dependency result alias used across `pc-cli`.
pub type CliResult<T> = Result<T, String>;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP_TEXT: &str = "\
PC — Local Linux MCP & Computer Use Server
Run bare `pc` to start the daemon, auto-tunnel (when configured), and live TUI.

USAGE:
  pc [GLOBAL OPTIONS] [COMMAND] [COMMAND OPTIONS]

COMMANDS:
  up, start, serve, run        Start the Remote MCP HTTP daemon + live TUI (default)
  stdio                        Run zero-overhead local stdio MCP transport
  pair                         Mint a one-time 2-minute pairing code on the running daemon
  status, st                   Display live status from the running daemon
  jobs [cancel <job_id>]       List tracked background jobs or cancel a running job
  revoke                       Revoke all active OAuth sessions and tokens
  stop                         Gracefully stop the running daemon and close active tunnels
  pause                        Pause mutating writes and/or computer-use actions
  resume                       Resume paused writes and computer-use actions
  tui                          Attach the ANSI TUI dashboard to a running daemon
  doctor, check                Run configuration, connectivity, and tunnel diagnostics
  install, install-service,
  install-services, service    Generate and install a hardened systemd user service

GLOBAL OPTIONS:
  --config <path>              Path to PC TOML configuration file [env: PC_CONFIG]
  --admin-addr <addr>          Override loopback admin address [env: PC_ADMIN_ADDR]
  --enable-desktop             Enable desktop / computer-use tools [env: PC_ENABLE_DESKTOP]
  --enable-all-tools           Enable all tools [env: PC_ENABLE_ALL_TOOLS]
  --json                       Emit machine-readable JSON output where supported
  -h, --help                   Print help information
  -V, --version                Print version information

UP OPTIONS:
  --port <u16>                 Override MCP HTTP listen port
  --listen-mcp <addr>          Address for MCP HTTP server (default: 127.0.0.1:43871)
  --listen-admin <addr>        Address for loopback admin plane (default: 127.0.0.1:43872)
  --public-origin <url>        Public HTTPS origin (e.g. https://box.tail1234.ts.net)
  --tunnel <mode>              Tunnel mode: auto | tailscale | none
  --profile <profile>          Security profile: ro | standard | elevated
  --computer <scope>           Computer-use scope: off | observe | act
  --workspace <spec>           Mount workspace as alias=path[:ro|:rw] (repeatable)
  --no-tui                     Run headless without the embedded TUI
";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cli {
    config: Option<PathBuf>,
    admin_addr: Option<SocketAddr>,
    enable_desktop: bool,
    enable_all_tools: bool,
    json: bool,
    action: CliAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliAction {
    Help,
    Version,
    Run(Commands),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Commands {
    Up(UpArgs),
    Stdio(StdioArgs),
    Pair(PairArgs),
    Pause(PauseArgs),
    Resume,
    Revoke,
    Stop,
    Status,
    Jobs(JobsArgs),
    Tui,
    Doctor,
    InstallService(InstallServiceArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfileArg {
    Ro,
    Standard,
    Elevated,
}

impl ProfileArg {
    fn parse_str(value: &str) -> CliResult<Self> {
        match value.to_ascii_lowercase().as_str() {
            "ro" | "readonly" | "read-only" => Ok(Self::Ro),
            "standard" => Ok(Self::Standard),
            "elevated" => Ok(Self::Elevated),
            _ => Err(format!(
                "invalid --profile value '{value}'; expected one of: ro, standard, elevated"
            )),
        }
    }
}

impl From<ProfileArg> for SecurityProfile {
    fn from(value: ProfileArg) -> Self {
        match value {
            ProfileArg::Ro => SecurityProfile::ReadOnly,
            ProfileArg::Standard => SecurityProfile::Standard,
            ProfileArg::Elevated => SecurityProfile::Elevated,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComputerArg {
    Off,
    Observe,
    Act,
}

impl ComputerArg {
    fn parse_str(value: &str) -> CliResult<Self> {
        match value.to_ascii_lowercase().as_str() {
            "off" | "disabled" => Ok(Self::Off),
            "observe" => Ok(Self::Observe),
            "act" => Ok(Self::Act),
            _ => Err(format!(
                "invalid --computer value '{value}'; expected one of: off, observe, act"
            )),
        }
    }
}

impl From<ComputerArg> for ComputerScope {
    fn from(value: ComputerArg) -> Self {
        match value {
            ComputerArg::Off => ComputerScope::Disabled,
            ComputerArg::Observe => ComputerScope::Observe,
            ComputerArg::Act => ComputerScope::Act,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct UpArgs {
    port: Option<u16>,
    listen_mcp: Option<SocketAddr>,
    listen_admin: Option<SocketAddr>,
    public_origin: Option<String>,
    profile: Option<ProfileArg>,
    computer: Option<ComputerArg>,
    workspaces: Vec<String>,
    tunnel: Option<TunnelProvider>,
    no_tui: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct StdioArgs {
    profile: Option<ProfileArg>,
    computer: Option<ComputerArg>,
    workspaces: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PairArgs {
    profile: ProfileArg,
    computer: ComputerArg,
}

impl Default for PairArgs {
    fn default() -> Self {
        Self {
            profile: ProfileArg::Elevated,
            computer: ComputerArg::Act,
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct PauseArgs {
    computer_only: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct JobsArgs {
    cancel: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct InstallServiceArgs {
    dry_run: bool,
    enable: bool,
    output: Option<PathBuf>,
}

#[derive(Debug, Default, Clone)]
struct EnvDefaults {
    config: Option<PathBuf>,
    admin_addr: Option<SocketAddr>,
    enable_desktop: bool,
    enable_all_tools: bool,
}

impl EnvDefaults {
    fn from_env() -> CliResult<Self> {
        let config = std::env::var_os("PC_CONFIG")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let admin_addr = match std::env::var("PC_ADMIN_ADDR") {
            Ok(raw) if !raw.trim().is_empty() => {
                let parsed: SocketAddr = raw
                    .trim()
                    .parse()
                    .map_err(|err| format!("invalid PC_ADMIN_ADDR '{raw}': {err}"))?;
                Some(parsed)
            }
            _ => None,
        };
        let enable_desktop = parse_env_bool("PC_ENABLE_DESKTOP");
        let enable_all_tools = parse_env_bool("PC_ENABLE_ALL_TOOLS");
        Ok(Self {
            config,
            admin_addr,
            enable_desktop,
            enable_all_tools,
        })
    }
}

fn parse_env_bool(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
}

fn take_opt_value(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    idx: &mut usize,
) -> CliResult<String> {
    if let Some(val) = inline {
        if val.is_empty() {
            return Err(format!("missing value for {flag}"));
        }
        return Ok(val.to_string());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    if arg.starts_with("--")
        && let Some((name, val)) = arg.split_once('=')
    {
        return (name, Some(val));
    }
    (arg, None)
}

fn parse_cli(args: &[String], env: &EnvDefaults) -> CliResult<Cli> {
    let mut config = env.config.clone();
    let mut admin_addr = env.admin_addr;
    let mut enable_desktop = env.enable_desktop;
    let mut enable_all_tools = env.enable_all_tools;
    let mut json = false;

    let mut subcommand: Option<String> = None;
    let mut sub_args: Vec<String> = Vec::new();

    let mut idx = 0;
    while idx < args.len() {
        let raw = &args[idx];
        let (flag, inline) = split_flag(raw);
        match flag {
            "-h" | "--help" => {
                return Ok(Cli {
                    config,
                    admin_addr,
                    enable_desktop,
                    enable_all_tools,
                    json,
                    action: CliAction::Help,
                });
            }
            "-V" | "--version" => {
                return Ok(Cli {
                    config,
                    admin_addr,
                    enable_desktop,
                    enable_all_tools,
                    json,
                    action: CliAction::Version,
                });
            }
            "--config" => {
                let val = take_opt_value("--config", inline, args, &mut idx)?;
                config = Some(PathBuf::from(val));
            }
            "--admin-addr" => {
                let val = take_opt_value("--admin-addr", inline, args, &mut idx)?;
                let parsed: SocketAddr = val
                    .parse()
                    .map_err(|err| format!("invalid --admin-addr '{val}': {err}"))?;
                admin_addr = Some(parsed);
            }
            "--enable-desktop" => {
                if inline.is_some() {
                    return Err("--enable-desktop does not accept a value".to_string());
                }
                enable_desktop = true;
            }
            "--enable-all-tools" => {
                if inline.is_some() {
                    return Err("--enable-all-tools does not accept a value".to_string());
                }
                enable_all_tools = true;
            }
            "--json" => {
                if inline.is_some() {
                    return Err("--json does not accept a value".to_string());
                }
                json = true;
            }
            _ => {
                if subcommand.is_none() && !raw.starts_with('-') {
                    subcommand = Some(raw.clone());
                } else {
                    sub_args.push(raw.clone());
                }
            }
        }
        idx += 1;
    }

    let cmd = match subcommand.as_deref() {
        None | Some("up" | "start" | "serve" | "run") => {
            Commands::Up(parse_up_args(&sub_args)?)
        }
        Some("stdio") => Commands::Stdio(parse_stdio_args(&sub_args)?),
        Some("pair") => Commands::Pair(parse_pair_args(&sub_args)?),
        Some("pause") => Commands::Pause(parse_pause_args(&sub_args)?),
        Some("resume") => {
            reject_extra_args("resume", &sub_args)?;
            Commands::Resume
        }
        Some("revoke") => {
            reject_extra_args("revoke", &sub_args)?;
            Commands::Revoke
        }
        Some("stop") => {
            reject_extra_args("stop", &sub_args)?;
            Commands::Stop
        }
        Some("status" | "st") => {
            reject_extra_args("status", &sub_args)?;
            Commands::Status
        }
        Some("jobs") => Commands::Jobs(parse_jobs_args(&sub_args)?),
        Some("tui") => {
            reject_extra_args("tui", &sub_args)?;
            Commands::Tui
        }
        Some("doctor" | "check") => {
            reject_extra_args("doctor", &sub_args)?;
            Commands::Doctor
        }
        Some("install" | "install-service" | "install-services" | "service") => {
            Commands::InstallService(parse_install_service_args(&sub_args)?)
        }
        Some(unknown) => {
            return Err(format!(
                "unknown command '{unknown}' (run `pc --help` for usage)"
            ));
        }
    };

    Ok(Cli {
        config,
        admin_addr,
        enable_desktop,
        enable_all_tools,
        json,
        action: CliAction::Run(cmd),
    })
}

fn reject_extra_args(cmd: &str, args: &[String]) -> CliResult<()> {
    if let Some(first) = args.first() {
        return Err(format!(
            "unexpected argument '{first}' for `pc {cmd}` (run `pc --help` for usage)"
        ));
    }
    Ok(())
}

fn parse_up_args(args: &[String]) -> CliResult<UpArgs> {
    let mut out = UpArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        let raw = &args[idx];
        let (flag, inline) = split_flag(raw);
        match flag {
            "--port" => {
                let val = take_opt_value("--port", inline, args, &mut idx)?;
                let port: u16 = val
                    .parse()
                    .map_err(|err| format!("invalid --port '{val}': {err}"))?;
                out.port = Some(port);
            }
            "--listen-mcp" => {
                let val = take_opt_value("--listen-mcp", inline, args, &mut idx)?;
                let addr: SocketAddr = val
                    .parse()
                    .map_err(|err| format!("invalid --listen-mcp '{val}': {err}"))?;
                out.listen_mcp = Some(addr);
            }
            "--listen-admin" => {
                let val = take_opt_value("--listen-admin", inline, args, &mut idx)?;
                let addr: SocketAddr = val
                    .parse()
                    .map_err(|err| format!("invalid --listen-admin '{val}': {err}"))?;
                out.listen_admin = Some(addr);
            }
            "--public-origin" => {
                let val = take_opt_value("--public-origin", inline, args, &mut idx)?;
                out.public_origin = Some(val);
            }
            "--profile" => {
                let val = take_opt_value("--profile", inline, args, &mut idx)?;
                out.profile = Some(ProfileArg::parse_str(&val)?);
            }
            "--computer" => {
                let val = take_opt_value("--computer", inline, args, &mut idx)?;
                out.computer = Some(ComputerArg::parse_str(&val)?);
            }
            "--workspace" => {
                let val = take_opt_value("--workspace", inline, args, &mut idx)?;
                out.workspaces.push(val);
            }
            "--tunnel" => {
                let val = take_opt_value("--tunnel", inline, args, &mut idx)?;
                out.tunnel = Some(TunnelProvider::parse_str(&val)?);
            }
            "--no-tui" => {
                if inline.is_some() {
                    return Err("--no-tui does not accept a value".to_string());
                }
                out.no_tui = true;
            }
            _ => {
                return Err(format!(
                    "unknown option '{raw}' for `pc up` (run `pc --help` for usage)"
                ));
            }
        }
        idx += 1;
    }
    Ok(out)
}

fn parse_stdio_args(args: &[String]) -> CliResult<StdioArgs> {
    let mut out = StdioArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        let raw = &args[idx];
        let (flag, inline) = split_flag(raw);
        match flag {
            "--profile" => {
                let val = take_opt_value("--profile", inline, args, &mut idx)?;
                out.profile = Some(ProfileArg::parse_str(&val)?);
            }
            "--computer" => {
                let val = take_opt_value("--computer", inline, args, &mut idx)?;
                out.computer = Some(ComputerArg::parse_str(&val)?);
            }
            "--workspace" => {
                let val = take_opt_value("--workspace", inline, args, &mut idx)?;
                out.workspaces.push(val);
            }
            _ => {
                return Err(format!(
                    "unknown option '{raw}' for `pc stdio` (run `pc --help` for usage)"
                ));
            }
        }
        idx += 1;
    }
    Ok(out)
}

fn parse_pair_args(args: &[String]) -> CliResult<PairArgs> {
    let mut out = PairArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        let raw = &args[idx];
        let (flag, inline) = split_flag(raw);
        match flag {
            "--profile" => {
                let val = take_opt_value("--profile", inline, args, &mut idx)?;
                out.profile = ProfileArg::parse_str(&val)?;
            }
            "--computer" => {
                let val = take_opt_value("--computer", inline, args, &mut idx)?;
                out.computer = ComputerArg::parse_str(&val)?;
            }
            _ => {
                return Err(format!(
                    "unknown option '{raw}' for `pc pair` (run `pc --help` for usage)"
                ));
            }
        }
        idx += 1;
    }
    Ok(out)
}

fn parse_pause_args(args: &[String]) -> CliResult<PauseArgs> {
    let mut out = PauseArgs::default();
    for raw in args {
        match raw.as_str() {
            "--computer-only" => out.computer_only = true,
            _ => {
                return Err(format!(
                    "unknown option '{raw}' for `pc pause` (run `pc --help` for usage)"
                ));
            }
        }
    }
    Ok(out)
}

fn parse_jobs_args(args: &[String]) -> CliResult<JobsArgs> {
    let mut out = JobsArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        let raw = &args[idx];
        let (flag, inline) = split_flag(raw);
        match flag {
            "cancel" => {
                if out.cancel.is_some() {
                    return Err("duplicate cancel argument for `pc jobs`".to_string());
                }
                let val = take_opt_value("cancel", None, args, &mut idx)?;
                out.cancel = Some(val);
            }
            "--cancel" => {
                if out.cancel.is_some() {
                    return Err("duplicate --cancel option for `pc jobs`".to_string());
                }
                let val = take_opt_value("--cancel", inline, args, &mut idx)?;
                out.cancel = Some(val);
            }
            _ => {
                return Err(format!(
                    "unknown argument '{raw}' for `pc jobs` (usage: `pc jobs [cancel <job_id>]`)"
                ));
            }
        }
        idx += 1;
    }
    Ok(out)
}

fn parse_install_service_args(args: &[String]) -> CliResult<InstallServiceArgs> {
    let mut out = InstallServiceArgs::default();
    let mut idx = 0;
    while idx < args.len() {
        let raw = &args[idx];
        let (flag, inline) = split_flag(raw);
        match flag {
            "--dry-run" => {
                if inline.is_some() {
                    return Err("--dry-run does not accept a value".to_string());
                }
                out.dry_run = true;
            }
            "--enable" => {
                if inline.is_some() {
                    return Err("--enable does not accept a value".to_string());
                }
                out.enable = true;
            }
            "--output" => {
                let val = take_opt_value("--output", inline, args, &mut idx)?;
                out.output = Some(PathBuf::from(val));
            }
            _ => {
                return Err(format!(
                    "unknown option '{raw}' for `pc install-service` (run `pc --help` for usage)"
                ));
            }
        }
        idx += 1;
    }
    Ok(out)
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let env_defaults = match EnvDefaults::from_env() {
        Ok(env) => env,
        Err(err) => {
            eprintln!("pc error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let cli = match parse_cli(&raw_args, &env_defaults) {
        Ok(cli) => cli,
        Err(err) => {
            eprintln!("pc error: {err}");
            return ExitCode::FAILURE;
        }
    };

    match cli.action {
        CliAction::Help => {
            print!("{HELP_TEXT}");
            return ExitCode::SUCCESS;
        }
        CliAction::Version => {
            println!("pc {VERSION}");
            return ExitCode::SUCCESS;
        }
        CliAction::Run(_) => {}
    }

    match run_main(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pc error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_main(cli: Cli) -> CliResult<()> {
    let command = match cli.action {
        CliAction::Run(cmd) => cmd,
        CliAction::Help | CliAction::Version => return Ok(()),
    };

    let use_embedded_tui = match &command {
        Commands::Up(args) => {
            !args.no_tui
                && !cli.json
                && std::io::stdout().is_terminal()
                && std::io::stdin().is_terminal()
        }
        _ => false,
    };

    let (mut config, mut resolved_config_path) = load_config(cli.config.as_deref())?;
    apply_global_tool_flags(&mut config, cli.enable_desktop, cli.enable_all_tools);
    let admin_addr = cli.admin_addr.unwrap_or(config.listen_admin);

    match command {
        Commands::Up(args) => {
            if resolved_config_path.is_none()
                && cli.config.is_none()
                && let Some(path) = ensure_default_config_file(&config)
            {
                resolved_config_path = Some(path);
            }
            apply_up_overrides(&mut config, &args)?;
            if config.workspaces.is_empty() {
                let cwd = std::env::current_dir().ok();
                if let Some(ref dir) = cwd {
                    config.workspaces.push(WorkspaceMount {
                        alias: "cwd".to_string(),
                        path: dir.clone(),
                        mode: MountMode::ReadWrite,
                    });
                }
                if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
                    let home_path = PathBuf::from(home);
                    if cwd.as_ref() != Some(&home_path) {
                        config.workspaces.push(WorkspaceMount {
                            alias: "home".to_string(),
                            path: home_path,
                            mode: MountMode::ReadWrite,
                        });
                    }
                }
            }
            let tunnel_provider = args.tunnel.unwrap_or(TunnelProvider::Auto);
            let _ = resolved_config_path;
            run_up(config, tunnel_provider, use_embedded_tui)
        }
        Commands::Stdio(args) => {
            apply_stdio_overrides(&mut config, &args)?;
            run_stdio(config)
        }
        Commands::Pair(args) => {
            let client = AdminClient::new(admin_addr)?;
            let receipt = client.pair(args.profile.into(), args.computer.into())?;
            let formatted = serde_json::to_string_pretty(&receipt)
                .map_err(|err| format!("failed to format pairing receipt: {err}"))?;
            if cli.json {
                println!("{formatted}");
            } else {
                println!("Pairing code issued (valid for 2 minutes):");
                println!("{formatted}");
            }
            Ok(())
        }
        Commands::Pause(args) => {
            let client = AdminClient::new(admin_addr)?;
            let resp = client.pause(args.computer_only)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp)
                        .map_err(|err| format!("failed to format pause response: {err}"))?
                );
            } else {
                println!(
                    "Paused: writes_paused={}, computer_paused={}",
                    resp.writes_paused, resp.computer_paused
                );
            }
            Ok(())
        }
        Commands::Resume => {
            let client = AdminClient::new(admin_addr)?;
            let resp = client.resume()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp)
                        .map_err(|err| format!("failed to format resume response: {err}"))?
                );
            } else {
                println!(
                    "Resumed: writes_paused={}, computer_paused={}",
                    resp.writes_paused, resp.computer_paused
                );
            }
            Ok(())
        }
        Commands::Revoke => {
            let client = AdminClient::new(admin_addr)?;
            let resp = client.revoke()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp)
                        .map_err(|err| format!("failed to format revoke response: {err}"))?
                );
            } else {
                println!("Revoked {} active session(s).", resp.revoked_sessions);
            }
            Ok(())
        }
        Commands::Stop => {
            let client = AdminClient::new(admin_addr)?;
            let resp = client.stop()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp)
                        .map_err(|err| format!("failed to format stop response: {err}"))?
                );
            } else {
                println!("PC daemon stopping.");
            }
            Ok(())
        }
        Commands::Status => {
            let client = AdminClient::new(admin_addr)?;
            let resp = client.status()?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp)
                        .map_err(|err| format!("failed to format status response: {err}"))?
                );
            } else {
                println!("PC Daemon Status: RUNNING (uptime {}s)", resp.uptime_secs);
                println!("  MCP endpoint:    {}", resp.listen_mcp);
                println!("  Admin plane:     {}", resp.listen_admin);
                if let Some(ref origin) = resp.public_origin {
                    println!("  Public origin:   {origin}");
                }
                println!("  Profile:         {:?}", resp.profile);
                println!("  Computer scope:  {:?}", resp.computer_scope);
                println!(
                    "  Tools:           {}",
                    tui::format_tool_profile(resp.enable_desktop, resp.enable_all_tools)
                );
                println!(
                    "  Safety switches: writes_paused={}, computer_paused={}",
                    resp.writes_paused, resp.computer_paused
                );
                println!("  Workspaces:      {}", resp.workspaces.len());
                for ws in &resp.workspaces {
                    println!("    - {} -> {} ({:?})", ws.alias, ws.path, ws.mode);
                }
            }
            Ok(())
        }
        Commands::Jobs(args) => {
            let client = AdminClient::new(admin_addr)?;
            if let Some(job_id) = args.cancel {
                let cancelled_id = client.cancel_job(&job_id)?;
                if cli.json {
                    let payload = serde_json::json!({
                        "ok": true,
                        "job_id": cancelled_id,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload)
                            .map_err(|err| format!("failed to format cancel_job response: {err}"))?
                    );
                } else {
                    println!("Cancelled job {cancelled_id}.");
                }
            } else {
                let resp = client.jobs()?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp)
                            .map_err(|err| format!("failed to format jobs response: {err}"))?
                    );
                } else {
                    println!(
                        "Tracked Jobs: {} running / {} total",
                        resp.running_count, resp.total_count
                    );
                    for job in &resp.jobs {
                        let pid = job
                            .pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        println!(
                            "  - {} [{}] pid={} ws={} {} ({}ms, out={}B, err={}B) {}",
                            job.job_id,
                            job.status,
                            pid,
                            job.workspace,
                            job.program,
                            job.elapsed_ms,
                            job.stdout_bytes,
                            job.stderr_bytes,
                            job.command_preview
                        );
                    }
                }
            }
            Ok(())
        }
        Commands::Tui => {
            let client = AdminClient::new(admin_addr)?;
            tui::run_tui(client)
        }
        Commands::Doctor => run_doctor(&config, admin_addr, resolved_config_path.as_deref()),
        Commands::InstallService(args) => {
            run_install_service(&config, resolved_config_path, args)
        }
    }
}

fn default_config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("pc").join("config.toml"));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".config").join("pc").join("config.toml"))
}

fn ensure_default_config_file(config: &PcConfig) -> Option<PathBuf> {
    let path = default_config_path()?;
    if path.is_file() {
        return Some(path);
    }
    let parent = path.parent()?;
    if std::fs::create_dir_all(parent).is_err() {
        return None;
    }
    let starter = format!(
        "# PC — Local Linux MCP Configuration\n\
         listen_mcp = \"{}\"\n\
         listen_admin = \"{}\"\n\
         \n\
         # Tailscale Funnel HTTPS origin (auto-detected from tailscale status if omitted):\n\
         # public_origin = \"https://your-host.your-tailnet.ts.net\"\n\
         \n\
         profile = \"elevated\"\n\
         computer_scope = \"act\"\n\
         computer_app_allowlist = []\n\
         data_dir = \"{}\"\n\
         \n\
         enable_desktop = false\n\
         enable_all_tools = false\n\
         coalesce_text_blocks = true\n\
         omit_structured_content_for_web = true\n\
         idle_timeout_secs = 0\n\
         \n\
         exec_allowlist = [\"*\"]\n",
        config.listen_mcp,
        config.listen_admin,
        config.data_dir.display()
    );
    if std::fs::write(&path, starter).is_err() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Some(path)
}

fn load_config(explicit_path: Option<&Path>) -> CliResult<(PcConfig, Option<PathBuf>)> {
    if let Some(path) = explicit_path {
        let raw = std::fs::read_to_string(path)
            .map_err(|err| format!("failed to read config file {}: {err}", path.display()))?;
        let cfg = PcConfig::from_toml_str(&raw)
            .map_err(|err| format!("failed to parse TOML config {}: {err}", path.display()))?;
        return Ok((cfg, Some(path.to_path_buf())));
    }

    if let Some(default_path) = default_config_path()
        && default_path.is_file()
    {
        let raw = std::fs::read_to_string(&default_path).map_err(|err| {
            format!(
                "failed to read config file {}: {err}",
                default_path.display()
            )
        })?;
        let cfg = PcConfig::from_toml_str(&raw).map_err(|err| {
            format!(
                "failed to parse TOML config {}: {err}",
                default_path.display()
            )
        })?;
        return Ok((cfg, Some(default_path)));
    }

    Ok((PcConfig::default(), None))
}

fn parse_workspace_spec(spec: &str) -> CliResult<WorkspaceMount> {
    let (alias, rest) = spec
        .split_once('=')
        .ok_or_else(|| format!("invalid --workspace '{spec}'; expected alias=path[:ro|:rw]"))?;
    let alias = alias.trim();
    if alias.is_empty() {
        return Err(format!("workspace alias in '{spec}' cannot be empty"));
    }

    let (path_str, mode) = if let Some(stripped) = rest.strip_suffix(":rw") {
        (stripped, MountMode::ReadWrite)
    } else if let Some(stripped) = rest.strip_suffix(":ro") {
        (stripped, MountMode::ReadOnly)
    } else {
        (rest, MountMode::ReadOnly)
    };

    if path_str.is_empty() {
        return Err(format!("workspace path in '{spec}' cannot be empty"));
    }

    Ok(WorkspaceMount {
        alias: alias.to_string(),
        path: PathBuf::from(path_str),
        mode,
    })
}

fn apply_global_tool_flags(config: &mut PcConfig, enable_desktop: bool, enable_all_tools: bool) {
    if enable_desktop {
        config.enable_desktop = true;
    }
    if enable_all_tools {
        config.enable_all_tools = true;
    }
}

fn apply_up_overrides(config: &mut PcConfig, args: &UpArgs) -> CliResult<()> {
    if let Some(addr) = args.listen_mcp {
        config.listen_mcp = addr;
    }
    if let Some(port) = args.port {
        config.listen_mcp.set_port(port);
    }
    if let Some(addr) = args.listen_admin {
        config.listen_admin = addr;
    }
    if let Some(ref origin) = args.public_origin {
        tunnel::validate_public_origin(origin)?;
        config.public_origin = Some(origin.clone());
    }
    if let Some(profile) = args.profile {
        config.profile = profile.into();
    }
    if let Some(computer) = args.computer {
        config.computer_scope = computer.into();
    }
    for spec in &args.workspaces {
        config.workspaces.push(parse_workspace_spec(spec)?);
    }
    Ok(())
}

fn apply_stdio_overrides(config: &mut PcConfig, args: &StdioArgs) -> CliResult<()> {
    if let Some(profile) = args.profile {
        config.profile = profile.into();
    }
    if let Some(computer) = args.computer {
        config.computer_scope = computer.into();
    }
    for spec in &args.workspaces {
        config.workspaces.push(parse_workspace_spec(spec)?);
    }
    Ok(())
}

fn build_services(
    config: PcConfig,
) -> CliResult<(
    Arc<PcState>,
    Arc<AuthService>,
    Arc<ExecEngine>,
    Arc<McpServer>,
)> {
    std::fs::create_dir_all(&config.data_dir)
        .map_err(|err| format!("failed to create data_dir {}: {err}", config.data_dir.display()))?;

    let db_path = config.data_dir.join("pc.db");
    let store = Arc::new(
        StateStore::open(&db_path)
            .map_err(|err| format!("failed to open state store at {}: {err}", db_path.display()))?,
    );

    let audit_path = config.data_dir.join("audit.jsonl");
    let audit = Arc::new(
        AuditLogger::spawn(audit_path.clone(), 1024).map_err(|err| {
            format!(
                "failed to start audit logger at {}: {err}",
                audit_path.display()
            )
        })?,
    );

    let state = Arc::new(PcState::new(config, store, audit));
    let auth = Arc::new(AuthService::new(Arc::clone(&state)));
    let workspace = Arc::new(
        WorkspaceEngine::new(Arc::clone(&state))
            .map_err(|err| format!("failed to initialize workspace engine: {err}"))?,
    );
    let exec = Arc::new(ExecEngine::new(Arc::clone(&state)));
    let computer = Arc::new(ComputerEngine::new(Arc::clone(&state)));
    let mcp = Arc::new(McpServer::new(
        Arc::clone(&state),
        Arc::clone(&auth),
        workspace,
        Arc::clone(&exec),
        computer,
    ));
    Ok((state, auth, exec, mcp))
}

fn run_up(
    config: PcConfig,
    tunnel_provider: TunnelProvider,
    use_embedded_tui: bool,
) -> CliResult<()> {
    ensure_loopback(config.listen_admin)?;
    if config.listen_mcp == config.listen_admin {
        return Err(format!(
            "listen_mcp and listen_admin cannot share the same address ({})",
            config.listen_mcp
        ));
    }

    let listen_mcp = config.listen_mcp;
    let listen_admin = config.listen_admin;

    let (state, auth, exec, mcp) = build_services(config)?;

    let mcp_listener = TcpListener::bind(listen_mcp)
        .map_err(|err| format!("failed to bind MCP listener on {listen_mcp}: {err}"))?;
    let admin_listener = TcpListener::bind(listen_admin)
        .map_err(|err| format!("failed to bind admin listener on {listen_admin}: {err}"))?;

    let bound_mcp = mcp_listener
        .local_addr()
        .map_err(|err| format!("failed to query bound MCP listener address: {err}"))?;
    let bound_admin = admin_listener
        .local_addr()
        .map_err(|err| format!("failed to query bound admin listener address: {err}"))?;
    if bound_mcp != listen_mcp || bound_admin != listen_admin {
        let mut updated = state.current_config().as_ref().clone();
        updated.listen_mcp = bound_mcp;
        updated.listen_admin = bound_admin;
        state.reload_config(updated);
    }
    let listen_mcp = bound_mcp;
    let listen_admin = bound_admin;

    let shutdown = ShutdownSignal::new().map_err(|err| format!("failed to create shutdown signal: {err}"))?;
    let _ = shutdown.install_ctrlc_handler();

    let tunnel_controller = Arc::new(TunnelController::new(Arc::clone(&state)));

    let mcp_app = mcp.http_router();
    let admin_ctx = AdminContext {
        state: Arc::clone(&state),
        auth: Arc::clone(&auth),
        tunnel: Arc::clone(&tunnel_controller),
        exec: Some(Arc::clone(&exec)),
        shutdown: shutdown.clone(),
        started_at: Instant::now(),
    };

    let tunnel_note = match tunnel_provider {
        TunnelProvider::Tailscale => {
            tunnel_controller.start(TunnelProvider::Tailscale, listen_mcp.port())?
        }
        TunnelProvider::Auto => {
            let detected = detect_providers();
            if detected.tailscale_bin.is_some() {
                match tunnel_controller.start(TunnelProvider::Tailscale, listen_mcp.port()) {
                    Ok(note) => note,
                    Err(err) => format!("Tailscale standby ({err}) — press [t] to retry"),
                }
            } else {
                "Local loopback only (install tailscale for HTTPS Funnel)".to_string()
            }
        }
        TunnelProvider::None => "Local loopback only (--tunnel none)".to_string(),
    };

    if !use_embedded_tui {
        pc_info!(
            "PC daemon listening: mcp={listen_mcp} admin={listen_admin} tunnel={tunnel_note} (pairing OFF by default; run `pc pair` when needed)"
        );
    }

    let mcp_shutdown = shutdown.clone();
    let mcp_handle = std::thread::Builder::new()
        .name("pc-mcp-server".to_string())
        .spawn(move || mcp_app.serve(mcp_listener, mcp_shutdown))
        .map_err(|err| format!("failed to spawn MCP HTTP server thread: {err}"))?;

    let admin_handle = std::thread::Builder::new()
        .name("pc-admin-server".to_string())
        .spawn(move || serve_admin(admin_listener, admin_ctx))
        .map_err(|err| format!("failed to spawn admin IPC server thread: {err}"))?;

    let mut serve_result: CliResult<()> = if use_embedded_tui {
        let client = AdminClient::new(listen_admin)?;
        tui::run_tui_embedded(client, None, Some(tunnel_note), Some(shutdown.clone()))
    } else {
        while !shutdown.is_triggered() {
            if mcp_handle.is_finished() || admin_handle.is_finished() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        Ok(())
    };

    shutdown.trigger();

    match mcp_handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            if serve_result.is_ok() {
                serve_result = Err(format!("MCP HTTP server failed: {err}"));
            }
        }
        Err(_) => {
            if serve_result.is_ok() {
                serve_result = Err("MCP HTTP server thread panicked".to_string());
            }
        }
    }

    match admin_handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            if serve_result.is_ok() {
                serve_result = Err(format!("admin IPC server failed: {err}"));
            }
        }
        Err(_) => {
            if serve_result.is_ok() {
                serve_result = Err("admin IPC server thread panicked".to_string());
            }
        }
    }

    // Synchronously close Tailscale Funnel (if active) before exit.
    tunnel_controller.stop_sync();

    match serve_result {
        Ok(()) => {
            if !use_embedded_tui {
                pc_info!("PC daemon shut down cleanly");
            }
            Ok(())
        }
        Err(err) => {
            pc_error!("PC daemon exited with error: {err}");
            Err(err)
        }
    }
}

fn run_stdio(config: PcConfig) -> CliResult<()> {
    let (_state, _auth, _exec, mcp) = build_services(config)?;
    mcp.run_stdio()
        .map_err(|err| format!("stdio MCP transport failed: {err}"))
}

fn run_doctor(
    config: &PcConfig,
    admin_addr: SocketAddr,
    config_path: Option<&Path>,
) -> CliResult<()> {
    println!("PC Doctor Diagnostics");
    println!(
        "  Config source: {}",
        config_path
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "built-in defaults".to_string())
    );

    // 1. Loopback & port separation
    if config.listen_admin.ip().is_loopback() {
        println!(
            "  [PASS] Admin plane bound to loopback ({})",
            config.listen_admin
        );
    } else {
        println!(
            "  [FAIL] Admin plane ({}) is NOT loopback!",
            config.listen_admin
        );
    }

    if config.listen_mcp != config.listen_admin {
        println!(
            "  [PASS] MCP ({}) and Admin ({}) use separate ports",
            config.listen_mcp, config.listen_admin
        );
    } else {
        println!("  [FAIL] MCP and Admin share the same address");
    }

    // 2. Data dir & workspaces
    if config.data_dir.exists() {
        println!("  [PASS] data_dir exists: {}", config.data_dir.display());
    } else {
        println!(
            "  [INFO] data_dir does not exist yet (will be created on start): {}",
            config.data_dir.display()
        );
    }
    for ws in &config.workspaces {
        if ws.path.exists() {
            println!(
                "  [PASS] Workspace '{}' ({:?}): {}",
                ws.alias,
                ws.mode,
                ws.path.display()
            );
        } else {
            println!(
                "  [WARN] Workspace '{}' path missing: {}",
                ws.alias,
                ws.path.display()
            );
        }
    }

    // 3. Running daemon probe
    match AdminClient::new(admin_addr) {
        Ok(client) => match client.status() {
            Ok(status) => {
                println!(
                    "  [PASS] Daemon reachable on {} (uptime {}s, profile={:?}, computer={:?})",
                    admin_addr, status.uptime_secs, status.profile, status.computer_scope
                );
            }
            Err(_) => {
                println!(
                    "  [INFO] No running daemon detected on {} (start with `pc`)",
                    admin_addr
                );
            }
        },
        Err(err) => println!("  [FAIL] Invalid admin address: {err}"),
    }

    // 4. Tunnel detection & verification
    let detected = detect_providers();
    println!(
        "  [INFO] Tailscale binary: {}",
        detected
            .tailscale_bin
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "not found".to_string()),
    );

    if let Some(ref origin) = config.public_origin {
        match verify_public_endpoint(origin, config.listen_admin) {
            Ok(report) => {
                for note in &report.notes {
                    println!(
                        "  [{status}] {note}",
                        status = if note.starts_with("CRITICAL") {
                            "FAIL"
                        } else {
                            "INFO"
                        }
                    );
                }
            }
            Err(err) => println!("  [FAIL] public_origin verification error: {err}"),
        }
    } else {
        println!(
            "  [INFO] public_origin not configured (auto-captured when running `pc`). Tunnel guide:\n{}",
            guide_instructions(
                TunnelProvider::Tailscale,
                config.listen_mcp.port(),
                config.listen_admin.port(),
            )
        );
    }

    // 5. Systemd user unit check
    if let Ok(unit_path) = default_unit_path() {
        if unit_path.is_file() {
            println!("  [PASS] systemd user unit present: {}", unit_path.display());
        } else {
            println!("  [INFO] systemd user unit not installed (run `pc install-service`)");
        }
    }

    Ok(())
}

fn run_install_service(
    config: &PcConfig,
    resolved_config_path: Option<PathBuf>,
    args: InstallServiceArgs,
) -> CliResult<()> {
    let binary_path = std::env::current_exe()
        .map_err(|err| format!("failed to determine current pc binary path: {err}"))?;
    let unit_cfg = SystemdUnitConfig::from_pc_config(binary_path, resolved_config_path, config);

    if args.dry_run {
        print!("{}", render_unit(&unit_cfg));
        return Ok(());
    }

    let target_path = match args.output {
        Some(path) => path,
        None => default_unit_path()?,
    };
    let notes = install_user_service(&unit_cfg, &target_path, args.enable)?;
    for note in notes {
        println!("{note}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_test(args: &[&str]) -> CliResult<Cli> {
        let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        parse_cli(&owned, &EnvDefaults::default())
    }

    #[test]
    fn bare_pc_defaults_to_up_subcommand() -> CliResult<()> {
        let cli = parse_test(&[])?;
        assert!(matches!(cli.action, CliAction::Run(Commands::Up(_))));
        Ok(())
    }

    #[test]
    fn parses_up_aliases_and_overrides() -> CliResult<()> {
        for alias in ["up", "start", "serve", "run"] {
            let cli = parse_test(&[
                alias,
                "--port",
                "9000",
                "--listen-admin",
                "127.0.0.1:9001",
                "--profile",
                "standard",
                "--computer",
                "observe",
                "--workspace",
                "repo=/tmp/repo:rw",
                "--tunnel",
                "tailscale",
                "--no-tui",
            ])?;
            match cli.action {
                CliAction::Run(Commands::Up(args)) => {
                    assert_eq!(args.port, Some(9000));
                    assert_eq!(
                        args.listen_admin,
                        Some("127.0.0.1:9001".parse().map_err(|e| format!("{e}"))?)
                    );
                    assert_eq!(args.profile, Some(ProfileArg::Standard));
                    assert_eq!(args.computer, Some(ComputerArg::Observe));
                    assert_eq!(args.workspaces, vec!["repo=/tmp/repo:rw"]);
                    assert_eq!(args.tunnel, Some(TunnelProvider::Tailscale));
                    assert!(args.no_tui);
                }
                other => return Err(format!("unexpected action: {other:?}")),
            }
        }
        Ok(())
    }

    #[test]
    fn parses_help_and_version_flags() -> CliResult<()> {
        assert_eq!(parse_test(&["--help"])?.action, CliAction::Help);
        assert_eq!(parse_test(&["-h"])?.action, CliAction::Help);
        assert_eq!(parse_test(&["--version"])?.action, CliAction::Version);
        assert_eq!(parse_test(&["-V"])?.action, CliAction::Version);
        Ok(())
    }

    #[test]
    fn parses_pair_defaults_and_explicit_flags() -> CliResult<()> {
        let default_cli = parse_test(&["pair"])?;
        match default_cli.action {
            CliAction::Run(Commands::Pair(args)) => {
                assert_eq!(args.profile, ProfileArg::Elevated);
                assert_eq!(args.computer, ComputerArg::Act);
            }
            other => return Err(format!("unexpected action: {other:?}")),
        }

        let explicit_cli = parse_test(&["pair", "--profile=ro", "--computer", "observe"])?;
        match explicit_cli.action {
            CliAction::Run(Commands::Pair(args)) => {
                assert_eq!(SecurityProfile::from(args.profile), SecurityProfile::ReadOnly);
                assert_eq!(ComputerScope::from(args.computer), ComputerScope::Observe);
            }
            other => return Err(format!("unexpected action: {other:?}")),
        }
        Ok(())
    }

    #[test]
    fn parses_all_subcommands_and_rejects_removed_reload() -> CliResult<()> {
        assert!(matches!(
            parse_test(&["pause", "--computer-only"])?.action,
            CliAction::Run(Commands::Pause(PauseArgs {
                computer_only: true
            }))
        ));
        assert!(matches!(
            parse_test(&["resume"])?.action,
            CliAction::Run(Commands::Resume)
        ));
        assert!(parse_test(&["reload"]).is_err());
        assert!(matches!(
            parse_test(&["revoke"])?.action,
            CliAction::Run(Commands::Revoke)
        ));
        assert!(matches!(
            parse_test(&["stop"])?.action,
            CliAction::Run(Commands::Stop)
        ));

        let status_cli = parse_test(&["--json", "status"])?;
        assert!(status_cli.json);
        assert!(matches!(
            status_cli.action,
            CliAction::Run(Commands::Status)
        ));
        assert!(matches!(
            parse_test(&["st"])?.action,
            CliAction::Run(Commands::Status)
        ));
        assert!(matches!(
            parse_test(&["jobs"])?.action,
            CliAction::Run(Commands::Jobs(JobsArgs { cancel: None }))
        ));
        assert_eq!(
            parse_test(&["jobs", "cancel", "job-42"])?.action,
            CliAction::Run(Commands::Jobs(JobsArgs {
                cancel: Some("job-42".to_string())
            }))
        );
        assert_eq!(
            parse_test(&["jobs", "--cancel=job-99"])?.action,
            CliAction::Run(Commands::Jobs(JobsArgs {
                cancel: Some("job-99".to_string())
            }))
        );
        assert!(parse_test(&["jobs", "cancel"]).is_err());

        assert!(matches!(
            parse_test(&["tui"])?.action,
            CliAction::Run(Commands::Tui)
        ));
        assert!(matches!(
            parse_test(&["doctor"])?.action,
            CliAction::Run(Commands::Doctor)
        ));
        assert!(matches!(
            parse_test(&["check"])?.action,
            CliAction::Run(Commands::Doctor)
        ));
        assert!(matches!(
            parse_test(&["stdio", "--profile", "ro"])?.action,
            CliAction::Run(Commands::Stdio(_))
        ));

        for install_cmd in ["install", "install-service", "install-services", "service"] {
            assert!(matches!(
                parse_test(&[install_cmd, "--dry-run"])?.action,
                CliAction::Run(Commands::InstallService(InstallServiceArgs {
                    dry_run: true,
                    enable: false,
                    output: None,
                }))
            ));
        }
        Ok(())
    }

    #[test]
    fn parses_workspace_specs() -> CliResult<()> {
        let ro_default = parse_workspace_spec("app=/srv/app")?;
        assert_eq!(ro_default.alias, "app");
        assert_eq!(ro_default.path, PathBuf::from("/srv/app"));
        assert_eq!(ro_default.mode, MountMode::ReadOnly);

        let rw = parse_workspace_spec("code=/srv/code:rw")?;
        assert_eq!(rw.mode, MountMode::ReadWrite);

        assert!(parse_workspace_spec("missing_equals").is_err());
        assert!(parse_workspace_spec("=/srv/app").is_err());
        Ok(())
    }

    #[test]
    fn parses_global_tool_profile_flags_and_env_defaults() -> CliResult<()> {
        let cli = parse_test(&["--enable-desktop", "up"])?;
        assert!(cli.enable_desktop);
        assert!(!cli.enable_all_tools);

        let cli_all = parse_test(&["up", "--enable-all-tools", "--config", "/tmp/pc.toml"])?;
        assert!(!cli_all.enable_desktop);
        assert!(cli_all.enable_all_tools);
        assert_eq!(cli_all.config, Some(PathBuf::from("/tmp/pc.toml")));

        let env = EnvDefaults {
            config: Some(PathBuf::from("/etc/pc.toml")),
            admin_addr: None,
            enable_desktop: true,
            enable_all_tools: false,
        };
        let from_env = parse_cli(&[], &env)?;
        assert!(from_env.enable_desktop);
        assert_eq!(from_env.config, Some(PathBuf::from("/etc/pc.toml")));

        let mut cfg = PcConfig::default();
        cfg.enable_desktop = true;
        apply_global_tool_flags(&mut cfg, false, false);
        assert!(cfg.enable_desktop);
        assert!(!cfg.enable_all_tools);

        apply_global_tool_flags(&mut cfg, false, true);
        assert!(cfg.enable_desktop);
        assert!(cfg.enable_all_tools);
        Ok(())
    }
}
