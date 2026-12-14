#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Reproducible local-loopback benchmark harness for PC (Personal Computer MCP Bridge).
//!
//! Measures strictly real, observed metrics over `127.0.0.1` loopback with zero fabricated data:
//! - Cold process startup to `GET /healthz` 200 OK
//! - MCP JSON-RPC handshake (`initialize` + `notifications/initialized`)
//! - `tools/list` latency
//! - `tools/call` baseline (`workspace_info`) latency
//! - Small (~1 KiB) and large (~256 KiB) `fs_read` latency & throughput
//! - `fs_search` latency across a deterministic 200-file corpus
//! - Atomic `fs_patch` latency (alternating deterministic patches)
//! - Cold vs cached OAuth 2.1 Bearer authentication (DCR + PKCE S256 + RFC 8707 `resource`)
//! - Idle RSS (MiB) and idle CPU (%) sampled from `/proc/<pid>/status` and `/proc/<pid>/stat`
//! - 16-concurrency and 64-concurrency throughput (req/s) and P50 / P95 / P99 / Max latency
//!
//! Build & run standalone (zero external crate dependencies):
//! ```bash
//! rustc --edition 2024 -O benches/bench_pc.rs -o target/release/bench_pc
//! ./target/release/bench_pc --help
//! ```

use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const USER_HZ_FALLBACK: f64 = 100.0;

#[derive(Debug, Clone)]
struct BenchConfig {
    bin_path: PathBuf,
    mcp_url: Option<String>,
    bearer_token: Option<String>,
    pairing_code: Option<String>,
    target_pid: Option<u32>,
    workspace_alias: String,
    startup_runs: usize,
    iterations: usize,
    concurrency_requests_16: usize,
    concurrency_requests_64: usize,
    idle_secs: u64,
    json_out: Option<PathBuf>,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            bin_path: PathBuf::from("target/release/pc"),
            mcp_url: None,
            bearer_token: None,
            pairing_code: None,
            target_pid: None,
            workspace_alias: String::from("bench"),
            startup_runs: 5,
            iterations: 50,
            concurrency_requests_16: 320,
            concurrency_requests_64: 640,
            idle_secs: 3,
            json_out: None,
        }
    }
}

#[derive(Debug, Clone)]
enum BenchOutcome {
    Measured(LatencySummary),
    Concurrency(ConcurrencySummary),
    Idle(IdleSummary),
    Skipped(String),
    Failed(String),
}

#[derive(Debug, Clone)]
struct BenchRecord {
    name: String,
    outcome: BenchOutcome,
}

#[derive(Debug, Clone)]
struct LatencySummary {
    samples: usize,
    min_ms: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    mean_ms: f64,
    note: String,
}

#[derive(Debug, Clone)]
struct ConcurrencySummary {
    workers: usize,
    total_requests: usize,
    succeeded: usize,
    failed: usize,
    wall_secs: f64,
    req_per_sec: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

#[derive(Debug, Clone)]
struct IdleSummary {
    pid: u32,
    window_secs: f64,
    vm_rss_mib: f64,
    vm_hwm_mib: f64,
    cpu_percent: f64,
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    host: String,
    port: u16,
    base_path: String,
}

impl ParsedEndpoint {
    fn parse(raw: &str) -> Result<Self, String> {
        let stripped = raw
            .strip_prefix("http://")
            .ok_or_else(|| format!("only local http:// loopback URLs are supported, got: {raw}"))?;
        let (host_port, path) = match stripped.find('/') {
            Some(idx) => (&stripped[..idx], &stripped[idx..]),
            None => (stripped, "/mcp"),
        };
        let (host, port_str) = host_port
            .rsplit_once(':')
            .ok_or_else(|| format!("missing explicit port in URL: {raw}"))?;
        if host != "127.0.0.1" && host != "localhost" {
            return Err(format!(
                "refusing non-loopback benchmark target host '{host}'; use 127.0.0.1 or localhost"
            ));
        }
        let port: u16 = port_str
            .parse()
            .map_err(|e| format!("invalid port '{port_str}': {e}"))?;
        Ok(Self {
            host: host.to_string(),
            port,
            base_path: path.to_string(),
        })
    }

    fn origin(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }

    fn resource_url(&self) -> String {
        format!("http://{}:{}{}", self.host, self.port, self.base_path)
    }

    fn host_header(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("clock error: {e}"))?
            .as_nanos();
        let pid = std::process::id();
        let path = env::temp_dir().join(format!("{prefix}_{pid}_{now}"));
        fs::create_dir_all(&path)
            .map_err(|e| format!("failed to create temp dir {}: {e}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child }
    }

    fn id(&self) -> u32 {
        self.child.id()
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("bench_pc error: {err}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<i32, String> {
    let cfg = parse_args(env::args().skip(1).collect())?;
    let mut records: Vec<BenchRecord> = Vec::new();

    println!("# PC Local-Loopback Benchmark Harness");
    println!(
        "Timestamp (UTC epoch): {}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    );
    println!();

    let temp_root = TempDirGuard::create("pc_bench")?;
    let workspace_dir = temp_root.path().join("workspace");
    let data_dir = temp_root.path().join("data");
    fs::create_dir_all(&workspace_dir)
        .map_err(|e| format!("failed to create bench workspace: {e}"))?;
    fs::create_dir_all(&data_dir).map_err(|e| format!("failed to create bench data dir: {e}"))?;
    let corpus_stats = populate_bench_workspace(&workspace_dir)?;

    let mut managed_child: Option<ChildGuard> = None;
    let endpoint: ParsedEndpoint;
    let mut daemon_pid: Option<u32> = cfg.target_pid;

    // 1. Cold startup benchmark (when targeting a local binary)
    if let Some(ref url) = cfg.mcp_url {
        endpoint = ParsedEndpoint::parse(url)?;
        records.push(BenchRecord {
            name: String::from("cold_startup"),
            outcome: BenchOutcome::Skipped(String::from(
                "external --mcp-url supplied; omit --mcp-url to benchmark cold binary startup",
            )),
        });
    } else if !cfg.bin_path.exists() {
        let msg = format!(
            "PC binary not found at '{}'. Build first with `cargo build --release -p pc-cli` or pass --bin / --mcp-url.",
            cfg.bin_path.display()
        );
        records.push(BenchRecord {
            name: String::from("cold_startup"),
            outcome: BenchOutcome::Skipped(msg.clone()),
        });
        print_summary(&records, cfg.json_out.as_deref())?;
        return Err(msg);
    } else {
        let startup_record = bench_cold_startup(&cfg.bin_path, temp_root.path(), &workspace_dir, &cfg)?;
        records.push(startup_record);

        // Start a persistent local daemon for the remaining benchmarks
        let mcp_port = reserve_ephemeral_port()?;
        let admin_port = reserve_ephemeral_port()?;
        let config_path = temp_root.path().join("bench_daemon.toml");
        write_bench_config(
            &config_path,
            mcp_port,
            admin_port,
            &workspace_dir,
            &data_dir,
            &cfg.workspace_alias,
        )?;
        let child = spawn_pc_daemon(&cfg.bin_path, &config_path)?;
        let guard = ChildGuard::new(child);
        let ep = ParsedEndpoint {
            host: String::from("127.0.0.1"),
            port: mcp_port,
            base_path: String::from("/mcp"),
        };
        wait_for_healthz(&ep, Duration::from_secs(10))?;
        daemon_pid = Some(guard.id());
        managed_child = Some(guard);
        endpoint = ep;
    }

    // 2. Idle RSS & CPU measurement before load
    if let Some(pid) = daemon_pid {
        let idle = measure_idle_resources(pid, cfg.idle_secs);
        records.push(BenchRecord {
            name: String::from("idle_rss_cpu"),
            outcome: match idle {
                Ok(summary) => BenchOutcome::Idle(summary),
                Err(e) => BenchOutcome::Failed(e),
            },
        });
    } else {
        records.push(BenchRecord {
            name: String::from("idle_rss_cpu"),
            outcome: BenchOutcome::Skipped(String::from(
                "no PID available; pass --pid <pid> when using --mcp-url",
            )),
        });
    }

    // 3. OAuth 2.1 cold vs cached authentication
    let mut active_token = cfg.bearer_token.clone();
    if active_token.is_none() {
        if let Some(ref pairing_code) = cfg.pairing_code {
            match run_oauth_pkce_flow(&endpoint, pairing_code) {
                Ok((token, elapsed_ms)) => {
                    records.push(BenchRecord {
                        name: String::from("oauth_cold_handshake"),
                        outcome: BenchOutcome::Measured(summarize_latencies(
                            &[elapsed_ms],
                            "DCR + /oauth/authorize + PKCE S256 /oauth/token",
                        )),
                    });
                    active_token = Some(token);
                }
                Err(e) => {
                    records.push(BenchRecord {
                        name: String::from("oauth_cold_handshake"),
                        outcome: BenchOutcome::Failed(e),
                    });
                }
            }
        } else {
            records.push(BenchRecord {
                name: String::from("oauth_cold_handshake"),
                outcome: BenchOutcome::Skipped(String::from(
                    "pass --pairing-code <code> to measure full cold OAuth 2.1 DCR+PKCE S256 flow, or --token <bearer> to benchmark authenticated MCP calls",
                )),
            });
        }
    } else {
        records.push(BenchRecord {
            name: String::from("oauth_cold_handshake"),
            outcome: BenchOutcome::Skipped(String::from(
                "pre-minted bearer token supplied via CLI; pass --pairing-code to also measure DCR+PKCE token issuance",
            )),
        });
    }

    let Some(token) = active_token else {
        let skip_reason = String::from(
            "no bearer token available (supply --token or --pairing-code for authenticated MCP benchmarks)",
        );
        for name in [
            "oauth_cold_verify",
            "oauth_cached_verify",
            "mcp_handshake",
            "mcp_tools_list",
            "mcp_tools_call_workspace_info",
            "fs_read_small_1kib",
            "fs_read_large_256kib",
            "fs_search_200_files",
            "fs_patch_atomic",
            "concurrency_16",
            "concurrency_64",
        ] {
            records.push(BenchRecord {
                name: name.to_string(),
                outcome: BenchOutcome::Skipped(skip_reason.clone()),
            });
        }
        drop(managed_child);
        print_summary(&records, cfg.json_out.as_deref())?;
        return Ok(0);
    };

    // Cold bearer verify (first authenticated request before LRU cache warm)
    let cold_verify_start = Instant::now();
    let cold_verify_res = mcp_initialize(&endpoint, &token);
    let cold_verify_ms = cold_verify_start.elapsed().as_secs_f64() * 1000.0;
    let session_id = match cold_verify_res {
        Ok(sid) => {
            records.push(BenchRecord {
                name: String::from("oauth_cold_verify"),
                outcome: BenchOutcome::Measured(summarize_latencies(
                    &[cold_verify_ms],
                    "first authenticated MCP initialize (cold token cache)",
                )),
            });
            sid
        }
        Err(e) => {
            records.push(BenchRecord {
                name: String::from("oauth_cold_verify"),
                outcome: BenchOutcome::Failed(e),
            });
            drop(managed_child);
            print_summary(&records, cfg.json_out.as_deref())?;
            return Ok(1);
        }
    };

    // Cached bearer verify (repeated ping/tools/list hitting verify_bearer LRU cache)
    records.push(run_latency_bench(
        "oauth_cached_verify",
        cfg.iterations,
        "authenticated MCP ping hitting verify_bearer LRU cache",
        |i| {
            let body = format!(r#"{{"jsonrpc":"2.0","id":{},"method":"ping","params":{{}}}}"#, i + 10);
            let resp = post_mcp(&endpoint, &token, session_id.as_deref(), &body)?;
            ensure_jsonrpc_ok(&resp)
        },
    ));

    // 4. MCP Handshake (initialize + notifications/initialized)
    records.push(run_latency_bench(
        "mcp_handshake",
        cfg.iterations.min(25),
        "initialize + notifications/initialized",
        |_| {
            let sid = mcp_initialize(&endpoint, &token)?;
            let notif = r#"{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}"#;
            let resp = post_mcp(&endpoint, &token, sid.as_deref(), notif)?;
            if !(200..300).contains(&resp.status) {
                return Err(format!("notifications/initialized HTTP {}", resp.status));
            }
            Ok(())
        },
    ));

    // 5. tools/list
    records.push(run_latency_bench(
        "mcp_tools_list",
        cfg.iterations,
        "JSON-RPC tools/list",
        |i| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/list","params":{{}}}}"#,
                i + 1000
            );
            let resp = post_mcp(&endpoint, &token, session_id.as_deref(), &body)?;
            ensure_jsonrpc_ok(&resp)
        },
    ));

    // 6. tools/call baseline (workspace_info)
    records.push(run_latency_bench(
        "mcp_tools_call_workspace_info",
        cfg.iterations,
        "tools/call workspace_info",
        |i| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"workspace_info","arguments":{{}}}}}}"#,
                i + 2000
            );
            let resp = post_mcp(&endpoint, &token, session_id.as_deref(), &body)?;
            ensure_jsonrpc_ok(&resp)
        },
    ));

    // 7. Small fs_read (~1 KiB)
    let small_note = format!("{} bytes fixture", corpus_stats.small_bytes);
    records.push(run_latency_bench(
        "fs_read_small_1kib",
        cfg.iterations,
        &small_note,
        |i| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"fs_read","arguments":{{"workspace":"{}","path":"small.txt"}}}}}}"#,
                i + 3000,
                json_escape(&cfg.workspace_alias)
            );
            let resp = post_mcp(&endpoint, &token, session_id.as_deref(), &body)?;
            ensure_jsonrpc_ok(&resp)
        },
    ));

    // 8. Large fs_read (~256 KiB)
    let large_note = format!("{} bytes fixture", corpus_stats.large_bytes);
    records.push(run_latency_bench(
        "fs_read_large_256kib",
        cfg.iterations,
        &large_note,
        |i| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"fs_read","arguments":{{"workspace":"{}","path":"large.txt"}}}}}}"#,
                i + 4000,
                json_escape(&cfg.workspace_alias)
            );
            let resp = post_mcp(&endpoint, &token, session_id.as_deref(), &body)?;
            ensure_jsonrpc_ok(&resp)
        },
    ));

    // 9. fs_search across 200 deterministic files
    let search_note = format!(
        "{} files ({} KiB corpus)",
        corpus_stats.corpus_files,
        corpus_stats.corpus_bytes / 1024
    );
    records.push(run_latency_bench(
        "fs_search_200_files",
        cfg.iterations.min(30),
        &search_note,
        |i| {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"fs_search","arguments":{{"workspace":"{}","query":"PC_BENCH_NEEDLE_042"}}}}}}"#,
                i + 5000,
                json_escape(&cfg.workspace_alias)
            );
            let resp = post_mcp(&endpoint, &token, session_id.as_deref(), &body)?;
            ensure_jsonrpc_ok(&resp)
        },
    ));

    // 10. Atomic fs_patch (alternating state A <-> B so every iteration mutates atomically)
    records.push(run_latency_bench(
        "fs_patch_atomic",
        cfg.iterations.min(30),
        "alternating atomic fs_patch with checkpoint",
        |i| {
            let (old_str, new_str) = if i % 2 == 0 {
                ("BENCH_STATE_ALPHA", "BENCH_STATE_BETA")
            } else {
                ("BENCH_STATE_BETA", "BENCH_STATE_ALPHA")
            };
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"fs_patch","arguments":{{"workspace":"{}","path":"patch_target.txt","old_text":"{}","new_text":"{}"}}}}}}"#,
                i + 6000,
                json_escape(&cfg.workspace_alias),
                old_str,
                new_str
            );
            let resp = post_mcp(&endpoint, &token, session_id.as_deref(), &body)?;
            ensure_jsonrpc_ok(&resp)
        },
    ));

    // 11. 16-concurrency & 64-concurrency throughput & tail latency
    records.push(BenchRecord {
        name: String::from("concurrency_16"),
        outcome: run_concurrency_bench(
            &endpoint,
            &token,
            session_id.as_deref(),
            16,
            cfg.concurrency_requests_16,
        ),
    });

    records.push(BenchRecord {
        name: String::from("concurrency_64"),
        outcome: run_concurrency_bench(
            &endpoint,
            &token,
            session_id.as_deref(),
            64,
            cfg.concurrency_requests_64,
        ),
    });

    drop(managed_child);
    print_summary(&records, cfg.json_out.as_deref())?;
    Ok(0)
}

#[derive(Debug)]
struct CorpusStats {
    small_bytes: usize,
    large_bytes: usize,
    corpus_files: usize,
    corpus_bytes: usize,
}

fn populate_bench_workspace(root: &Path) -> Result<CorpusStats, String> {
    let small_content = "PC small benchmark fixture line 0123456789abcdef.\n".repeat(20);
    fs::write(root.join("small.txt"), &small_content)
        .map_err(|e| format!("failed to write small.txt: {e}"))?;

    let large_line = "PC large benchmark fixture payload 0123456789abcdef0123456789abcdef.\n";
    let large_content = large_line.repeat(3800); // ~266 KiB
    fs::write(root.join("large.txt"), &large_content)
        .map_err(|e| format!("failed to write large.txt: {e}"))?;

    let patch_content = "header = \"pc-bench\"\nstate = \"BENCH_STATE_ALPHA\"\nfooter = true\n";
    fs::write(root.join("patch_target.txt"), patch_content)
        .map_err(|e| format!("failed to write patch_target.txt: {e}"))?;

    let src_dir = root.join("src");
    fs::create_dir_all(&src_dir).map_err(|e| format!("failed to create src/: {e}"))?;

    let corpus_files = 200usize;
    let mut corpus_bytes = 0usize;
    for idx in 0..corpus_files {
        let mut buf = String::with_capacity(6144);
        for line in 0..80 {
            if idx == 42 && line == 37 {
                buf.push_str("pub const MARKER: &str = \"PC_BENCH_NEEDLE_042\";\n");
            } else {
                buf.push_str(&format!(
                    "pub fn module_{idx:03}_fn_{line:02}(x: u64) -> u64 {{ x.wrapping_add({line}) }}\n"
                ));
            }
        }
        corpus_bytes += buf.len();
        fs::write(src_dir.join(format!("mod_{idx:03}.rs")), &buf)
            .map_err(|e| format!("failed to write corpus file {idx}: {e}"))?;
    }

    Ok(CorpusStats {
        small_bytes: small_content.len(),
        large_bytes: large_content.len(),
        corpus_files,
        corpus_bytes,
    })
}

fn write_bench_config(
    path: &Path,
    mcp_port: u16,
    admin_port: u16,
    workspace_dir: &Path,
    data_dir: &Path,
    alias: &str,
) -> Result<(), String> {
    let toml_text = format!(
        "listen_mcp = \"127.0.0.1:{mcp_port}\"\n\
         listen_admin = \"127.0.0.1:{admin_port}\"\n\
         public_origin = \"http://127.0.0.1:{mcp_port}\"\n\
         profile = \"Standard\"\n\
         computer_scope = \"Disabled\"\n\
         data_dir = \"{}\"\n\
         coalesce_text_blocks = true\n\
         omit_structured_content_for_web = true\n\
         idle_timeout_secs = 0\n\
         \n\
         [[workspaces]]\n\
         alias = \"{}\"\n\
         path = \"{}\"\n\
         mode = \"ReadWrite\"\n",
        toml_escape(&data_dir.display().to_string()),
        toml_escape(alias),
        toml_escape(&workspace_dir.display().to_string()),
    );
    fs::write(path, toml_text).map_err(|e| format!("failed to write bench config: {e}"))
}

fn spawn_pc_daemon(bin: &Path, config_path: &Path) -> Result<Child, String> {
    Command::new(bin)
        .arg("serve")
        .arg("--config")
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", bin.display()))
}

fn bench_cold_startup(
    bin: &Path,
    temp_root: &Path,
    workspace_dir: &Path,
    cfg: &BenchConfig,
) -> Result<BenchRecord, String> {
    let mut samples = Vec::with_capacity(cfg.startup_runs);
    for run_idx in 0..cfg.startup_runs {
        let mcp_port = reserve_ephemeral_port()?;
        let admin_port = reserve_ephemeral_port()?;
        let data_dir = temp_root.join(format!("startup_data_{run_idx}"));
        fs::create_dir_all(&data_dir)
            .map_err(|e| format!("failed to create startup data dir: {e}"))?;
        let cfg_path = temp_root.join(format!("startup_{run_idx}.toml"));
        write_bench_config(
            &cfg_path,
            mcp_port,
            admin_port,
            workspace_dir,
            &data_dir,
            &cfg.workspace_alias,
        )?;
        let ep = ParsedEndpoint {
            host: String::from("127.0.0.1"),
            port: mcp_port,
            base_path: String::from("/mcp"),
        };

        let start = Instant::now();
        let child = spawn_pc_daemon(bin, &cfg_path)?;
        let mut guard = ChildGuard::new(child);
        if let Err(e) = wait_for_healthz(&ep, Duration::from_secs(10)) {
            guard.stop();
            return Ok(BenchRecord {
                name: String::from("cold_startup"),
                outcome: BenchOutcome::Failed(format!("run {run_idx} failed: {e}")),
            });
        }
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        samples.push(elapsed_ms);
        guard.stop();
    }

    Ok(BenchRecord {
        name: String::from("cold_startup"),
        outcome: BenchOutcome::Measured(summarize_latencies(
            &samples,
            "spawn pc serve -> HTTP 200 /healthz",
        )),
    })
}

fn wait_for_healthz(ep: &ParsedEndpoint, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(resp) = http_request(ep, "GET", "/healthz", &[], None) {
            if resp.status == 200 {
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(1));
    }
    Err(format!(
        "timed out waiting {}ms for GET {}/healthz",
        timeout.as_millis(),
        ep.origin()
    ))
}

fn measure_idle_resources(pid: u32, idle_secs: u64) -> Result<IdleSummary, String> {
    let window = Duration::from_secs(idle_secs.max(1));
    let ticks_before = read_proc_cpu_ticks(pid)?;
    let t0 = Instant::now();
    thread::sleep(window);
    let elapsed = t0.elapsed().as_secs_f64();
    let ticks_after = read_proc_cpu_ticks(pid)?;
    let (vm_rss_kib, vm_hwm_kib) = read_proc_memory_kib(pid)?;

    let delta_ticks = ticks_after.saturating_sub(ticks_before) as f64;
    let cpu_secs = delta_ticks / USER_HZ_FALLBACK;
    let cpu_percent = if elapsed > 0.0 {
        (cpu_secs / elapsed) * 100.0
    } else {
        0.0
    };

    Ok(IdleSummary {
        pid,
        window_secs: elapsed,
        vm_rss_mib: vm_rss_kib as f64 / 1024.0,
        vm_hwm_mib: vm_hwm_kib as f64 / 1024.0,
        cpu_percent,
    })
}

fn read_proc_cpu_ticks(pid: u32) -> Result<u64, String> {
    let stat_path = format!("/proc/{pid}/stat");
    let text = fs::read_to_string(&stat_path)
        .map_err(|e| format!("failed to read {stat_path}: {e}"))?;
    let rparen = text
        .rfind(')')
        .ok_or_else(|| format!("malformed {stat_path}"))?;
    let rest = text
        .get(rparen + 2..)
        .ok_or_else(|| format!("truncated {stat_path}"))?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // After comm (field 2), field 3 is index 0; utime is field 14 (idx 11), stime is field 15 (idx 12).
    let utime: u64 = fields
        .get(11)
        .ok_or_else(|| format!("missing utime in {stat_path}"))?
        .parse()
        .map_err(|e| format!("invalid utime: {e}"))?;
    let stime: u64 = fields
        .get(12)
        .ok_or_else(|| format!("missing stime in {stat_path}"))?
        .parse()
        .map_err(|e| format!("invalid stime: {e}"))?;
    Ok(utime.saturating_add(stime))
}

fn read_proc_memory_kib(pid: u32) -> Result<(u64, u64), String> {
    let status_path = format!("/proc/{pid}/status");
    let text = fs::read_to_string(&status_path)
        .map_err(|e| format!("failed to read {status_path}: {e}"))?;
    let mut vm_rss = 0u64;
    let mut vm_hwm = 0u64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(val) = rest.split_whitespace().next() {
                vm_rss = val.parse().unwrap_or(0);
            }
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(val) = rest.split_whitespace().next() {
                vm_hwm = val.parse().unwrap_or(0);
            }
        }
    }
    Ok((vm_rss, vm_hwm))
}

fn run_oauth_pkce_flow(ep: &ParsedEndpoint, pairing_code: &str) -> Result<(String, f64), String> {
    let start = Instant::now();
    let redirect_uri = "http://127.0.0.1/callback";

    // 1. RFC 7591 Dynamic Client Registration (with SEP-837 application_type)
    let dcr_body = format!(
        r#"{{"client_name":"pc-bench","application_type":"web","redirect_uris":["{redirect_uri}"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}}"#
    );
    let dcr_resp = http_request(
        ep,
        "POST",
        "/oauth/register",
        &[("Content-Type", "application/json")],
        Some(&dcr_body),
    )?;
    if !(200..300).contains(&dcr_resp.status) {
        return Err(format!(
            "DCR /oauth/register returned HTTP {}: {}",
            dcr_resp.status, dcr_resp.body
        ));
    }
    let client_id = extract_json_string(&dcr_resp.body, "client_id")
        .ok_or_else(|| format!("missing client_id in DCR response: {}", dcr_resp.body))?;

    // 2. RFC 7636 PKCE S256
    let verifier = "pc-bench-pkce-verifier-0123456789abcdefghijklmnopqrstuvwxyz";
    let challenge = base64url_encode(&sha256(verifier.as_bytes()));
    let resource = ep.resource_url();

    // 3. POST /oauth/authorize with 2-minute pairing code
    let auth_form = format!(
        "client_id={}&redirect_uri={}&response_type=code&code_challenge={}&code_challenge_method=S256&resource={}&state=bench&pairing_code={}&decision=approve",
        url_encode(&client_id),
        url_encode(redirect_uri),
        url_encode(&challenge),
        url_encode(&resource),
        url_encode(pairing_code),
    );
    let auth_resp = http_request(
        ep,
        "POST",
        "/oauth/authorize",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(&auth_form),
    )?;
    let location = auth_resp
        .header("location")
        .ok_or_else(|| {
            format!(
                "/oauth/authorize returned HTTP {} without Location redirect: {}",
                auth_resp.status, auth_resp.body
            )
        })?;
    let auth_code = extract_query_param(location, "code")
        .ok_or_else(|| format!("missing ?code= in authorize Location header: {location}"))?;

    // 4. POST /oauth/token (PKCE S256 + RFC 8707 resource)
    let token_form = format!(
        "grant_type=authorization_code&client_id={}&code={}&redirect_uri={}&code_verifier={}&resource={}",
        url_encode(&client_id),
        url_encode(&auth_code),
        url_encode(redirect_uri),
        url_encode(verifier),
        url_encode(&resource),
    );
    let token_resp = http_request(
        ep,
        "POST",
        "/oauth/token",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(&token_form),
    )?;
    if token_resp.status != 200 {
        return Err(format!(
            "/oauth/token returned HTTP {}: {}",
            token_resp.status, token_resp.body
        ));
    }
    let access_token = extract_json_string(&token_resp.body, "access_token")
        .ok_or_else(|| format!("missing access_token in /oauth/token response: {}", token_resp.body))?;

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    Ok((access_token, elapsed_ms))
}

fn mcp_initialize(ep: &ParsedEndpoint, token: &str) -> Result<Option<String>, String> {
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"{MCP_PROTOCOL_VERSION}","capabilities":{{}},"clientInfo":{{"name":"pc-bench","version":"0.1.0"}}}}}}"#
    );
    let resp = post_mcp(ep, token, None, &body)?;
    ensure_jsonrpc_ok(&resp)?;
    Ok(resp.header("mcp-session-id").map(|s| s.to_string()))
}

fn post_mcp(
    ep: &ParsedEndpoint,
    token: &str,
    session_id: Option<&str>,
    json_body: &str,
) -> Result<HttpResponse, String> {
    let auth_value = format!("Bearer {token}");
    let mut headers: Vec<(&str, &str)> = vec![
        ("Authorization", &auth_value),
        ("Content-Type", "application/json"),
        ("Accept", "application/json, text/event-stream"),
        ("MCP-Protocol-Version", MCP_PROTOCOL_VERSION),
    ];
    if let Some(sid) = session_id {
        headers.push(("Mcp-Session-Id", sid));
    }
    http_request(ep, "POST", &ep.base_path, &headers, Some(json_body))
}

fn ensure_jsonrpc_ok(resp: &HttpResponse) -> Result<(), String> {
    if !(200..300).contains(&resp.status) {
        return Err(format!(
            "HTTP {} from MCP endpoint: {}",
            resp.status,
            truncate(&resp.body, 200)
        ));
    }
    if resp.body.contains(r#""error":"#) || resp.body.contains(r#""isError":true"#) {
        return Err(format!(
            "JSON-RPC/tool error: {}",
            truncate(&resp.body, 240)
        ));
    }
    Ok(())
}

fn run_latency_bench<F>(name: &str, iterations: usize, note: &str, mut f: F) -> BenchRecord
where
    F: FnMut(usize) -> Result<(), String>,
{
    let mut samples = Vec::with_capacity(iterations);
    for i in 0..iterations {
        let t0 = Instant::now();
        if let Err(e) = f(i) {
            return BenchRecord {
                name: name.to_string(),
                outcome: BenchOutcome::Failed(format!("iteration {i} failed: {e}")),
            };
        }
        samples.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    BenchRecord {
        name: name.to_string(),
        outcome: BenchOutcome::Measured(summarize_latencies(&samples, note)),
    }
}

fn run_concurrency_bench(
    ep: &ParsedEndpoint,
    token: &str,
    session_id: Option<&str>,
    workers: usize,
    total_requests: usize,
) -> BenchOutcome {
    let per_worker = (total_requests / workers).max(1);
    let actual_total = per_worker * workers;
    let barrier = Arc::new(Barrier::new(workers + 1));
    let latencies = Arc::new(Mutex::new(Vec::<f64>::with_capacity(actual_total)));
    let succeeded = Arc::new(AtomicUsize::new(0));
    let failed = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(workers);
    for worker_id in 0..workers {
        let ep_c = ep.clone();
        let tok_c = token.to_string();
        let sid_c = session_id.map(|s| s.to_string());
        let bar_c = Arc::clone(&barrier);
        let lat_c = Arc::clone(&latencies);
        let ok_c = Arc::clone(&succeeded);
        let err_c = Arc::clone(&failed);

        handles.push(thread::spawn(move || {
            let mut local_lat = Vec::with_capacity(per_worker);
            bar_c.wait();
            for req_idx in 0..per_worker {
                let id = 100_000 + worker_id * 10_000 + req_idx;
                let body = format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"workspace_info","arguments":{{}}}}}}"#
                );
                let t0 = Instant::now();
                match post_mcp(&ep_c, &tok_c, sid_c.as_deref(), &body).and_then(|r| ensure_jsonrpc_ok(&r)) {
                    Ok(()) => {
                        local_lat.push(t0.elapsed().as_secs_f64() * 1000.0);
                        ok_c.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        err_c.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if let Ok(mut guard) = lat_c.lock() {
                guard.extend_from_slice(&local_lat);
            }
        }));
    }

    barrier.wait();
    let wall_start = Instant::now();
    for handle in handles {
        let _ = handle.join();
    }
    let wall_secs = wall_start.elapsed().as_secs_f64();

    let ok_count = succeeded.load(Ordering::Relaxed);
    let err_count = failed.load(Ordering::Relaxed);
    let mut all_lat = match latencies.lock() {
        Ok(g) => g.clone(),
        Err(_) => return BenchOutcome::Failed(String::from("latency mutex poisoned")),
    };
    if all_lat.is_empty() {
        return BenchOutcome::Failed(format!(
            "all {actual_total} concurrent requests failed ({err_count} errors)"
        ));
    }
    all_lat.sort_by(|a, b| a.total_cmp(b));

    BenchOutcome::Concurrency(ConcurrencySummary {
        workers,
        total_requests: actual_total,
        succeeded: ok_count,
        failed: err_count,
        wall_secs,
        req_per_sec: if wall_secs > 0.0 {
            ok_count as f64 / wall_secs
        } else {
            0.0
        },
        p50_ms: percentile(&all_lat, 50.0),
        p95_ms: percentile(&all_lat, 95.0),
        p99_ms: percentile(&all_lat, 99.0),
        max_ms: all_lat.last().copied().unwrap_or(0.0),
    })
}

fn summarize_latencies(raw: &[f64], note: &str) -> LatencySummary {
    let mut sorted = raw.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let sum: f64 = sorted.iter().sum();
    let mean = if sorted.is_empty() {
        0.0
    } else {
        sum / sorted.len() as f64
    };
    LatencySummary {
        samples: sorted.len(),
        min_ms: sorted.first().copied().unwrap_or(0.0),
        p50_ms: percentile(&sorted, 50.0),
        p95_ms: percentile(&sorted, 95.0),
        p99_ms: percentile(&sorted, 99.0),
        max_ms: sorted.last().copied().unwrap_or(0.0),
        mean_ms: mean,
        note: note.to_string(),
    }
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((pct / 100.0) * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted.get(rank.min(sorted.len() - 1)).copied().unwrap_or(0.0)
}

fn http_request(
    ep: &ParsedEndpoint,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<HttpResponse, String> {
    let addr: SocketAddr = format!("127.0.0.1:{}", ep.port)
        .parse()
        .map_err(|e| format!("invalid loopback addr: {e}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {addr} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_nodelay(true);

    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        ep.host_header()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write headers failed: {e}"))?;
    if !payload.is_empty() {
        stream
            .write_all(payload.as_bytes())
            .map_err(|e| format!("write body failed: {e}"))?;
    }

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("read status line failed: {e}"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed HTTP status line: {status_line}"))?
        .parse()
        .map_err(|e| format!("invalid HTTP status code in '{status_line}': {e}"))?;

    let mut resp_headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("read header failed: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().ok();
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            resp_headers.push((key, val));
        }
    }

    let body_bytes = if chunked {
        read_chunked_body(&mut reader)?
    } else if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("read body ({len} bytes) failed: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| format!("read body to EOF failed: {e}"))?;
        buf
    };

    let body_text = String::from_utf8_lossy(&body_bytes).into_owned();
    Ok(HttpResponse {
        status,
        headers: resp_headers,
        body: body_text,
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .map_err(|e| format!("read chunk size failed: {e}"))?;
        if n == 0 {
            break;
        }
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|e| format!("invalid chunk size '{hex_part}': {e}"))?;
        if size == 0 {
            break;
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| format!("read chunk payload failed: {e}"))?;
        out.extend_from_slice(&chunk);
        let mut crlf = [0u8; 2];
        let _ = reader.read_exact(&mut crlf);
    }
    Ok(out)
}

fn reserve_ephemeral_port() -> Result<u16, String> {
    let listener =
        TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind ephemeral port failed: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

fn print_summary(records: &[BenchRecord], json_out: Option<&Path>) -> Result<(), String> {
    println!("| Benchmark | Status | Key Metrics |");
    println!("| --- | --- | --- |");
    for rec in records {
        match &rec.outcome {
            BenchOutcome::Measured(s) => {
                println!(
                    "| `{}` | MEASURED | n={}, min={:.2}ms, P50={:.2}ms, P95={:.2}ms, P99={:.2}ms, max={:.2}ms ({}) |",
                    rec.name, s.samples, s.min_ms, s.p50_ms, s.p95_ms, s.p99_ms, s.max_ms, s.note
                );
            }
            BenchOutcome::Concurrency(c) => {
                println!(
                    "| `{}` | MEASURED | workers={}, ok={}/{}, err={}, {:.1} req/s, P50={:.2}ms, P95={:.2}ms, P99={:.2}ms, max={:.2}ms |",
                    rec.name,
                    c.workers,
                    c.succeeded,
                    c.total_requests,
                    c.failed,
                    c.req_per_sec,
                    c.p50_ms,
                    c.p95_ms,
                    c.p99_ms,
                    c.max_ms
                );
            }
            BenchOutcome::Idle(i) => {
                println!(
                    "| `{}` | MEASURED | pid={}, RSS={:.2} MiB, HWM={:.2} MiB, CPU={:.2}% (over {:.1}s) |",
                    rec.name, i.pid, i.vm_rss_mib, i.vm_hwm_mib, i.cpu_percent, i.window_secs
                );
            }
            BenchOutcome::Skipped(reason) => {
                println!("| `{}` | SKIPPED | {} |", rec.name, reason);
            }
            BenchOutcome::Failed(reason) => {
                println!("| `{}` | FAILED | {} |", rec.name, reason);
            }
        }
    }

    if let Some(path) = json_out {
        let json = render_json(records);
        fs::write(path, json)
            .map_err(|e| format!("failed to write JSON report {}: {e}", path.display()))?;
        println!("\nWrote JSON report to {}", path.display());
    }
    Ok(())
}

fn render_json(records: &[BenchRecord]) -> String {
    let mut out = String::from("{\n  \"benchmarks\": [\n");
    for (idx, rec) in records.iter().enumerate() {
        let comma = if idx + 1 < records.len() { "," } else { "" };
        match &rec.outcome {
            BenchOutcome::Measured(s) => {
                out.push_str(&format!(
                    "    {{\"name\":\"{}\",\"status\":\"measured\",\"samples\":{},\"min_ms\":{:.4},\"mean_ms\":{:.4},\"p50_ms\":{:.4},\"p95_ms\":{:.4},\"p99_ms\":{:.4},\"max_ms\":{:.4},\"note\":\"{}\"}}{}\n",
                    json_escape(&rec.name),
                    s.samples,
                    s.min_ms,
                    s.mean_ms,
                    s.p50_ms,
                    s.p95_ms,
                    s.p99_ms,
                    s.max_ms,
                    json_escape(&s.note),
                    comma
                ));
            }
            BenchOutcome::Concurrency(c) => {
                out.push_str(&format!(
                    "    {{\"name\":\"{}\",\"status\":\"measured\",\"workers\":{},\"total_requests\":{},\"succeeded\":{},\"failed\":{},\"wall_secs\":{:.4},\"req_per_sec\":{:.2},\"p50_ms\":{:.4},\"p95_ms\":{:.4},\"p99_ms\":{:.4},\"max_ms\":{:.4}}}{}\n",
                    json_escape(&rec.name),
                    c.workers,
                    c.total_requests,
                    c.succeeded,
                    c.failed,
                    c.wall_secs,
                    c.req_per_sec,
                    c.p50_ms,
                    c.p95_ms,
                    c.p99_ms,
                    c.max_ms,
                    comma
                ));
            }
            BenchOutcome::Idle(i) => {
                out.push_str(&format!(
                    "    {{\"name\":\"{}\",\"status\":\"measured\",\"pid\":{},\"window_secs\":{:.3},\"vm_rss_mib\":{:.4},\"vm_hwm_mib\":{:.4},\"cpu_percent\":{:.4}}}{}\n",
                    json_escape(&rec.name),
                    i.pid,
                    i.window_secs,
                    i.vm_rss_mib,
                    i.vm_hwm_mib,
                    i.cpu_percent,
                    comma
                ));
            }
            BenchOutcome::Skipped(r) => {
                out.push_str(&format!(
                    "    {{\"name\":\"{}\",\"status\":\"skipped\",\"reason\":\"{}\"}}{}\n",
                    json_escape(&rec.name),
                    json_escape(r),
                    comma
                ));
            }
            BenchOutcome::Failed(r) => {
                out.push_str(&format!(
                    "    {{\"name\":\"{}\",\"status\":\"failed\",\"reason\":\"{}\"}}{}\n",
                    json_escape(&rec.name),
                    json_escape(r),
                    comma
                ));
            }
        }
    }
    out.push_str("  ]\n}\n");
    out
}

fn parse_args(args: Vec<String>) -> Result<BenchConfig, String> {
    let mut cfg = BenchConfig::default();
    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            "--bin" => {
                idx += 1;
                cfg.bin_path = PathBuf::from(next_arg(&args, idx, "--bin")?);
            }
            "--mcp-url" => {
                idx += 1;
                cfg.mcp_url = Some(next_arg(&args, idx, "--mcp-url")?);
            }
            "--token" => {
                idx += 1;
                cfg.bearer_token = Some(next_arg(&args, idx, "--token")?);
            }
            "--pairing-code" => {
                idx += 1;
                cfg.pairing_code = Some(next_arg(&args, idx, "--pairing-code")?);
            }
            "--pid" => {
                idx += 1;
                cfg.target_pid = Some(
                    next_arg(&args, idx, "--pid")?
                        .parse()
                        .map_err(|e| format!("invalid --pid: {e}"))?,
                );
            }
            "--workspace" => {
                idx += 1;
                cfg.workspace_alias = next_arg(&args, idx, "--workspace")?;
            }
            "--startup-runs" => {
                idx += 1;
                cfg.startup_runs = next_arg(&args, idx, "--startup-runs")?
                    .parse()
                    .map_err(|e| format!("invalid --startup-runs: {e}"))?;
            }
            "--iterations" => {
                idx += 1;
                cfg.iterations = next_arg(&args, idx, "--iterations")?
                    .parse()
                    .map_err(|e| format!("invalid --iterations: {e}"))?;
            }
            "--idle-secs" => {
                idx += 1;
                cfg.idle_secs = next_arg(&args, idx, "--idle-secs")?
                    .parse()
                    .map_err(|e| format!("invalid --idle-secs: {e}"))?;
            }
            "--json" => {
                idx += 1;
                cfg.json_out = Some(PathBuf::from(next_arg(&args, idx, "--json")?));
            }
            other => {
                return Err(format!("unknown argument '{other}' (use --help)"));
            }
        }
        idx += 1;
    }
    Ok(cfg)
}

fn next_arg(args: &[String], idx: usize, flag: &str) -> Result<String, String> {
    args.get(idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn print_help() {
    let _ = writeln!(
        io::stdout(),
        "PC Local-Loopback Benchmark Harness\n\n\
         USAGE:\n  bench_pc [OPTIONS]\n\n\
         OPTIONS:\n  \
           --bin <PATH>            Path to pc binary (default: target/release/pc)\n  \
           --mcp-url <URL>         Benchmark an already-running local http://127.0.0.1:<port>/mcp server\n  \
           --pid <PID>             PID of external pc process for /proc RSS/CPU sampling\n  \
           --token <BEARER>        Pre-issued OAuth 2.1 Bearer access token\n  \
           --pairing-code <CODE>   2-minute pairing code to benchmark cold OAuth 2.1 DCR+PKCE S256\n  \
           --workspace <ALIAS>     Workspace alias (default: bench)\n  \
           --startup-runs <N>      Cold startup iterations (default: 5)\n  \
           --iterations <N>        Per-operation latency iterations (default: 50)\n  \
           --idle-secs <SECS>      Idle RSS/CPU observation window (default: 3)\n  \
           --json <PATH>           Write machine-readable JSON benchmark report\n  \
           -h, --help              Show this help"
    );
}

fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    if !after_colon.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for ch in after_colon[1..].chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn extract_query_param(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn toml_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn truncate(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        format!("{}...", &s[..max_len])
    }
}

/// Pure safe Rust SHA-256 (FIPS 180-4) for RFC 7636 PKCE S256 without external dependencies.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        let bytes = word.to_be_bytes();
        digest[4 * i..4 * i + 4].copy_from_slice(&bytes);
    }
    digest
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}
