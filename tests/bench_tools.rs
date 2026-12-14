//! End-to-end per-tool latency benchmark for all 16 core MCP tools + `tools/list`.
//!
//! Run in release mode:
//!   cargo test --release -p pc-integration-tests --test bench_tools -- --ignored --nocapture

use std::fs;
use std::process::Command;
use std::time::Instant;

use pc_core::{ComputerScope, SecurityProfile};
use pc_integration_tests::{HarnessOptions, TestHarness, make_caller};
use serde_json::{Value, json};

fn percentile(sorted_us: &[f64], p: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() - 1) as f64 * p).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

fn bench_jsonrpc(
    harness: &TestHarness,
    caller: &pc_core::CallerIdentity,
    name: &str,
    warmup: usize,
    iters: usize,
    mut make_req: impl FnMut(usize) -> Vec<u8>,
) {
    for i in 0..warmup {
        let payload = make_req(i);
        let out = harness
            .mcp
            .handle_jsonrpc_bytes(&payload, caller, SecurityProfile::Elevated, None);
        assert_eq!(out.status.as_u16(), 200, "warmup failed for {name}");
    }

    let mut samples_us = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for i in 0..iters {
        let payload = make_req(warmup + i);
        let t0 = Instant::now();
        let out = harness
            .mcp
            .handle_jsonrpc_bytes(&payload, caller, SecurityProfile::Elevated, None);
        let dt_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
        assert_eq!(out.status.as_u16(), 200, "iter {i} failed for {name}");
        if let Some(body) = out.body {
            let v: Value = serde_json::from_slice(&body).expect("valid jsonrpc");
            assert!(
                v.get("error").is_none(),
                "jsonrpc error for {name}: {v}"
            );
            assert!(
                v["result"].get("isError").and_then(Value::as_bool) != Some(true),
                "tool error for {name}: {v}"
            );
        }
        samples_us.push(dt_us);
    }
    let total_s = total_start.elapsed().as_secs_f64();
    samples_us.sort_by(|a, b| a.total_cmp(b));
    let p50 = percentile(&samples_us, 0.50);
    let p95 = percentile(&samples_us, 0.95);
    let p99 = percentile(&samples_us, 0.99);
    let ops = (iters as f64) / total_s.max(1e-9);
    println!(
        "{name:<22} | iters={iters:<4} | p50={p50:>9.1} us | p95={p95:>9.1} us | p99={p99:>9.1} us | {ops:>9.1} ops/s"
    );
}

fn tool_call_bytes(tool: &str, args: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool,
            "arguments": args,
        }
    }))
    .expect("serialize tool call")
}

#[test]
#[ignore]
fn benchmark_all_16_core_tools() {
    let harness = TestHarness::with_options(HarnessOptions {
        profile: SecurityProfile::Elevated,
        computer_scope: ComputerScope::Disabled,
        ..HarnessOptions::default()
    });

    // Enable wildcard exec_allowlist for shell_run / python_run / git
    {
        let mut cfg = harness.state.current_config().as_ref().clone();
        cfg.exec_allowlist = vec!["*".to_string()];
        harness.state.reload_config(cfg);
    }

    // Populate realistic dummy workspace: 500 nested source files + real git repo
    let root = &harness.rw_workspace;
    for dir_idx in 0..10 {
        let sub = root.join(format!("pkg_{dir_idx:02}/src"));
        fs::create_dir_all(&sub).expect("create dummy dirs");
        for file_idx in 0..50 {
            let path = sub.join(format!("mod_{file_idx:02}.rs"));
            let content = format!(
                "//! Dummy module {dir_idx}_{file_idx}\n\
                 pub struct Widget{dir_idx}_{file_idx} {{ pub count: usize }}\n\
                 pub fn compute_{dir_idx}_{file_idx}(x: usize) -> usize {{\n\
                     // PC_BENCH_MARKER_{dir_idx}_{file_idx}\n\
                     let base = x * 3 + {file_idx};\n\
                     base.wrapping_add({dir_idx})\n\
                 }}\n\
                 pub fn helper_needle_{dir_idx}_{file_idx}() -> &'static str {{\n\
                     \"BENCH_NEEDLE_TARGET\"\n\
                 }}\n"
            );
            fs::write(&path, content).expect("write dummy file");
        }
    }

    // Initialize a real git repo in the dummy workspace
    let _ = Command::new("git").args(["init", "-q"]).current_dir(root).status();
    let _ = Command::new("git")
        .args(["config", "user.email", "bench@local"])
        .current_dir(root)
        .status();
    let _ = Command::new("git")
        .args(["config", "user.name", "Bench"])
        .current_dir(root)
        .status();
    let _ = Command::new("git").args(["add", "."]).current_dir(root).status();
    let _ = Command::new("git")
        .args(["commit", "-q", "-m", "init dummy repo"])
        .current_dir(root)
        .status();

    let caller = make_caller(SecurityProfile::Elevated, ComputerScope::Disabled, "bench-client", false);

    println!("\n================ PC v1.0.0 ZERO-RUNTIME BARE-METAL RELEASE BENCHMARK (500 dummy files) ================");
    println!(
        "{:<22} | {:<10} | {:>12} | {:>12} | {:>12} | {:>15}",
        "TOOL / METHOD", "ITERS", "p50", "p95", "p99", "THROUGHPUT"
    );
    println!("{}", "-".repeat(98));

    // 0. tools/list (hot cached path)
    let tools_list_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}
    }))
    .expect("serialize");
    bench_jsonrpc(&harness, &caller, "tools/list", 20, 500, |_| {
        tools_list_req.clone()
    });

    // 1. workspace_info
    bench_jsonrpc(&harness, &caller, "workspace_info", 10, 200, |_| {
        tool_call_bytes("workspace_info", json!({}))
    });

    // 2. fs_list
    bench_jsonrpc(&harness, &caller, "fs_list", 10, 200, |_| {
        tool_call_bytes("fs_list", json!({ "workspace": "repo", "path": "pkg_00/src" }))
    });

    // 3. fs_read
    bench_jsonrpc(&harness, &caller, "fs_read", 10, 200, |_| {
        tool_call_bytes(
            "fs_read",
            json!({ "workspace": "repo", "path": "pkg_00/src/mod_00.rs" }),
        )
    });

    // 4. fs_read_batch (5 files)
    bench_jsonrpc(&harness, &caller, "fs_read_batch (5f)", 5, 100, |_| {
        tool_call_bytes(
            "fs_read_batch",
            json!({
                "workspace": "repo",
                "items": [
                    { "path": "pkg_00/src/mod_00.rs" },
                    { "path": "pkg_01/src/mod_10.rs" },
                    { "path": "pkg_02/src/mod_20.rs" },
                    { "path": "pkg_03/src/mod_30.rs" },
                    { "path": "pkg_04/src/mod_40.rs" }
                ]
            }),
        )
    });

    // 5. fs_outline
    bench_jsonrpc(&harness, &caller, "fs_outline", 10, 200, |_| {
        tool_call_bytes(
            "fs_outline",
            json!({ "workspace": "repo", "path": "pkg_00/src/mod_00.rs" }),
        )
    });

    // 6. fs_search (500 files, warmed FileIndex + ContentCache + parallel AVX2 SIMD hot path)
    bench_jsonrpc(&harness, &caller, "fs_search (500f)", 5, 50, |_| {
        tool_call_bytes(
            "fs_search",
            json!({
                "workspace": "repo",
                "query": "PC_BENCH_MARKER_07_42",
                "max_results": 20
            }),
        )
    });

    // 7. fs_glob (500 files, warmed FileIndex + zero-dep glob engine)
    bench_jsonrpc(&harness, &caller, "fs_glob (500f)", 5, 50, |_| {
        tool_call_bytes(
            "fs_glob",
            json!({
                "workspace": "repo",
                "pattern": "**/mod_4*.rs"
            }),
        )
    });

    // 8. fs_write
    bench_jsonrpc(&harness, &caller, "fs_write", 5, 80, |i| {
        tool_call_bytes(
            "fs_write",
            json!({
                "workspace": "repo",
                "path": "bench_tmp/write_target.txt",
                "content": format!("hello bench iteration {i}\n"),
                "create_dirs": true
            }),
        )
    });

    // 9. fs_edit
    fs::write(
        root.join("bench_tmp/edit_target.txt"),
        "version = \"0\"\nbody = true\n",
    )
    .expect("seed edit target");
    bench_jsonrpc(&harness, &caller, "fs_edit", 5, 80, |i| {
        let prev = if i == 0 {
            "version = \"0\"".to_string()
        } else {
            format!("version = \"{}\"", i - 1)
        };
        let next = format!("version = \"{i}\"");
        tool_call_bytes(
            "fs_edit",
            json!({
                "workspace": "repo",
                "path": "bench_tmp/edit_target.txt",
                "old_string": prev,
                "new_string": next
            }),
        )
    });

    // 10. fs_replace_batch (dry_run across 500 files, warmed FileIndex/ContentCache)
    bench_jsonrpc(&harness, &caller, "fs_replace_batch", 3, 25, |_| {
        tool_call_bytes(
            "fs_replace_batch",
            json!({
                "workspace": "repo",
                "query": "PC_BENCH_MARKER_09_49",
                "replacement": "PC_BENCH_MARKER_09_49_NEW",
                "dry_run": true
            }),
        )
    });

    // 11. fs_move + 12. fs_delete
    bench_jsonrpc(&harness, &caller, "fs_move", 5, 60, |i| {
        let src = format!("bench_tmp/mv_{i}_a.txt");
        let dst = format!("bench_tmp/mv_{i}_b.txt");
        fs::write(root.join(&src), "move payload").expect("seed move");
        tool_call_bytes(
            "fs_move",
            json!({ "workspace": "repo", "from_path": src, "to_path": dst }),
        )
    });

    bench_jsonrpc(&harness, &caller, "fs_delete", 5, 60, |i| {
        let target = format!("bench_tmp/del_{i}.txt");
        fs::write(root.join(&target), "delete payload").expect("seed delete");
        tool_call_bytes(
            "fs_delete",
            json!({ "workspace": "repo", "path": target }),
        )
    });

    // 13. git (status --short, warmed native .git/index-verified GitStatusCache)
    bench_jsonrpc(&harness, &caller, "git (status)", 3, 30, |_| {
        tool_call_bytes(
            "git",
            json!({ "workspace": "repo", "args": ["status", "--short"] }),
        )
    });

    // 14. shell_run (echo ok, warmed persistent shell worker)
    bench_jsonrpc(&harness, &caller, "shell_run (echo)", 3, 30, |_| {
        tool_call_bytes(
            "shell_run",
            json!({ "workspace": "repo", "command": "echo ok" }),
        )
    });

    // 15. python_run (print 1+1, warmed persistent Python worker)
    bench_jsonrpc(&harness, &caller, "python_run (1+1)", 3, 25, |_| {
        tool_call_bytes(
            "python_run",
            json!({ "workspace": "repo", "code": "print(1 + 1)" }),
        )
    });

    // 16. exec_manage (list)
    bench_jsonrpc(&harness, &caller, "exec_manage (list)", 10, 200, |_| {
        tool_call_bytes("exec_manage", json!({ "action": "list" }))
    });

    println!("{}", "=".repeat(98));
}
