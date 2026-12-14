#![deny(unsafe_code)]

//! Bare-metal Linux syscall, epoll reactor, and AVX2 SIMD kernels for `pc`.
//!
//! All `unsafe` code is isolated inside the submodules [`epoll_rt`], [`simd_fs`],
//! and [`simd_json`], exposing safe RAII wrappers and runtime-dispatched SIMD
//! primitives with zero external dependencies beyond `libc`.

pub mod epoll_rt;
pub mod simd_fs;
pub mod simd_json;

pub use epoll_rt::{
    EpollEvent, EpollReactor, EventFd, install_shutdown_signal_handler, poll_two_fds,
    set_nonblocking,
};
pub use simd_fs::{
    FastDirEntry, InotifyWatcher, MmapFile, MmapSlice, SafeDir, SafeMetadata, contains_nul,
    contains_subslice, contains_subslice_ascii_nocase, count_newlines, find_all_subslice,
    find_all_subslice_ascii_nocase, find_all_subslice_positions, intersect_bitsets_inplace,
    line_bounds_at, map_file_readonly, read_dir_fast,
};
pub use simd_json::{fast_extract_jsonrpc_method, scan_structural_positions};
