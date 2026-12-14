#![forbid(unsafe_code)]

//! Pure-Rust Myers O((N+M)D) line diff producing standard unified diff output.

use std::fmt::Write as _;

const MAX_MYERS_D: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// Computes a standard unified diff between `old` and `new` with `context_lines` of context.
///
/// Returns an empty string when `old` and `new` have identical lines.
#[must_use]
pub fn unified_diff(
    old_label: &str,
    new_label: &str,
    old: &str,
    new: &str,
    context_lines: usize,
) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();

    let ops = myers_diff(&old_lines, &new_lines);
    if !ops.iter().any(|op| !matches!(op, DiffOp::Equal(_))) {
        return String::new();
    }

    // Track 0-based (old_idx, new_idx) at the start of each op.
    let mut positions = Vec::with_capacity(ops.len() + 1);
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    for &op in &ops {
        positions.push((old_pos, new_pos));
        match op {
            DiffOp::Equal(_) => {
                old_pos += 1;
                new_pos += 1;
            }
            DiffOp::Delete(_) => {
                old_pos += 1;
            }
            DiffOp::Insert(_) => {
                new_pos += 1;
            }
        }
    }
    positions.push((old_pos, new_pos));

    // Group non-equal ops into hunks expanded by `context_lines` and merge overlaps.
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if matches!(op, DiffOp::Equal(_)) {
            continue;
        }
        let start = idx.saturating_sub(context_lines);
        let end = (idx + 1 + context_lines).min(ops.len());
        if let Some(last) = hunks.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        hunks.push((start, end));
    }

    let mut out = String::new();
    let _ = writeln!(out, "--- {old_label}");
    let _ = writeln!(out, "+++ {new_label}");

    for (start, end) in hunks {
        let (old_idx, new_idx) = positions[start];
        let (old_end, new_end) = positions[end];
        let old_len = old_end - old_idx;
        let new_len = new_end - new_idx;
        let old_start = if old_len == 0 { old_idx } else { old_idx + 1 };
        let new_start = if new_len == 0 { new_idx } else { new_idx + 1 };

        let _ = writeln!(out, "@@ -{old_start},{old_len} +{new_start},{new_len} @@");
        for &op in &ops[start..end] {
            match op {
                DiffOp::Equal(line) => {
                    let _ = writeln!(out, " {line}");
                }
                DiffOp::Delete(line) => {
                    let _ = writeln!(out, "-{line}");
                }
                DiffOp::Insert(line) => {
                    let _ = writeln!(out, "+{line}");
                }
            }
        }
    }

    out
}

fn myers_diff<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<DiffOp<'a>> {
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix] == b[prefix] {
        prefix += 1;
    }

    let mut a_end = a.len();
    let mut b_end = b.len();
    while a_end > prefix && b_end > prefix && a[a_end - 1] == b[b_end - 1] {
        a_end -= 1;
        b_end -= 1;
    }

    let mut ops = Vec::with_capacity(a.len() + b.len());
    for &line in &a[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    let mid_a = &a[prefix..a_end];
    let mid_b = &b[prefix..b_end];
    if mid_a.is_empty() {
        for &line in mid_b {
            ops.push(DiffOp::Insert(line));
        }
    } else if mid_b.is_empty() {
        for &line in mid_a {
            ops.push(DiffOp::Delete(line));
        }
    } else {
        ops.extend(myers_core(mid_a, mid_b));
    }

    for &line in &a[a_end..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

fn myers_core<'a>(a: &[&'a str], b: &[&'a str]) -> Vec<DiffOp<'a>> {
    let n = a.len();
    let m = b.len();
    let max_d = (n + m).min(MAX_MYERS_D);
    let offset = max_d as isize;

    let mut v = vec![0usize; 2 * max_d + 1];
    let mut trace: Vec<Vec<usize>> = Vec::new();
    let mut found_d: Option<usize> = None;

    for d in 0..=max_d {
        let d_isize = d as isize;
        if d == 0 {
            let mut x = 0usize;
            let mut y = 0usize;
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[offset as usize] = x;
            trace.push(vec![x]);
            if x == n && y == m {
                found_d = Some(0);
                break;
            }
            continue;
        }

        let mut k = -d_isize;
        while k <= d_isize {
            let idx_k = (k + offset) as usize;
            let x_start = if k == -d_isize
                || (k != d_isize
                    && v[(k - 1 + offset) as usize] < v[(k + 1 + offset) as usize])
            {
                v[(k + 1 + offset) as usize]
            } else {
                v[(k - 1 + offset) as usize] + 1
            };

            let mut x = x_start;
            let mut y = usize::try_from(x as isize - k).unwrap_or(0);
            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }
            v[idx_k] = x;

            if x == n && y == m {
                found_d = Some(d);
                break;
            }
            k += 2;
        }

        let lo = (offset - d_isize) as usize;
        let hi = (offset + d_isize) as usize;
        trace.push(v[lo..=hi].to_vec());

        if found_d.is_some() {
            break;
        }
    }

    let Some(final_d) = found_d else {
        // Fallback when edit distance exceeds MAX_MYERS_D.
        let mut fallback = Vec::with_capacity(n + m);
        for &line in a {
            fallback.push(DiffOp::Delete(line));
        }
        for &line in b {
            fallback.push(DiffOp::Insert(line));
        }
        return fallback;
    };

    let mut ops = Vec::with_capacity(n + m);
    let mut x = n;
    let mut y = m;

    for d in (1..=final_d).rev() {
        let d_isize = d as isize;
        let prev_d_isize = (d - 1) as isize;
        let prev_v = &trace[d - 1];
        let k = x as isize - y as isize;

        let prev_k = if k == -d_isize
            || (k != d_isize
                && prev_v[(k - 1 + prev_d_isize) as usize]
                    < prev_v[(k + 1 + prev_d_isize) as usize])
        {
            k + 1
        } else {
            k - 1
        };

        let prev_x = prev_v[(prev_k + prev_d_isize) as usize];
        let prev_y = usize::try_from(prev_x as isize - prev_k).unwrap_or(0);

        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            ops.push(DiffOp::Equal(a[x]));
        }

        if x > prev_x {
            x -= 1;
            ops.push(DiffOp::Delete(a[x]));
        } else if y > prev_y {
            y -= 1;
            ops.push(DiffOp::Insert(b[y]));
        }
    }

    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        ops.push(DiffOp::Equal(a[x]));
    }

    ops.reverse();
    ops
}

#[cfg(test)]
#[allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn identical_inputs_produce_empty_diff() {
        assert_eq!(unified_diff("a.txt", "b.txt", "one\ntwo\n", "one\ntwo\n", 3), "");
        assert_eq!(unified_diff("a.txt", "b.txt", "", "", 3), "");
    }

    #[test]
    fn single_line_replacement_diff() {
        let old = "alpha\nbeta\ngamma\n";
        let new = "alpha\nBETA\ngamma\n";
        let diff = unified_diff("a/file.txt", "b/file.txt", old, new, 3);
        let expected = "\
--- a/file.txt
+++ b/file.txt
@@ -1,3 +1,3 @@
 alpha
-beta
+BETA
 gamma
";
        assert_eq!(diff, expected);
    }

    #[test]
    fn insert_into_empty_and_delete_to_empty() {
        let ins = unified_diff("old", "new", "", "line1\nline2\n", 3);
        assert_eq!(
            ins,
            "--- old\n+++ new\n@@ -0,0 +1,2 @@\n+line1\n+line2\n"
        );

        let del = unified_diff("old", "new", "line1\nline2\n", "", 3);
        assert_eq!(
            del,
            "--- old\n+++ new\n@@ -1,2 +0,0 @@\n-line1\n-line2\n"
        );
    }

    #[test]
    fn multiple_separate_hunks_with_context() {
        let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n";
        let new = "1\nTWO\n3\n4\n5\n6\n7\n8\nNINE\n10\n";
        let diff = unified_diff("old.rs", "new.rs", old, new, 1);
        let expected = "\
--- old.rs
+++ new.rs
@@ -1,3 +1,3 @@
 1
-2
+TWO
 3
@@ -8,3 +8,3 @@
 8
-9
+NINE
 10
";
        assert_eq!(diff, expected);
    }

    #[test]
    fn zero_context_insertion_at_end() {
        let old = "a\nb\n";
        let new = "a\nb\nc\n";
        let diff = unified_diff("old", "new", old, new, 0);
        assert_eq!(diff, "--- old\n+++ new\n@@ -2,0 +3,1 @@\n+c\n");
    }
}
