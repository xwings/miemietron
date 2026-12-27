//! Process memory usage helper shared by the `/connections` snapshot and the
//! `/memory` API endpoint.

#[cfg(windows)]
pub use super::windows::working_set as get_memory_usage;

/// Resident set size of the current process in bytes, read from
/// `/proc/self/statm` (second field, in pages).
#[cfg(unix)]
pub fn get_memory_usage() -> u64 {
    if let Ok(content) = std::fs::read_to_string("/proc/self/statm") {
        if let Some(pages) = content.split_whitespace().nth(1) {
            if let Ok(pages) = pages.parse::<u64>() {
                // SAFETY: it only answers.
                return pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as u64;
            }
        }
    }
    0
}
