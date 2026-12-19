//! Resource limits for **rattle-vm v1**, with defaults tuned to NEAR
//! protocol 88 / nearcore 2.14.0 (cited in `docs/research/feasibility-brief.md`;
//! `docs/design/CONVENTIONS.md` §4).
//!
//! NEAR-hard limits used as the ceiling:
//! - contract wasm code: 4 MiB
//! - linear memory: 64 MiB initial / **128 MiB max** (64 KiB wasm pages, 2048 pages)
//! - per-function wasm operand stack: 8 KiB (interpreter-internal, not our VM stack)
//!
//! VM defaults (proposed, documented; other crates consume these):
//! - bytecode container: 1 MiB
//! - VM stack region (frames + locals + temps + operand stacks): 1 MiB
//! - VM heap region (bump/arena, `WithStorage` blocks): 32 MiB
//! - VM call frames: 1024
//! - logical pricing page: 4096 bytes (ashen parity) though wasm pages are 65536
//!
//! These are *defaults* carried in `ResourceLimits` so a host adapter or the
//! validator can tighten them. Changing a default is consensus-affecting once
//! contracts are deployed.

use vm_types::{GuestAddr, Word};

/// NEAR contract code size cap (4 MiB).
pub const NEAR_MAX_WASM_CODE_BYTES_V1: u64 = 4 * 1024 * 1024;

/// NEAR max linear memory (128 MiB).
pub const NEAR_MAX_MEMORY_BYTES_V1: u64 = 128 * 1024 * 1024;

/// Logical pricing page (4 KiB, ashen parity).
pub const LOGICAL_PAGE_BYTES_V1: u64 = 4096;

/// wasm32 linear-memory page (64 KiB).
pub const WASM_PAGE_BYTES_V1: u64 = 65_536;

/// Default max `.rvm` container size (1 MiB).
pub const MAX_BYTECODE_BYTES_V1: u64 = 1024 * 1024;

/// Default max VM stack region size, all frames (1 MiB).
pub const MAX_STACK_BYTES_V1: u64 = 1024 * 1024;

/// Default max VM heap region size (32 MiB).
pub const MAX_HEAP_BYTES_V1: u64 = 32 * 1024 * 1024;

/// Default max VM call frames.
pub const MAX_FRAMES_V1: u32 = 1024;

/// Default max log bytes emitted per contract call (64 KiB; host adapter may tighten).
pub const MAX_LOG_BYTES_PER_CALL_V1: u64 = 64 * 1024;

/// Maximum opaque storage key length accepted by a host adapter (security-review J.12).
pub const MAX_STORAGE_KEY_BYTES_V1: u64 = 1024;

/// Maximum opaque storage value length accepted by a host adapter.
pub const MAX_STORAGE_VALUE_BYTES_V1: u64 = 64 * 1024;

/// Maximum declared `STORAGE_SCAN_RANGE` output buffer length.
pub const MAX_STORAGE_SCAN_OUT_BYTES_V1: u64 = 64 * 1024;

/// Maximum topics in one `EMIT_LOG` event.
pub const MAX_LOG_TOPICS_V1: u32 = 4;

/// Maximum bytes in one topic.
pub const MAX_LOG_TOPIC_BYTES_V1: u64 = 32;

/// Maximum encoded topics blob length (count, lengths and four 32-byte topics).
pub const MAX_LOG_TOPICS_BYTES_V1: u64 =
    4 + MAX_LOG_TOPICS_V1 as u64 * (4 + MAX_LOG_TOPIC_BYTES_V1);

/// Maximum opaque data bytes in one `EMIT_LOG` event.
pub const MAX_LOG_DATA_BYTES_V1: u64 = 64 * 1024;

/// Maximum SWITCH arms, checked before allocation/iteration (security-review J.5).
/// See docs/design/abi-and-lifecycle.md §14 and validation-and-manifest.md §9.
pub const MAX_SWITCH_ARMS_V1: u16 = 1024;

/// Maximum keys in each SWITCH arm, checked before allocation/iteration (security-review J.5).
/// See docs/design/abi-and-lifecycle.md §14 and validation-and-manifest.md §9.
pub const MAX_SWITCH_KEYS_PER_ARM_V1: u16 = 1024;

/// Maximum projections in a PlaceEnc, checked before allocation/iteration (security-review J.5).
/// See docs/design/abi-and-lifecycle.md §14 and validation-and-manifest.md §9.
pub const MAX_PROJECTIONS_PER_PLACE_V1: u16 = 16;

/// Maximum fields per record or enum-variant field list, checked before allocation/iteration (security-review J.5).
/// See docs/design/abi-and-lifecycle.md §14 and validation-and-manifest.md §9.
pub const MAX_FIELDS_PER_TYPE_V1: u32 = 1024;

/// Maximum parameters per function, checked before allocation/iteration (security-review J.5).
/// See docs/design/abi-and-lifecycle.md §14 and validation-and-manifest.md §9.
pub const MAX_PARAMS_PER_FUNCTION_V1: u32 = 1024;

/// Resource limits for v1 execution/deployment.
///
/// Fields are all `u64`/`u32` so the struct is `Copy` and stable across
/// platforms. Defaults are in [`ResourceLimits::default`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceLimits {
    /// Maximum guest linear memory size in bytes (NEAR ceiling: 128 MiB).
    pub max_memory_bytes: u64,
    /// Maximum interpreter wasm code size in bytes (NEAR ceiling: 4 MiB).
    pub max_wasm_code_bytes: u64,
    /// Maximum `.rvm` bytecode container size in bytes (default 1 MiB).
    pub max_bytecode_bytes: u64,
    /// Maximum VM stack region size in bytes across all frames (default 1 MiB).
    /// Includes frame local storage, temp blocks and operand stacks.
    pub max_stack_bytes: u64,
    /// Maximum VM heap region size in bytes (default 32 MiB). Used for
    /// `WithStorage` blocks and the VM arena.
    pub max_heap_bytes: u64,
    /// Maximum number of simultaneously active VM call frames (default 1024).
    pub max_frames: u32,
    /// Maximum number of entries in the `TYPES` table (default 65536).
    pub max_types: u32,
    /// Maximum number of functions in `FUNCTIONS` (default 4096).
    pub max_functions: u32,
    /// Maximum number of entries in the `CONSTS` pool (default 65536).
    pub max_constants: u32,
    /// Maximum number of `STATICS` entries (default 4096).
    pub max_statics: u32,
    /// Maximum number of locals in one function (default 4096).
    pub max_locals_per_function: u32,
    /// Maximum operand-stack depth in slots for one function frame (default 16384).
    pub max_stack_slots_per_frame: u32,
    /// Maximum simultaneous `WithStorage` blocks per frame (default 64).
    pub max_storage_depth_per_frame: u32,
    /// Logical pricing page size in bytes (default 4096).
    pub logical_page_bytes: u64,
    /// wasm linear-memory page size in bytes (default 65536).
    pub wasm_page_bytes: u64,
    /// Maximum bytes emitted to the host log per contract call (default 64 KiB).
    pub max_log_bytes_per_call: u64,
}

/// Checked alignment; zero remains zero for any nonzero alignment.
const fn align_up_checked(value: u64, alignment: u64) -> Option<u64> {
    if alignment == 0 {
        return None;
    }
    let remainder = value % alignment;
    if remainder == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - remainder)
    }
}

impl ResourceLimits {
    /// Const constructor with the v1 defaults (usable in `const` contexts).
    pub const fn default_limits() -> Self {
        Self {
            max_memory_bytes: NEAR_MAX_MEMORY_BYTES_V1,
            max_wasm_code_bytes: NEAR_MAX_WASM_CODE_BYTES_V1,
            max_bytecode_bytes: MAX_BYTECODE_BYTES_V1,
            max_stack_bytes: MAX_STACK_BYTES_V1,
            max_heap_bytes: MAX_HEAP_BYTES_V1,
            max_frames: MAX_FRAMES_V1,
            max_types: 65_536,
            max_functions: 4_096,
            max_constants: 65_536,
            max_statics: 4_096,
            max_locals_per_function: 4_096,
            max_stack_slots_per_frame: 16_384,
            max_storage_depth_per_frame: 64,
            logical_page_bytes: LOGICAL_PAGE_BYTES_V1,
            wasm_page_bytes: WASM_PAGE_BYTES_V1,
            max_log_bytes_per_call: MAX_LOG_BYTES_PER_CALL_V1,
        }
    }

    /// Maximum number of wasm pages permitted by `max_memory_bytes`.
    pub const fn max_wasm_pages(&self) -> u64 {
        if self.wasm_page_bytes == 0 {
            0
        } else {
            self.max_memory_bytes / self.wasm_page_bytes
        }
    }

    /// Maximum number of logical pricing pages in the whole memory.
    pub const fn max_logical_pages(&self) -> u64 {
        if self.logical_page_bytes == 0 {
            0
        } else {
            self.max_memory_bytes / self.logical_page_bytes
        }
    }

    /// Complete worst-case capacity check for all four regions.
    /// Executable and ReadOnly each use the wasm-page-aligned container cap:
    /// statics live inside the container, so its cap also bounds ReadOnly data.
    /// Zero page size or any alignment/addition overflow fails the check.
    pub const fn layout_fits(&self) -> bool {
        self.layout_fits_for(self.max_bytecode_bytes, self.max_bytecode_bytes)
    }

    /// Check aligned Executable + aligned ReadOnly + heap cap + stack cap
    /// against max_memory_bytes for a particular container and static extent.
    /// This checks layout capacity, not the separate max_bytecode_bytes cap.
    /// Zero page size or any alignment/addition overflow fails the check.
    pub const fn layout_fits_for(&self, bytecode_len: u64, readonly_bytes: u64) -> bool {
        let executable = match align_up_checked(bytecode_len, self.wasm_page_bytes) {
            Some(size) => size,
            None => return false,
        };
        let readonly = match align_up_checked(readonly_bytes, self.wasm_page_bytes) {
            Some(size) => size,
            None => return false,
        };
        let fixed = match executable.checked_add(readonly) {
            Some(size) => size,
            None => return false,
        };
        let with_heap = match fixed.checked_add(self.max_heap_bytes) {
            Some(size) => size,
            None => return false,
        };
        match with_heap.checked_add(self.max_stack_bytes) {
            Some(size) => size <= self.max_memory_bytes,
            None => false,
        }
    }

    /// True when limits fit inside NEAR's hard ceilings and are internally sane.
    pub const fn fits_near_v1(&self) -> bool {
        self.max_memory_bytes <= NEAR_MAX_MEMORY_BYTES_V1
            && self.max_wasm_code_bytes <= NEAR_MAX_WASM_CODE_BYTES_V1
            && self.max_bytecode_bytes <= self.max_memory_bytes
            && self.max_stack_bytes <= self.max_memory_bytes
            && self.max_heap_bytes <= self.max_memory_bytes
            && self.layout_fits()
            && self.max_frames > 0
            && self.logical_page_bytes > 0
            && self.wasm_page_bytes > 0
    }
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self::default_limits()
    }
}

/// Convenience aliases used by other crates.
pub type Gas = vm_types::Gas;
pub type Addr = GuestAddr;
pub type Slot = Word;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_rejects_three_region_sum() {
        let limits = ResourceLimits {
            max_bytecode_bytes: 65_536,
            max_heap_bytes: 65_536,
            max_stack_bytes: 65_536,
            max_memory_bytes: 131_072,
            ..ResourceLimits::default_limits()
        };
        assert!(!limits.fits_near_v1());
    }

    #[test]
    fn layout_includes_aligned_readonly_bound() {
        let limits = ResourceLimits {
            max_memory_bytes: 131_071,
            max_bytecode_bytes: 65_536,
            max_heap_bytes: 0,
            max_stack_bytes: 0,
            ..ResourceLimits::default_limits()
        };
        assert!(!limits.layout_fits());
        assert!(!limits.fits_near_v1());
    }

    #[test]
    fn layout_for_alignment_boundaries_and_overflow() {
        let mut limits = ResourceLimits {
            max_memory_bytes: 65_535,
            max_heap_bytes: 0,
            max_stack_bytes: 0,
            ..ResourceLimits::default_limits()
        };
        assert!(!limits.layout_fits_for(1, 0));
        limits.max_memory_bytes = 65_536;
        assert!(limits.layout_fits_for(1, 0));
        assert!(!limits.layout_fits_for(1, 1));
        assert!(!limits.layout_fits_for(u64::MAX, 0));
        assert!(!limits.layout_fits_for(0, u64::MAX));
        limits.max_memory_bytes = u64::MAX;
        limits.wasm_page_bytes = 1;
        assert!(limits.layout_fits_for(u64::MAX, 0));
        assert!(!limits.layout_fits_for(u64::MAX, 1));
        limits.max_heap_bytes = u64::MAX;
        assert!(!limits.layout_fits_for(1, 0));
        limits.max_stack_bytes = 1;
        assert!(!limits.layout_fits_for(0, 0));
        limits.wasm_page_bytes = 0;
        assert!(!limits.layout_fits_for(0, 0));
        assert!(!limits.layout_fits());
    }

    #[test]
    fn shape_caps_match_v1() {
        assert_eq!(MAX_SWITCH_ARMS_V1, 1024);
        assert_eq!(MAX_SWITCH_KEYS_PER_ARM_V1, 1024);
        assert_eq!(MAX_PROJECTIONS_PER_PLACE_V1, 16);
        assert_eq!(MAX_FIELDS_PER_TYPE_V1, 1024);
        assert_eq!(MAX_PARAMS_PER_FUNCTION_V1, 1024);
    }

    #[test]
    fn defaults_match_proposed_values() {
        let l = ResourceLimits::default();
        assert_eq!(l.max_memory_bytes, 128 * 1024 * 1024);
        assert_eq!(l.max_wasm_code_bytes, 4 * 1024 * 1024);
        assert_eq!(l.max_bytecode_bytes, 1024 * 1024);
        assert_eq!(l.max_stack_bytes, 1024 * 1024);
        assert_eq!(l.max_heap_bytes, 32 * 1024 * 1024);
        assert_eq!(l.max_frames, 1024);
        assert_eq!(l.logical_page_bytes, 4096);
        assert_eq!(l.wasm_page_bytes, 65_536);
        assert_eq!(l.max_wasm_pages(), 2048);
        assert!(l.fits_near_v1());
    }

    #[test]
    fn near_ceilings_are_enforced() {
        let mut l = ResourceLimits::default_limits();
        l.max_memory_bytes = NEAR_MAX_MEMORY_BYTES_V1 + 1;
        assert!(!l.fits_near_v1());
        let mut l2 = ResourceLimits::default_limits();
        l2.max_wasm_code_bytes = NEAR_MAX_WASM_CODE_BYTES_V1 + 1;
        assert!(!l2.fits_near_v1());
    }

    #[test]
    fn defaults_fit_individually() {
        let l = ResourceLimits::default();
        assert!(l.max_bytecode_bytes <= l.max_memory_bytes);
        assert!(l.max_stack_bytes <= l.max_memory_bytes);
        assert!(l.max_heap_bytes <= l.max_memory_bytes);
    }
}
