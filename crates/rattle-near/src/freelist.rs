//! Minimal sorted free-list allocator for the wasm contract heap.
//!
//! A block's `Header` sits immediately before its returned payload, so
//! `dealloc` recovers the block from the pointer. Single-threaded wasm contract
//! use only.

const MIN_ALIGN: usize = 8;

#[repr(C)]
struct Header {
    size: usize,
    next: usize,
}

const HEADER_BYTES: usize = core::mem::size_of::<Header>();

#[derive(Clone, Copy)]
pub(crate) struct FreeList {
    head: usize,
}

impl FreeList {
    /// `base` must be 8-byte aligned and `end - base` a multiple of 8.
    pub(crate) unsafe fn new(base: usize, end: usize) -> Self {
        let capacity = end - base;
        unsafe {
            (base as *mut Header).write(Header {
                size: capacity,
                next: 0,
            });
        }
        Self { head: base }
    }

    unsafe fn align_up(addr: usize, align: usize) -> Option<usize> {
        if align <= 1 {
            return Some(addr);
        }
        let mask = align - 1;
        addr.checked_add(mask).map(|v| v & !mask)
    }

    unsafe fn read(addr: usize) -> (usize, usize) {
        let h = unsafe { &*(addr as *const Header) };
        (h.size, h.next)
    }

    unsafe fn write(addr: usize, size: usize, next: usize) {
        unsafe {
            (addr as *mut Header).write(Header { size, next });
        }
    }

    pub(crate) unsafe fn alloc(&mut self, size: usize, align: usize) -> *mut u8 {
        let align = align.max(1);
        let mut prev = 0usize;
        let mut cur = self.head;
        while cur != 0 {
            let (block_size, next) = unsafe { Self::read(cur) };
            let block_end = cur + block_size;
            let payload = unsafe { Self::align_up(cur + HEADER_BYTES, align) };
            if let Some(payload) = payload {
                let header_start = payload - HEADER_BYTES;
                if let Some(payload_end) = payload.checked_add(size) {
                    if let Some(alloc_end) = unsafe { Self::align_up(payload_end, MIN_ALIGN) } {
                        if alloc_end <= block_end {
                            let remainder = block_end - alloc_end;
                            let (alloc_size, after) = if remainder >= HEADER_BYTES + MIN_ALIGN {
                                unsafe { Self::write(alloc_end, remainder, next) };
                                (alloc_end - header_start, alloc_end)
                            } else {
                                (block_end - header_start, next)
                            };
                            unsafe { Self::write(header_start, alloc_size, 0) };
                            if prev == 0 {
                                self.head = after;
                            } else {
                                unsafe {
                                    (*(prev as *mut Header)).next = after;
                                }
                            }
                            return payload as *mut u8;
                        }
                    }
                }
            }
            prev = cur;
            cur = next;
        }
        core::ptr::null_mut()
    }

    pub(crate) unsafe fn dealloc(&mut self, ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        let addr = ptr as usize - HEADER_BYTES;
        let (size, _) = unsafe { Self::read(addr) };
        let mut prev = 0usize;
        let mut cur = self.head;
        while cur != 0 && cur < addr {
            prev = cur;
            cur = unsafe { Self::read(cur) }.1;
        }
        let mut new_size = size;
        let mut new_next = cur;
        if cur != 0 && addr + new_size == cur {
            let (next_size, next_next) = unsafe { Self::read(cur) };
            new_size += next_size;
            new_next = next_next;
        }
        unsafe { Self::write(addr, new_size, new_next) };
        if prev != 0 {
            let (prev_size, _) = unsafe { Self::read(prev) };
            if prev + prev_size == addr {
                unsafe {
                    let h = &mut *(prev as *mut Header);
                    h.size += new_size;
                    h.next = new_next;
                }
            } else {
                unsafe {
                    (*(prev as *mut Header)).next = addr;
                }
            }
        } else {
            self.head = addr;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn buffer() -> [u64; 512] {
        [0; 512]
    }

    #[test]
    fn frees_are_reused_and_coalesced() {
        let mut buf = buffer();
        let base = buf.as_mut_ptr() as usize;
        let end = base + core::mem::size_of_val(&buf);
        let mut list = unsafe { FreeList::new(base, end) };
        let a = unsafe { list.alloc(24, 8) };
        let b = unsafe { list.alloc(32, 8) };
        let c = unsafe { list.alloc(16, 8) };
        assert!(!a.is_null() && !b.is_null() && !c.is_null());
        unsafe {
            list.dealloc(b);
            list.dealloc(a);
        }
        let reused = unsafe { list.alloc(24, 8) };
        assert_eq!(reused, a);
        unsafe {
            list.dealloc(reused);
            list.dealloc(c);
        }
        let full = unsafe { list.alloc(end - base - HEADER_BYTES, 8) };
        assert_eq!(full, (base + HEADER_BYTES) as *mut u8);
        assert!(unsafe { list.alloc(1, 8) }.is_null());
    }

    #[test]
    fn honors_alignment_and_reports_exhaustion() {
        let mut buf = buffer();
        let base = buf.as_mut_ptr() as usize;
        let end = base + core::mem::size_of_val(&buf);
        let mut list = unsafe { FreeList::new(base, end) };
        let p = unsafe { list.alloc(8, 32) };
        assert!(!p.is_null());
        assert_eq!(p as usize % 32, 0);
        assert!(p as usize >= base && p as usize + 8 <= end);
        unsafe { list.dealloc(p) };
        assert!(unsafe { list.alloc(end, 8) }.is_null());
    }
}
