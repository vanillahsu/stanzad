#![recursion_limit = "256"]
#![deny(clippy::unwrap_used, clippy::expect_used)]

#[cfg(not(target_env = "msvc"))]
use std::alloc::{GlobalAlloc, Layout};
use std::process::ExitCode;

#[cfg(not(target_env = "msvc"))]
#[cfg_attr(all(target_os = "macos", target_arch = "aarch64"), repr(align(128)))]
#[cfg_attr(
    not(all(target_os = "macos", target_arch = "aarch64")),
    repr(align(64))
)]
struct CacheLineAligned<T>(T);

#[cfg(not(target_env = "msvc"))]
// SAFETY: Delegates every GlobalAlloc method directly to the wrapped allocator `T`
// without altering layout, alignment, or ownership invariants.
unsafe impl<T: GlobalAlloc> GlobalAlloc for CacheLineAligned<T> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller upholds GlobalAlloc::alloc preconditions.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller upholds GlobalAlloc::dealloc preconditions.
        unsafe { self.0.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Caller upholds GlobalAlloc::alloc_zeroed preconditions.
        unsafe { self.0.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Caller upholds GlobalAlloc::realloc preconditions.
        unsafe { self.0.realloc(ptr, layout, new_size) }
    }
}

#[cfg(not(target_env = "msvc"))]
#[global_allocator]
static ALLOC: CacheLineAligned<tikv_jemallocator::Jemalloc> =
    CacheLineAligned(tikv_jemallocator::Jemalloc);

fn main() -> ExitCode {
    stanzad::cli::main()
}
