// posix_memalign for Android 4.1 (API 16). Rust's allocator calls it for over-aligned allocations.
// Implemented on top of memalign, which API 16 has. Only compiled for Android.
use std::ffi::{c_int, c_void};

unsafe extern "C" {
    fn memalign(align: usize, size: usize) -> *mut c_void;
}

const EINVAL: c_int = 22;
const ENOMEM: c_int = 12;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn posix_memalign(memptr: *mut *mut c_void, align: usize, size: usize) -> c_int {
    // POSIX: alignment must be a power of two and a multiple of sizeof(void *).
    if !align.is_power_of_two() || align % std::mem::size_of::<*mut c_void>() != 0 {
        return EINVAL;
    }
    unsafe {
        let p = memalign(align, size);
        if p.is_null() {
            return ENOMEM;
        }
        *memptr = p;
    }
    0
}
