// Functions that Android 4.1 (API 16) lacks, implemented on top of what API 16 does have.
// Only compiled for Android.
use std::ffi::{c_int, c_ulong, c_void};

const EPOLL_CLOEXEC: c_int = 0o2000000;

unsafe extern "C" {
    fn epoll_create(size: c_int) -> c_int;
}

/// getauxval: the kernel auxiliary vector is in /proc/self/auxv on every Android version.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getauxval(kind: c_ulong) -> c_ulong {
    let data = match std::fs::read("/proc/self/auxv") {
        Ok(d) => d,
        Err(_) => return 0,
    };
    let w = std::mem::size_of::<usize>();
    for pair in data.chunks_exact(2 * w) {
        let mut key = [0u8; 8];
        key[..w].copy_from_slice(&pair[..w]);
        let k = u64::from_ne_bytes(key);
        if k == 0 {
            break;
        }
        if k == kind as u64 {
            let mut val = [0u8; 8];
            val[..w].copy_from_slice(&pair[w..2 * w]);
            return u64::from_ne_bytes(val) as c_ulong;
        }
    }
    0
}

/// epoll_create1 on top of epoll_create; CLOEXEC is set with fcntl.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn epoll_create1(flags: c_int) -> c_int {
    let fd = unsafe { epoll_create(1) };
    if fd >= 0 && (flags & EPOLL_CLOEXEC) != 0 {
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
    }
    fd
}

/// signal on top of sigaction, with SA_RESTART like BSD signal().
#[unsafe(no_mangle)]
pub unsafe extern "C" fn signal(sig: c_int, handler: libc::sighandler_t) -> libc::sighandler_t {
    unsafe {
        let mut new: libc::sigaction = std::mem::zeroed();
        new.sa_sigaction = handler;
        new.sa_flags = libc::SA_RESTART;
        // sa_mask is already empty: the struct was zero-initialised. sigemptyset is inline on API 16.
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(sig, &new, &mut old) != 0 {
            return libc::SIG_ERR;
        }
        old.sa_sigaction
    }
}

/// log2f through f64 ln, so it does not call back into log2f.
#[unsafe(no_mangle)]
pub extern "C" fn log2f(x: f32) -> f32 {
    ((x as f64).ln() / std::f64::consts::LN_2) as f32
}
