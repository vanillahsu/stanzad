#![recursion_limit = "256"]
#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod admin_socket;
pub mod auth;
pub mod backup;
pub mod cli;
pub mod cluster;
pub mod config;
pub mod config_edit;
pub mod handlers;
pub mod jid;
pub mod logging;
pub mod metrics;
pub mod ops;
pub mod plugins;
pub mod proxy_proto;
pub mod router;
pub mod s2s;
pub mod sasl;
pub mod sasl2;
pub mod session;
pub mod shutdown;
pub mod store;
pub mod test_support;
pub mod tls;
pub mod tui;
pub mod tuning;
pub mod ws;
pub mod xml;

/// Verifies on FreeBSD that jemalloc fork/cleanup hooks are not unexpectedly
/// exported by the main binary image (which would override libc hooks and crash).
#[cfg(target_os = "freebsd")]
pub fn verify_freebsd_malloc_hooks() -> Result<(), String> {
    use std::ffi::{CStr, CString, c_void};

    const HOOKS: &[&str] = &[
        "_malloc_thread_cleanup",
        "_malloc_prefork",
        "_malloc_postfork",
    ];

    let mut self_info = std::mem::MaybeUninit::<libc::Dl_info>::zeroed();
    // SAFETY: Querying the address of our own function to obtain the main executable's base.
    let self_rc = unsafe {
        libc::dladdr(
            verify_freebsd_malloc_hooks as *const () as *const c_void,
            self_info.as_mut_ptr(),
        )
    };
    if self_rc == 0 {
        return Ok(());
    }
    // SAFETY: dladdr succeeded and initialized self_info.
    let self_info = unsafe { self_info.assume_init() };
    let self_base = self_info.dli_fbase;

    for hook in HOOKS {
        let Ok(c_name) = CString::new(*hook) else {
            return Err(format!("invalid hook symbol name: {hook}"));
        };
        // SAFETY: c_name is a valid NUL-terminated C string.
        let sym = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c_name.as_ptr()) };
        if sym.is_null() {
            continue;
        }
        let mut sym_info = std::mem::MaybeUninit::<libc::Dl_info>::zeroed();
        // SAFETY: sym is non-null and sym_info points to valid writable storage.
        let rc = unsafe { libc::dladdr(sym, sym_info.as_mut_ptr()) };
        if rc == 0 {
            continue;
        }
        // SAFETY: dladdr succeeded and initialized sym_info.
        let sym_info = unsafe { sym_info.assume_init() };
        if !self_base.is_null() && sym_info.dli_fbase == self_base {
            let fname = if sym_info.dli_fname.is_null() {
                "<unknown>".to_string()
            } else {
                // SAFETY: dli_fname is non-null and NUL-terminated per dladdr contract.
                unsafe { CStr::from_ptr(sym_info.dli_fname) }
                    .to_string_lossy()
                    .into_owned()
            };
            return Err(format!(
                "FreeBSD malloc hook {hook} is unexpectedly defined in main binary ({fname}); \
                 ensure ac_cv_func__malloc_thread_cleanup=no and \
                 ac_cv_func__pthread_mutex_init_calloc_cb=no"
            ));
        }
    }

    Ok(())
}

/// No-op on non-FreeBSD platforms.
#[cfg(not(target_os = "freebsd"))]
pub fn verify_freebsd_malloc_hooks() -> Result<(), String> {
    Ok(())
}
