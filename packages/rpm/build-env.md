# RPM Packaging Build Notes for `stanzad`

## ARM64 (`aarch64`)

`stanzad.spec` sets:

```spec
%ifarch aarch64
export JEMALLOC_SYS_WITH_LG_PAGE=16
%endif
```

so `jemalloc` supports 64 KiB page kernels on ARM64 Linux hosts.

Also retain `.cargo/config.toml` flags (`LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_QPSG"`,
`ac_cv_func__malloc_thread_cleanup="no"`, `ac_cv_func__pthread_mutex_init_calloc_cb="no"`).
