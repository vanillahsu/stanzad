# Debian Packaging Build Notes for `stanzad`

## ARM64 (`arm64` / `aarch64`)

When building `.deb` packages on or for `arm64`, export:

```sh
export JEMALLOC_SYS_WITH_LG_PAGE=16
```

in `debian/rules` (guarded on `DEB_HOST_ARCH = arm64`):

```makefile
ifeq ($(DEB_HOST_ARCH),arm64)
export JEMALLOC_SYS_WITH_LG_PAGE := 16
endif
```

Also retain the workspace `.cargo/config.toml` flags:
- `LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_QPSG"`
- `ac_cv_func__malloc_thread_cleanup="no"`
- `ac_cv_func__pthread_mutex_init_calloc_cb="no"`

Install `packages/systemd/stanzad.service` to `/lib/systemd/system/stanzad.service`.
