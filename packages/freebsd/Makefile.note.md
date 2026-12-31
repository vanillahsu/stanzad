# FreeBSD Ports Build Notes for `stanzad`

## Required `.cargo/config.toml` Environment Flags

Ensure the workspace `.cargo/config.toml` (or port `MAKE_ENV`) preserves:

```sh
LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_QPSG"
ac_cv_func__malloc_thread_cleanup="no"
ac_cv_func__pthread_mutex_init_calloc_cb="no"
```

- `LIBSQLITE3_FLAGS="-DSQLITE_ENABLE_QPSG"` prevents SQLite 3.54+ JOIN query-plan regressions.
- `ac_cv_func__malloc_thread_cleanup="no"` and `ac_cv_func__pthread_mutex_init_calloc_cb="no"` prevent `tikv-jemalloc-sys` from overriding FreeBSD libc malloc hooks and crashing at startup or fork.

## ARM64 (`aarch64`) 64 KiB Page Size

When building for `aarch64` targets:

```makefile
.if ${ARCH} == aarch64
MAKE_ENV+=	JEMALLOC_SYS_WITH_LG_PAGE=16
.endif
```

## `rc.d` Script Notes

- `stanzad.in` drops privileges via `su -m` in `rc.subr` and never passes a user-switch flag to `daemon(8)`.
- Paired `-P` (supervisor `daemon.pid`) and `-p` (child `stanzad.pid`) PID files are maintained under `/var/run/stanzad/`.
- Supports `configtest` (`stanzad check --config ...`) and `reload` (`SIGHUP`).
