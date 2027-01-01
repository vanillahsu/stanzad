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

## Package Config, Service Account & Directories

- Install `packages/freebsd/stanzad.toml.sample` (NOT the Linux `packages/stanzad.toml`) to `%%ETCDIR%%/stanzad.toml.sample` using `@sample %%ETCDIR%%/stanzad.toml.sample` in `pkg-plist`.
  - Uses FreeBSD-standard paths: `storage.data_dir = "/var/db/stanzad/hiqlite"`, `admin.socket_path = "/var/run/stanzad/admin.sock"`, and `%%PREFIX%%/etc/stanzad/...` TLS path examples.
- Register the `stanzad` service account and group via `USERS= stanzad` and `GROUPS= stanzad` in the port `Makefile` (matching `/usr/ports/UIDs` and `/usr/ports/GIDs`).
- Directory ownership and modes (also ensured by `stanzad_precmd` in `stanzad.in`):
  - `/var/db/stanzad`: `0750` owned by `stanzad:stanzad`
  - `/var/run/stanzad`: `0700` owned by `stanzad:stanzad` (required by strict admin Unix socket parent-dir check)
  - `%%ETCDIR%%`: `0750` owned by `root:stanzad` (config file `0640`)

## `rc.d` Script Notes

- `stanzad.in` invokes `stanzad serve` and drops privileges via `su -m` in `rc.subr`, never passing a user-switch flag to `daemon(8)`.
- Paired `-P` (supervisor `daemon.pid`) and `-p` (child `stanzad.pid`) PID files are maintained under `/var/run/stanzad/`.
- Supports `configtest` (`stanzad check --config ...`) and `reload` (`SIGHUP`).
