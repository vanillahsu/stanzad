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

## Package Config, Service Account & Directories

- Install the Linux package config `packages/stanzad.toml` to `/etc/stanzad/stanzad.toml` (mode `0640`, owned by `stanzad:stanzad`, declared in `debian/conffiles` so upgrades preserve edits).
  - Uses Linux-standard paths: `storage.data_dir = "/var/lib/stanzad/hiqlite"` and `admin.socket_path = "/run/stanzad/admin.sock"`.
- Create the `stanzad` system user and group in `debian/postinst`:
  ```sh
  adduser --system --group --home /var/lib/stanzad --no-create-home \
      --shell /usr/sbin/nologin stanzad
  ```
- Directories:
  - `/etc/stanzad`: `0750` owned by `stanzad:stanzad`
  - `/var/lib/stanzad`: `0750` owned by `stanzad:stanzad` (also managed by systemd `StateDirectory=stanzad`, `StateDirectoryMode=0750`)
  - `/run/stanzad`: `0700` owned by `stanzad:stanzad` (managed dynamically by systemd `RuntimeDirectory=stanzad`, `RuntimeDirectoryMode=0700`)
