# Specification: Single-Node Backup and Restore

## ADDED Requirements

### Requirement: Online and offline backup creation and listing
The CLI SHALL provide `stanzad backup create [--config <path>] [--output <file>]` and `stanzad backup list [--config <path>]`. When the daemon is running, `backup create` SHALL use the local admin Unix socket with a dedicated long read timeout; when stopped, it SHALL open an existing database directly without creating an empty database and following the same ownership/permission/indeterminate non-fallback rules as `user add`.

#### Scenario: 60-second deduplicated backup reports non-zero exit
- **WHEN** a second `backup create` runs within 60 seconds and hiqlite produces no new backup file
- **THEN** the server SHALL report that no new backup was created along with the latest backup filename and timestamp, and the CLI SHALL exit with a non-zero code

#### Scenario: Atomic --output copy refuses to overwrite existing files
- **WHEN** `backup create --output <file>` runs with a destination that does not exist
- **THEN** the CLI SHALL copy the backup via a `0600` temp file in the destination directory, `fsync`, and atomically link/rename it without overwriting an existing file

### Requirement: Validated offline restore with staged switchover, pre-restore archive, and FAST token revocation
The CLI SHALL provide `stanzad restore <backup_file> [--config <path>] [--yes]`. Without `--yes`, it SHALL validate the backup read-only and print what would be replaced without modifying any files. With `--yes`, it SHALL verify the daemon is stopped and ownership matches, validate the source backup read-only, check disk space before copying (including on a fresh host), copy the source into a `0700` staging work directory inside `data_dir`, pre-delete all `fast_tokens` on the writable source copy, run `start_node_from_backup`, migrations, `receive_seq` seeding, query verification, and clean shutdown inside the staging directory so live data remains untouched on failure or timeout, `sync_all` every staged file under `logs`, `state_machine/db`, and `state_machine/snapshots` and bottom-up `fsync` every directory including the staging work directory before writing the switchover journal (aborting without modifying live data on any sync failure), then commit via an `fsync`-backed switchover journal that renames live state (preserving an existing non-live `state_machine/lock` crash marker into `pre_restore_*` while ensuring live staged state carries no lock marker) into `<data_dir>/pre_restore_<timestamp>/` (`0700`) and staged state into live position while preserving `state_machine/backups/`. Every DB-opening entry point (`serve`, `user`, `backup create`, `restore`, `HiqliteStore::start`) SHALL recover any pending switchover journal under an exclusive lock before opening hiqlite, and clean up leftover staging work directories and temporary config files when no journal is present.

#### Scenario: Crash at any point during restore or switchover never yields an empty database
- **WHEN** `stanzad restore --yes` is killed with `SIGKILL` at any point during staging, switchover, or recovery
- **THEN** reopening the database SHALL observe either the complete old dataset or the complete backup dataset with zero FAST tokens, and whenever `pre_restore_*` exists after recovery it SHALL be complete and openable standalone

#### Scenario: Unclean shutdown crash marker is preserved in pre_restore archive
- **WHEN** `stanzad` was killed with `SIGKILL` (leaving `state_machine/lock`) and `stanzad restore --yes` runs
- **THEN** `pre_restore_*/state_machine/lock` SHALL be preserved via idempotent rename while the newly restored live `data_dir` has no `state_machine/lock`, and rolling back per README SHALL trigger hiqlite rebuild with intact old data

#### Scenario: Pre-switchover fsync failure aborts restore without modifying live data
- **WHEN** any file or directory `fsync` of staged restore outputs fails before the switchover journal is written
- **THEN** `stanzad restore` SHALL abort, clean up the staging directory, and leave existing live data completely unmodified

#### Scenario: Restore timeout or failure leaves existing database untouched
- **WHEN** staged restore fails or times out before the switchover journal is committed
- **THEN** the staging directory SHALL be cleaned up and the existing live database SHALL remain completely unmodified

#### Scenario: Same backup file restored twice applies both times
- **WHEN** an operator restores the same backup file path a second time after subsequent writes
- **THEN** the database SHALL revert to the backup contents both times because staging uses a unique work directory

#### Scenario: Corrupt, foreign, or newer-version backups are rejected without touching existing state
- **WHEN** `stanzad restore` is given a truncated, corrupt, non-stanzad, or newer-migration backup file
- **THEN** it SHALL refuse before modifying existing data and leave the existing database usable

#### Scenario: FAST tokens are invalidated on restore
- **WHEN** a backup containing active or revoked FAST tokens is restored
- **THEN** all `fast_tokens` rows SHALL be deleted on the writable source copy before restore so the restored database and initial snapshot contain zero FAST tokens

### Requirement: Scheduled automatic backups, retention cleanup, metrics, and HQL env/dotenv guard
The configuration SHALL support `[backup]` (`enabled`, `interval_hours`, `keep_days`) scheduled by `stanzad` with hiqlite's built-in cron disabled using a `0600` `create_new` temporary config inside `data_dir` (never the system temp directory). Expired local backups SHALL be cleaned up only after a new backup succeeds, always retaining the newest backup and ignoring unrecognized files. `/metrics` SHALL expose last backup success timestamp and backup failure count. `HiqliteStore` startup and CLI commands SHALL reject any `HQL_*` environment variable both before and after `NodeConfig::from_toml` (blocking `.env` files in the working directory or ancestor directories).

#### Scenario: Overdue automatic backup runs on startup and cleans up expired backups
- **WHEN** `stanzad serve` starts with `backup.enabled = true` and no recent backup within `interval_hours`
- **THEN** the scheduler SHALL execute a backup promptly, record success metrics, and remove backups older than `keep_days` while keeping at least the newest backup and leaving foreign files untouched

#### Scenario: HQL_* variables in environment or .env files are rejected
- **WHEN** any `HQL_*` variable (including `HQL_BACKUP_RESTORE`, `HQL_BACKUP_CRON`, `HQL_BACKUP_SKIP_VALIDATION`, `HQL_SECRETS_FILE`) is present in the process environment or in a `.env` file in the working directory or an ancestor directory
- **THEN** `serve`, `user`, `backup`, and `restore` SHALL exit non-zero before starting hiqlite and leave database contents unchanged

#### Scenario: Unwritable TMPDIR does not prevent startup
- **WHEN** `TMPDIR` points to a non-writable directory
- **THEN** `stanzad serve` SHALL still start normally because temporary hiqlite config files are created inside `data_dir` with `create_new` and `0600`
