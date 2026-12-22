# netman Foundation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A working `netman` CLI and stdio MCP server, backed by a YubiKey-locked background service, that reads every first-version UniFi resource, and safely creates, updates, deletes and undoes changes to networks with a permanent change log.

**Architecture:** `netman-core` holds the operation catalog, model, SQLite store and change pipeline, and knows nothing about UniFi. `netman-unifi` implements the core's `Adapter` trait on top of `unifly-api`. `netman-service` is a background process that unlocks the encrypted config with a YubiKey, owns the database, and runs operations through one `Engine`. The `netman` binary generates its CLI commands and MCP tools from the catalog and sends each call to the service over a Unix socket.

**Tech Stack:** Rust edition 2024, tokio, clap 4, rmcp 3.16, rusqlite 0.44 (SQLCipher), age 0.13, age-plugin-yubikey 0.6, pcsc 2.9, unifly-api 0.16.0, reqwest 0.13, wiremock 0.6

**Spec:** `docs/superpowers/specs/2026-12-21-netman-design.md`

## Scope

This plan covers steps 1 and 2 of the spec's build order. Later plans, each written after the one before it is confirmed on the real console:

| Plan | Covers |
| --- | --- |
| 1 (this one) | Workspace, encrypted config and database, YubiKey, background service, catalog, all reads, CLI, MCP, change pipeline, guard, undo, `networks` writes |
| 2 | Telemetry and outbox |
| 3 | Writes for the remaining kinds, device and port actions, reference tracking by netman ID |
| 4 | `state` commands: adopt, set, unset, diff, apply |
| 5 | Agent skill, install instructions |

Until plan 2, changes are recorded in SQLite only. Expected state is recorded from the first change, because it cannot be reconstructed later.

## Global Constraints

- Minimum Rust 1.100 (raised from 1.94 after Task 15), edition 2024, resolver 3. License MIT.
- `unsafe_code = "forbid"`. Clippy `all` and `pedantic` at warn; `module_name_repetitions` allowed. `cargo clippy --workspace --all-targets -- -D warnings` must pass at every commit.
- `unifly-api = "=0.17.0"` (0.16.0 until after Task 15), a dependency of `netman-unifi` only. No unifly type appears in a public signature of that crate.
- Files: `keys.toml` and `config.toml.age` in `$XDG_CONFIG_HOME/netman` (default `~/.config/netman`), `netman.db` in `$XDG_DATA_HOME/netman` (default `~/.local/share/netman`), socket `$XDG_RUNTIME_DIR/netman/netman.sock`. Directories 0700, files 0600. `--config-dir`, `--db` and `--socket` override. An existing directory given by an override never has its mode changed.
- Only the service process decrypts the config, opens the database, or contacts a controller. The one exception is `netman init`, which creates the first files.
- The config text names secrets and never holds them. No command, response, log or error contains a secret value. Redacted values read `[redacted]`.
- YubiKey slots use PIN policy `never` and touch policy `never`. netman never creates or overwrites a slot. Several keys can be enrolled everywhere a key is handled.
- Test keys and fake key presence are compiled only under `cfg(test)` or feature `testing`, which no release build enables.
- In code, `Engine` runs catalog operations and "service" means the background process.
- Exit codes: 0 success, 1 failure, 2 bad usage, 3 drift, 4 conflict, 5 outcome unknown or earlier change unsettled, 6 refused by the connection guard or protected network, 7 locked.
- Data on stdout, messages on stderr. No interactive prompts except in `init` and the editor of `config edit`.
- A change is never sent before its `pending` record is saved, and is never resent.
- Live writes touch only items named `netman-test-*`, on the owner's own console. Never in CI. Real responses are never committed; fixtures use invented names, MACs and addresses.
- Work on branch `netman-design` or a branch from it. Do not push.

## Review Focus

1. **The console uses a self-signed certificate.** The first run fails TLS. The error must name `ca_file` and `tls_insecure`, not just "transport error". (Task 6)
2. **The controller returns numbers as strings** (`"vlan": "20"` and `"vlan": 20`). These are equal: no false side effects, conflicts or repeat changes. (Task 2)
3. **An older netman opens a database written by a newer one.** It must refuse with a clear message and leave the file untouched. (Task 4)
4. **Two networks have the same name.** The command fails and lists both IDs. It must never pick one. (Task 5)
5. **The YubiKey is pulled while a change is being sent.** The change finishes and is recorded, everything queued is refused, and the process exits. (Task 10)
6. **Output is piped to `head`.** netman must exit quietly, not panic on a closed pipe. (Task 8)

## File Structure

```
Cargo.toml                         workspace, shared versions and lints
crates/netman-core/src/
  lib.rs        module list and re-exports
  error.rs      Error, Delivery, VendorError, exit codes
  paths.rs      XDG paths, private file and directory creation
  config.rs     config.toml parsing and validation
  model.rs      Kind, Resource, KindSchema
  diff.rs       comparing settings
  redact.rs     hiding secrets
  catalog.rs    Operation, Input, OPS
  adapter.rs    Adapter trait, guard types
  store.rs      connection, migrations
  store/schema.sql, store/changes.rs, store/expected.rs
  protocol.rs   socket message types
  pipeline.rs   change pipeline, settling unknown outcomes
  undo.rs       planning an undo
  engine.rs     runs any catalog operation
  testing.rs    FakeAdapter, behind feature "testing"
crates/netman-unifi/src/
  lib.rs        UnifiAdapter
  client.rs     raw JSON requests over unifly, error mapping, paging
  kinds.rs      endpoint, ID, name and schema for each kind
  networks.rs   network inputs and writes
  guard.rs      finding netman's own path
crates/netman-service/src/
  lib.rs
  keys.rs       keys.toml, enrolled keys
  vault.rs      encrypted config, secrets, database key
  yubikey.rs    age plugin identity, slot policy checks, key presence
  server.rs     socket, request handling, locked state
  lifecycle.rs  systemd listener, single instance, removal and shutdown
crates/netman/src/
  main.rs, cli.rs, client.rs, setup.rs, output.rs, mcp.rs
```

---

**Progress:** All tasks, the final review and the live write test are finished.

### Task 1: Workspace, paths and config

**Files:**
- Create: `Cargo.toml`, `crates/{netman-core,netman-unifi,netman}/Cargo.toml`, `crates/netman-core/src/{lib,error,paths,config}.rs`, stub `crates/netman-unifi/src/lib.rs`, stub `crates/netman/src/main.rs`
- Test: unit tests in `paths.rs` and `config.rs`

**Interfaces:**
- Produces:

```rust
// error.rs
pub enum Delivery { NotSent, Rejected, Unknown }
pub struct VendorError { pub message: String, pub delivery: Delivery }
pub enum Error {
    Usage(String), Config(String), NotFound(String),
    Ambiguous { name: String, matches: Vec<(String, String)> }, // (id, name)
    Unsupported { vendor: String, operation: String },
    Vendor(VendorError), Conflict { fields: Vec<String> },
    OutcomeUnknown { change_id: String }, Refused { reasons: Vec<String> },
    LockTimeout { controller: String }, Storage(String),
}
impl Error { pub fn exit_code(&self) -> u8; pub fn code(&self) -> &'static str }
pub type Result<T> = std::result::Result<T, Error>;

// paths.rs
pub struct Env(/* lookup function */);
impl Env { pub fn process() -> Self; pub fn from_pairs(p: &[(&str, &str)]) -> Self; pub fn get(&self, k: &str) -> Option<String> }
pub fn config_path(env: &Env) -> Result<PathBuf>;
pub fn db_path(env: &Env) -> Result<PathBuf>;
pub fn create_private_dir(p: &Path) -> Result<()>;   // 0700
pub fn write_private_file(p: &Path, text: &str) -> Result<()>; // 0600, never overwrites

// config.rs
pub struct Config { pub default_controller: Option<String>, pub controllers: BTreeMap<String, ControllerConfig>, pub telemetry: Option<TelemetryConfig> }
pub struct ControllerConfig { pub vendor: String, pub url: url::Url, pub site: String, pub api_key_env: String, pub ca_file: Option<PathBuf>, pub tls_insecure: bool }
pub struct TelemetryConfig { pub enabled: bool, pub endpoint: url::Url, pub stream: String, pub auth_header_env: String }
impl Config { pub fn parse(text: &str) -> Result<Self>; pub fn load(p: &Path) -> Result<Self>;
              pub fn controller(&self, name: Option<&str>) -> Result<(&str, &ControllerConfig)> }
impl ControllerConfig { pub fn api_key(&self, env: &Env) -> Result<secrecy::SecretString> }
```

`exit_code`: Usage and Ambiguous 2, Conflict 4, OutcomeUnknown and Unsettled 5, Refused and Protected 6, everything else 1. `code` is the snake_case variant name, for JSON output.

- [x] **Step 1: Create the workspace.** Crates and members as above, `publish = false`, version 0.1.0. The `netman` package builds a binary named `netman`. Shared versions in `[workspace.dependencies]`: `async-trait 0.1`, `chrono 0.4`, `clap 4.6` (`env`, `string`), `rmcp 3.16` (no defaults; `server`, `transport-io`), `rusqlite 0.44` (`bundled`), `secrecy 0.10`, `serde 1`, `serde_json 1`, `thiserror 2`, `tokio 1`, `toml 1.2`, `url 2` (`serde`), `uuid 1` (`v4`, `v7`); dev: `assert_cmd 2.2`, `tempfile 3`, `wiremock 0.6`. Run `cargo build --workspace`; expected: success.

- [x] **Step 2: Write failing tests**

```rust
#[test] fn xdg_paths_win_over_home() {
    let e = Env::from_pairs(&[("HOME","/h"),("XDG_CONFIG_HOME","/c"),("XDG_DATA_HOME","/d")]);
    assert_eq!(config_path(&e).unwrap(), Path::new("/c/netman/config.toml"));
    assert_eq!(db_path(&e).unwrap(), Path::new("/d/netman/netman.db"));
}
#[test] fn relative_or_empty_xdg_values_are_ignored() {
    let e = Env::from_pairs(&[("HOME","/h"),("XDG_CONFIG_HOME","rel"),("XDG_DATA_HOME","")]);
    assert_eq!(config_path(&e).unwrap(), Path::new("/h/.config/netman/config.toml"));
    assert_eq!(db_path(&e).unwrap(), Path::new("/h/.local/share/netman/netman.db"));
}
#[test] fn private_files_have_private_modes() { /* tempdir: dir mode & 0o777 == 0o700, file == 0o600; second write_private_file is Err */ }

const SAMPLE: &str = /* the TOML block from the spec's "Files" section, verbatim */;
#[test] fn sample_config_parses() {
    let c = Config::parse(SAMPLE).unwrap();
    let (name, home) = c.controller(None).unwrap();
    assert_eq!((name, home.vendor.as_str(), home.site.as_str()), ("home", "unifi", "default"));
    assert!(!home.tls_insecure);
}
#[test] fn unknown_keys_are_rejected() { /* SAMPLE + "\napi_key = \"x\"" under controllers.home: Err naming api_key */ }
#[test] fn unknown_controller_lists_known_ones() { /* controller(Some("lab")): message contains "lab" and "home" */ }
#[test] fn single_controller_needs_no_default() { /* no default_controller, one entry: controller(None) is Ok */ }
#[test] fn missing_or_empty_api_key_names_the_variable() { /* both cases: message contains "NETMAN_API_KEY" */ }
```

- [x] **Step 3: Run** `cargo test -p netman-core`. Expected: fails to compile, items missing.
- [x] **Step 4: Implement** the interfaces. Config structs use `#[serde(deny_unknown_fields)]`; `site` defaults to `"default"`, `tls_insecure` to false. Setting both `ca_file` and `tls_insecure = true` is a `Config` error. `url` must be `http` or `https` with a host.
- [x] **Step 5: Run** `cargo test -p netman-core` and clippy. Expected: PASS, no warnings.
- [x] **Step 6: Commit** `feat: add workspace, config and XDG paths`

---

### Task 2: Resource model, comparison and redaction

**Files:**
- Create: `crates/netman-core/src/{model,diff,redact}.rs`, tests inside each

**Interfaces:**
- Produces:

```rust
// model.rs
pub type Settings = serde_json::Map<String, serde_json::Value>;
pub enum Kind { Devices, Ports, Clients, Networks, Wifi, Dns, Reservations, PortForwards,
                FirewallPolicies, FirewallZones, AclRules }
impl Kind { pub const ALL: &[Kind]; pub fn as_str(self) -> &'static str } // "port-forwards", "firewall-policies", ...; also FromStr, Serialize
pub struct Resource {
    pub kind: Kind, pub id: String, pub name: String,
    pub settings: Settings,          // fullest vendor record; state, diff and undo use this
    pub official: Option<Settings>,  // second view where the vendor has one; recorded, never diffed
}
/// A pattern is a top-level key, or a prefix ending in `*`.
pub struct KindSchema { pub read_only: &'static [&'static str], pub volatile: &'static [&'static str],
                        pub secret: &'static [&'static str], pub harmless: &'static [&'static str] }
pub fn matches(patterns: &[&str], key: &str) -> bool;

// diff.rs
pub struct FieldChange { pub path: String, pub before: Option<Value>, pub after: Option<Value> } // Serialize
pub fn same(a: &Value, b: &Value) -> bool;
pub fn diff(before: &Settings, after: &Settings, schema: &KindSchema) -> Vec<FieldChange>;

// redact.rs
pub const REDACTED: &str = "[redacted]";
pub fn settings(s: &Settings, schema: &KindSchema) -> Settings;
pub fn changes(c: &[FieldChange], schema: &KindSchema) -> Vec<FieldChange>;
```

- [x] **Step 1: Write failing tests**

```rust
#[test] fn numbers_and_numeric_strings_are_the_same() {
    assert!(same(&json!(20), &json!("20")));
    assert!(same(&json!([1, "2"]), &json!(["1", 2])));
    assert!(!same(&json!("020"), &json!(20)));
    assert!(!same(&json!(true), &json!("true")));
    assert!(!same(&json!(null), &json!("")));
}
#[test] fn diff_reports_changed_added_and_removed_keys_sorted() { /* before {a:1,b:2,d:4}, after {a:1,b:3,c:5}: paths ["b","c","d"], c.before None, d.after None */ }
#[test] fn diff_skips_volatile_keys() { /* volatile ["stat_*"]: a changed stat_rx is absent */ }
#[test] fn secrets_are_hidden_at_any_depth() {
    // secret ["x_*"]: {"x_pass":"p","list":[{"x_key":"k","n":1}]}
    // becomes {"x_pass":"[redacted]","list":[{"x_key":"[redacted]","n":1}]}
}
#[test] fn hidden_changes_still_show_as_changed() { /* x_pass a->b: both sides Some("[redacted]"), entry kept */ }
```

- [x] **Step 2: Run** `cargo test -p netman-core diff` and `cargo test -p netman-core redact`. Expected: FAIL to compile.
- [x] **Step 3: Implement.** Diff works on top-level keys: nested values are compared whole with `same`, which recurses. Redaction applies `secret` patterns to keys at every depth.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: add resource model, diff and redaction`

---

### Task 3: Encrypted config and YubiKey

**Files:**
- Create: `crates/netman-service/Cargo.toml`, `crates/netman-service/src/{lib,keys,vault,yubikey}.rs`
- Modify: `Cargo.toml`, `crates/netman-core/src/{config,error,paths}.rs`

Use the maintainer's existing YubiKey vault code as the model for the age plugin, recipient parsing and key presence. Do not modify that project. Leave out its PIN, touch, migration and single-key code.

**Interfaces:**
- Consumes: `Config`, `Env`, `create_private_dir`
- Produces:

```rust
// netman-core changes
Error::Locked(String)                                  // code "locked", exit code 7
ControllerConfig { api_key_secret: String, .. }        // replaces api_key_env; ControllerConfig::api_key is removed
TelemetryConfig { auth_header_secret: String, .. }     // replaces auth_header_env
pub fn keys_path(env: &Env) -> Result<PathBuf>;        // .../netman/keys.toml
pub fn config_path(env: &Env) -> Result<PathBuf>;      // now .../netman/config.toml.age
pub fn socket_path(env: &Env) -> Result<PathBuf>;      // Config error if XDG_RUNTIME_DIR is unset

// keys.rs
pub struct EnrolledKey { pub serial: u32, pub slot: u8, pub label: String, pub identity: String, pub recipient: String }
pub struct KeyFile { pub keys: Vec<EnrolledKey> }      // [[keys]]; load, save, at least one entry, unique serials

// vault.rs
pub trait KeySource: Send + Sync {
    fn unlock(&self, keys: &KeyFile, ciphertext: &[u8]) -> Result<(Zeroizing<Vec<u8>>, EnrolledKey, Box<dyn Presence>)>;
}
pub trait Presence: Send + Sync { fn is_present(&self) -> bool }
pub struct Vault;                                      // decrypted, cleared on drop, no Debug
impl Vault {
    pub fn create(paths: &VaultPaths, keys: KeyFile, config_text: &str) -> Result<()>; // refuses existing files
    pub fn unlock(paths: &VaultPaths, source: &dyn KeySource) -> Result<Self>;
    pub fn config(&self) -> &Config;  pub fn config_text(&self) -> &str;
    pub fn db_key(&self) -> Zeroizing<[u8; 32]>;
    pub fn secret(&self, name: &str) -> Result<SecretString>;
    pub fn secret_names(&self) -> Vec<String>;
    pub fn set_config_text(&mut self, text: &str) -> Result<()>;
    pub fn set_secret(&mut self, name: &str, value: SecretString) -> Result<()>;
    pub fn remove_secret(&mut self, name: &str) -> Result<()>;
    pub fn add_key(&mut self, key: EnrolledKey) -> Result<()>;
    pub fn remove_key(&mut self, serial: u32) -> Result<()>;
    pub fn is_present(&self) -> bool;  pub fn unlocked_by(&self) -> &EnrolledKey;
}
pub struct VaultPaths { pub keys: PathBuf, pub config: PathBuf }

// yubikey.rs
pub struct YubiKeySource;                              // implements KeySource; tries enrolled keys that are plugged in
pub fn read_slot(serial: u32, slot: u8, label: &str) -> Result<EnrolledKey>; // checks policies
```

- [x] **Step 1: Write failing tests** with software age keys

```rust
#[test] fn round_trips_config_secrets_and_database_key() {}
#[test] fn ciphertext_hides_everything() { /* no config text, secret or key bytes in the file */ }
#[test] fn either_enrolled_key_unlocks() { /* two keys; each alone opens it; unlocked_by is that key */ }
#[test] fn an_unenrolled_key_does_not_unlock() { /* Error::Locked */ }
#[test] fn adding_a_key_keeps_secrets_and_database_key() {}
#[test] fn removed_key_cannot_open_the_new_file() {}
#[test] fn last_key_cannot_be_removed() {}
#[test] fn failed_save_keeps_the_old_vault() { /* config directory read-only: Err; the old file still unlocks; memory unchanged */ }
#[test] fn interrupted_key_change_still_unlocks() { /* keys.toml has an entry the ciphertext lacks, and the reverse */ }
#[test] fn invalid_config_text_is_refused() { /* error has the line number, not the text */ }
#[test] fn config_naming_a_missing_secret_is_a_clear_error() { /* names the secret and `netman secret set` */ }
#[test] fn secret_names_are_limited() { /* ^[a-z0-9-]{1,64}$ */ }
#[test] fn slots_needing_pin_or_touch_are_refused() { /* parses plugin output; message has the generate command */ }
#[test] #[ignore] fn real_yubikey_unlocks_and_reports_presence() { /* env NETMAN_TEST_SERIAL and NETMAN_TEST_SLOT; read-only */ }
```

- [x] **Step 2: Run** `cargo test -p netman-service`. Expected: FAIL to compile.
- [x] **Step 3: Implement.** The plaintext is TOML: `version = 1`, `config` (the text), `[secrets]`, `database_key` (hex), `enrolled_keys`. Encryption uses only keys listed both there and in `keys.toml`; `Vault::ignored_keys` returns the others. Saves write a new file in the same directory, sync it, check it can be read back, then rename. Adding a key saves the ciphertext before `keys.toml`; removing does `keys.toml` first. The plugin's metadata lines `PIN policy: Never` and `Touch policy: Never` decide whether a slot is accepted. Presence holds a shared PC/SC card handle, as that code does.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: add encrypted config unlocked by YubiKey`

---

### Task 4: SQLite store

**Files:**
- Create: `crates/netman-core/src/store.rs`, `store/schema.sql`, `store/changes.rs`, `store/expected.rs`

**Interfaces:**
- Consumes: `Settings`, `Kind`, `Resource`, `FieldChange`, `same`, `create_private_dir`
- Produces:

```rust
pub struct DbKey(/* 32 bytes, cleared on drop, no Debug */);
impl DbKey { pub fn generate() -> Result<Self>; pub fn from_bytes(b: [u8; 32]) -> Self }
pub struct Store; // Send + Sync, connection in a Mutex
impl Store {
    pub fn open(path: &Path, key: &DbKey) -> Result<Self>;
    pub fn insert_pending(&self, c: &NewChange) -> Result<i64>;
    pub fn finish(&self, id: i64, f: &Finish) -> Result<()>;           // one transaction, see step 3
    pub fn record_state_only(&self, c: &NewChange, expected: &Settings) -> Result<i64>;
    pub fn change(&self, id: i64) -> Result<Option<Change>>;
    pub fn changes(&self, f: &ChangeFilter) -> Result<Vec<Change>>;    // newest first
    pub fn unsettled(&self, controller: &str) -> Result<Vec<Change>>;  // pending or unknown
    pub fn expected(&self, s: &Scope, kind: Kind, vendor_id: &str) -> Result<Option<Expected>>;
}
pub struct Scope { pub controller: String, pub site: String }
pub enum Action { Create, Update, Delete }
pub enum Outcome { Pending, Succeeded, Failed, Unknown }
pub struct Origin { pub interface: Interface /* Cli | Mcp */, pub os_user: String, pub client: Option<String>, pub actor: Option<String>, pub reason: Option<String> }
pub struct NewChange { pub scope: Scope, pub operation: String, pub action: Action, pub kind: Kind,
    pub vendor_id: Option<String>, pub name: String, pub inputs: Value /* redacted by caller */,
    pub requested: Settings, pub before: Option<Resource>,
    pub existing_ids: Vec<String> /* creates only: IDs of this kind before the attempt */, pub origin: Origin, pub forced: bool, pub undoes: Option<i64> }
pub struct Finish { pub outcome: Outcome, pub after: Option<Resource>, pub side_effects: Vec<FieldChange>, pub error: Option<String> }
pub struct Change { pub id: i64, pub created_at: String /* RFC 3339 UTC */, pub trace_id: String /* 32 hex */,
    pub new: NewChange, pub finish: Finish, pub state_only: bool,
    pub expected_before: Option<Settings>, pub expected_after: Option<Settings> }
pub struct Expected { pub netman_id: String /* UUIDv7 */, pub vendor_id: String, pub settings: Option<Settings> /* None: expected absent */ }
pub struct ChangeFilter { pub limit: u32, pub kind: Option<Kind>, pub outcome: Option<Outcome> }
pub fn format_id(id: i64) -> String;        // 142 -> "chg_0142"
pub fn parse_id(s: &str) -> Result<i64>;    // accepts "chg_0142" and "142"
```

- [x] **Step 1: Write failing tests** (each uses a tempdir)

```rust
#[test] fn database_file_is_private() { /* mode 0600; journal_mode is wal */ }
#[test] fn file_is_encrypted() { /* file and WAL lack b"SQLite format 3" and a known resource name */ }
#[test] fn wrong_key_is_a_clear_error() { /* Err(Storage) mentions the key; file bytes unchanged */ }
#[test] fn newer_database_is_refused_untouched() {
    // open, close, set PRAGMA user_version = 999, reopen:
    // Err(Storage) containing "newer version of netman"; user_version is still 999
}
#[test] fn change_ids_round_trip() { assert_eq!(format_id(142), "chg_0142"); assert_eq!(parse_id("chg_0142").unwrap(), 142); assert_eq!(format_id(12345), "chg_12345"); assert!(parse_id("x").is_err()); }
#[test] fn pending_change_survives_reopen() { /* insert_pending, drop, open: unsettled("home") has it, outcome Pending */ }
#[test] fn success_on_untracked_resource_records_all_but_side_effects() {
    // before {vlan:20,upnp:true}, requested {vlan:30}, after {vlan:30,upnp:false}, side effect upnp true->false
    // expected == {vlan:30, upnp:true}
}
#[test] fn success_on_tracked_resource_updates_only_requested_fields() {
    // expected {vlan:20,name:"A"}, live name is "B": update vlan to 30 -> expected {vlan:30,name:"A"}
}
#[test] fn delete_records_expected_absence() { /* expected.settings is None */ }
#[test] fn recreate_keeps_netman_id() { /* delete id "a"; create with undoes=that change returns id "b": same netman_id, vendor_id "b" */ }
#[test] fn failed_and_unknown_leave_expected_alone() {}
#[test] fn state_only_change_stores_old_and_new_expected() {}
```

- [x] **Step 2: Run** `cargo test -p netman-core store`. Expected: FAIL to compile.
- [x] **Step 3: Implement.** Two tables, `changes` and `resources`, with settings stored as JSON text. `resources` is unique on (controller, site, kind, vendor_id). Schema version is `PRAGMA user_version = 1`. Create the file with mode 0600 before SQLite opens it. Set the raw key with `PRAGMA key` before anything else, and check `cipher_version` is present. `temp_store` is memory. Change the workspace `rusqlite` feature from `bundled` to `bundled-sqlcipher`. `finish` updates the change and, on success only, expected state, following the tests above, in one transaction.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: add change log and expected state store`

---

### Task 4b: Revoke removed keys fully, and review fixes

**Files:**
- Create: `crates/netman-service/src/database.rs`
- Modify: `crates/netman-service/src/{lib,vault}.rs`, `crates/netman-core/src/store.rs`, `crates/netman-core/src/store/{changes,tests}.rs`

**Why:** removing a YubiKey must also change the database key. Otherwise the removed key, an old copy of `config.toml.age` and a later copy of `netman.db` still open new records.

**Interfaces:**

```rust
// netman-core store.rs
impl Store { pub fn change_key(&self, new: &DbKey) -> Result<()>; }
Origin { pub pid: u32, .. }                         // next to os_user; the socket peer's process ID

// netman-service vault.rs
impl Vault {
    pub fn next_db_key(&self) -> Option<Zeroizing<[u8; 32]>>;  // Some while a change is unfinished
    pub fn finish_db_key_change(&mut self) -> Result<()>;      // next becomes current; no-op when None
}
// remove_key also generates the next database key, in the same ciphertext write that drops the recipient.

// netman-service database.rs
pub fn open(vault: &mut Vault, path: &Path) -> Result<Store>;                       // completes an unfinished change first
pub fn remove_key(vault: &mut Vault, store: &Store, serial: u32) -> Result<()>;     // removes, changes the database key, finishes
```

**Order of a removal.** Each step must be safe to stop after:
1. `keys.toml` without the key (as today).
2. `config.toml.age` encrypted only to the remaining keys, holding the current and the next database key. The next key must never be in a file the removed key can open.
3. The database is changed to the next key: every page, with no readable old-key data left in `netman.db-wal`.
4. `config.toml.age` with the next key as the current one.

`open` tries the current key, then the next key if there is one, then finishes steps 3 and 4. A second removal while a change is unfinished finishes the first change before starting its own. A wrong key must still never alter the file.

**Review fixes in the same area:**
- Sealed and listed keys are matched by `recipient` only. Editing a label in `keys.toml` neither blocks saves nor drops a key; encryption uses the sealed entry. The guard for the unlocking key also compares recipients.
- `remove_key` for a serial that is gone from `keys.toml` but still sealed (an interrupted removal) completes the removal. An unknown serial is still an error.
- `Store::open` also refuses symlinked or non-regular `-wal` and `-shm` files and sets existing ones to 0600 before SQLite opens them. It never deletes a WAL.

- [x] **Step 1: Write failing tests**

```rust
// store
#[test] fn change_key_keeps_records_and_locks_out_the_old_key() { /* records intact; new key opens; old key gets the wrong-key error, on the file and on a copy of db + wal taken right after change_key */ }
#[test] fn existing_sidecars_become_private_and_keep_committed_data() { /* restored db + nonempty wal at 0644: 0600 after open, committed row present */ }
#[test] fn sidecar_symlink_is_refused() {}
#[test] fn origin_keeps_the_process_id() {}
// vault and database
#[test] fn removed_key_with_old_config_cannot_open_the_new_database() { /* old ciphertext copy + removed identity -> old database key -> Store::open on the current db fails */ }
#[test] fn removal_recovers_after_each_step() { /* build the on-disk state after steps 1, 2 and 3; database::open with the remaining key succeeds, records are intact, next_db_key() is None, and the removed key opens nothing new. After step 1 alone, retrying remove_key completes it */ }
#[test] fn failed_database_change_can_be_retried() {}
#[test] fn second_removal_finishes_the_first() {}
#[test] fn relabelled_key_still_saves_and_keeps_every_recipient() { /* label edited in keys.toml after unlock; set_secret and add_key keep both old keys able to decrypt */ }
```

- [x] **Step 2: Run** the new tests. Expected: FAIL.
- [x] **Step 3: Implement.** Use SQLCipher's rekey with a raw key. Check by test that it works with WAL; if it needs another journal mode, switch for the change and switch back, and say so in the report. If it cannot be done safely in place, stop and report rather than inventing a copy scheme. Update existing tests whose behaviour this brief changes, and list them in the report.
- [x] **Step 4: Run** the full check. Expected: PASS.
- [x] **Step 5: Commit** `feat: change the database key when a YubiKey is removed`

---

### Task 5: Catalog, adapter trait and read service

**Files:**
- Create: `crates/netman-core/src/{catalog,adapter,engine,testing}.rs`
- Modify: `crates/netman-core/Cargo.toml` (feature `testing`; enabled for the crate's own tests)

**Interfaces:**
- Consumes: everything above
- Produces:

```rust
// catalog.rs
pub enum OpClass { Read, Config }       // Action arrives in plan 3
pub enum InputType { Text, Int, Bool, Object }
pub struct Input { pub name: &'static str, pub ty: InputType, pub required: bool, pub help: &'static str }
pub enum Verb { List, Show, Create, Update, Delete, ChangeList, ChangeShow, Undo, ConfigCheck }
pub struct Operation { pub group: &'static str, pub verb: Verb, pub class: OpClass, pub kind: Option<Kind>, pub description: &'static str, pub inputs: &'static [Input] }
impl Operation { pub fn tool_name(&self) -> String; pub fn cli_path(&self) -> Vec<&'static str>; pub fn input_schema(&self) -> Value }
pub static OPS: &[Operation];
pub fn find(tool_name: &str) -> Option<&'static Operation>;

// adapter.rs
#[async_trait] pub trait Adapter: Send + Sync {
    fn vendor(&self) -> &'static str;
    fn supports(&self, op: &Operation) -> bool;
    fn schema(&self, kind: Kind) -> &'static KindSchema;
    fn settings_from_inputs(&self, kind: Kind, verb: Verb, inputs: &Settings) -> Result<Settings>;
    async fn info(&self) -> Result<ControllerInfo, VendorError>;
    async fn list(&self, kind: Kind) -> Result<Vec<Resource>, VendorError>;
    async fn get(&self, kind: Kind, id: &str) -> Result<Option<Resource>, VendorError>;
    async fn create(&self, kind: Kind, settings: &Settings) -> Result<String, VendorError>; // new ID
    async fn update(&self, current: &Resource, patch: &Settings) -> Result<(), VendorError>;
    async fn delete(&self, current: &Resource) -> Result<(), VendorError>;
    async fn guard(&self, planned: &Planned<'_>) -> Result<GuardFinding, VendorError>;
}
pub struct ControllerInfo { pub version: String, pub site_id: String } // Serialize
pub struct Planned<'a> { pub action: Action, pub kind: Kind, pub current: Option<&'a Resource>, pub patch: &'a Settings }
pub enum GuardFinding { Safe, Risky(Vec<String>), PathUnknown(String) }

// engine.rs
pub struct Engine { /* scope, Arc<dyn Adapter>, Arc<Store>, one async mutex for changes */ }
pub struct Request { pub inputs: Settings, pub options: ChangeOptions, pub origin: Origin }
#[derive(Default)] pub struct ChangeOptions { pub dry_run: bool, pub force: bool, pub overwrite: bool }
impl Engine {
    pub fn new(scope: Scope, adapter: Arc<dyn Adapter>, store: Arc<Store>) -> Self;
    pub fn with_change_wait(self, wait: Duration) -> Self; // default 30 s
    pub fn schema(&self, kind: Kind) -> &'static KindSchema;
    pub async fn execute(&self, op: &Operation, req: Request) -> Result<Value>;
    pub async fn resolve(&self, kind: Kind, target: &str) -> Result<Resource>;
}
```

- [x] **Step 1: Write failing tests**

```rust
#[test] fn tool_names_are_unique_and_valid() { /* every name matches ^[a-z_]{1,64}$ */ }
#[test] fn names_follow_the_group() {
    // {group:"unifi firewall-policies", List}: tool "unifi_firewall_policies_list", cli ["unifi","firewall-policies","list"]
}
#[test] fn every_kind_has_list_and_show() {}
#[test] fn only_networks_can_be_written_in_this_release() { /* Config ops: networks create/update/delete and undo */ }
#[tokio::test] async fn resolve_accepts_id_or_exact_name() {}
#[tokio::test] async fn an_id_match_wins_over_a_name_match() { /* A has id "x"; B is named "x": resolve("x") is A */ }
#[tokio::test] async fn duplicate_names_are_ambiguous() { /* Err(Ambiguous) with both IDs; nothing chosen */ }
#[tokio::test] async fn output_hides_secrets_and_live_status() { /* show JSON lacks the raw secret; contains "[redacted]" */ }
#[tokio::test] async fn unsupported_operation_names_the_vendor() {}
#[tokio::test] async fn unknown_input_is_a_usage_error() { /* {"vlna":3}: Usage containing "vlna" */ }
```

- [x] **Step 2: Run** `cargo test -p netman-core catalog` and `cargo test -p netman-core engine`. Expected: FAIL to compile.
- [x] **Step 3: Implement.** Catalog entries: `list` and `show` for all eleven kinds; the last three under group `unifi firewall-policies`, `unifi firewall-zones` and `unifi acl-rules`; `networks` create, update and delete; `changes` list and show; `undo`; `config check`. `show`, `update` and `delete` take a required `target`.
  - Network inputs: `name` Text, `vlan` Int, `subnet` Text ("gateway address and prefix, such as 192.168.50.1/24"), `dhcp` Bool, `dhcp_start` Text, `dhcp_stop` Text, `enabled` Bool, and `settings` Object (other vendor settings). `name` is required for create.
  - `input_schema` adds `dry_run`, `force` and `reason` to Config operations and `overwrite` to undo, and sets `additionalProperties: false`.
  - List results are `{"items":[{"id","name","settings"}]}`; show is one such object plus `official` when present.
  - `execute` returns `Unsupported` for writes until Task 10.
  - `FakeAdapter`: resources in memory, a public log of calls, `fail_next(VendorError)`, `apply_then_fail(VendorError)` (the write lands but returns an error), `drop_on_update(&[&str])` (removes those keys on any update), `set_guard(GuardFinding)`, `go_offline()`.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: add operation catalog, adapter trait and read service`

---

### Task 6: UniFi reads

**Files:**
- Create: `crates/netman-unifi/src/{client,kinds}.rs`, `crates/netman-unifi/tests/reads.rs`
- Modify: `crates/netman-unifi/src/lib.rs`

**Interfaces:**
- Consumes: `Adapter`, `ControllerConfig`, `VendorError`, `Delivery`
- Produces: `UnifiAdapter::connect(cfg: &ControllerConfig, key: SecretString) -> Result<Self>` (sends nothing), implementing `Adapter`; inside the crate, `Client` with:

```rust
pub async fn legacy(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Vec<Value>, VendorError>;   // path after api/s/{site}/
pub async fn official(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value, VendorError>;      // path after integration/v1/sites/{siteId}/
pub async fn official_all(&self, path: &str) -> Result<Vec<Value>, VendorError>;                                   // all pages, limit 200
```

Use one `unifly_api::SessionClient::with_client(http, base_url, site, ControllerPlatform::UnifiOs, SessionAuth::ApiKey)`, where `http` comes from `TransportConfig::build_client_with_headers` with a sensitive `X-API-KEY` header and a 30 s timeout. Its `raw_get`, `raw_post`, `raw_put` and `raw_delete` take a path relative to `/proxy/network/`, reach both APIs, and return untouched JSON. unifly's typed calls are not used, because they drop fields. `raw_*` does not check the older API's envelope `{"meta":{"rc":"ok"},"data":[...]}`, so `legacy` must treat `rc` other than `ok` as `Rejected` with `meta.msg`.

| Kind | Read from | ID | Name |
| --- | --- | --- | --- |
| Devices | legacy `stat/device` | `mac` | `name`, else `model` |
| Ports | `port_table` of each device, with matching `port_overrides` under key `override` | `{mac}:{port_idx}` | `{device} port {port_idx}` |
| Clients | legacy `stat/sta` | `mac` | `name`, `hostname`, else `mac` |
| Networks | legacy `rest/networkconf`, only `purpose` `corporate`, `guest`, `vlan-only`; `official` from `networks/{external_id}` on show | `external_id`, else `_id` | `name` |
| Wifi | legacy `rest/wlanconf`; `official` from `wifi/broadcasts/{external_id}` on show | `external_id`, else `_id` | `name` |
| Reservations | legacy `rest/user` where `use_fixedip` is true | `mac` | `name`, `hostname`, else `mac` |
| PortForwards | legacy `rest/portforward` | `_id` | `name` |
| Dns | official `dns/policies` | `id` | `domain` |
| FirewallPolicies, FirewallZones, AclRules | official `firewall/policies`, `firewall/zones`, `acl-rules` | `id` | `name` |

The site UUID comes from official `GET integration/v1/sites`, matching `internalReference` to the configured site, fetched once and cached. `info` reads `applicationVersion` from `integration/v1/info`.

- [x] **Step 1: Write failing tests** against wiremock, all under `/proxy/network/`

```rust
async fn every_request_carries_the_api_key() {}
async fn networks_exclude_wan_and_vpn() { /* fixture: wan, corporate, guest, vlan-only, remote-user-vpn: 3 returned */ }
async fn network_keeps_fields_unifly_does_not_model() { /* "upnp_lan_enabled" and an invented "future_field" are in settings */ }
async fn official_lists_follow_pages() { /* totalCount 201 over two pages: 201 items, second request offset=200 */ }
async fn unknown_site_lists_available_sites() {}
async fn legacy_rc_error_is_rejected() { /* HTTP 200, rc "error", msg "api.err.Invalid": Rejected, message has it */ }
async fn bad_key_error_never_contains_the_key() { /* 401; message mentions the API key was refused */ }
async fn self_signed_certificate_error_names_the_settings() { /* message contains "ca_file" and "tls_insecure" */ }
async fn errors_map_to_delivery() { /* refused connection NotSent; timeout Unknown; HTTP 400 Rejected; HTTP 502 Unknown */ }
async fn ports_join_overrides() {}
fn wireless_and_vpn_keys_are_secret() { /* x_passphrase, x_wireguard_private_key and official "passphrase" all redact */ }
```

For the certificate test, unit-test the mapping from `unifly_api::Error::Tls` and from a transport error whose source chain mentions a certificate. No TLS server is needed.

- [x] **Step 2: Run** `cargo test -p netman-unifi`. Expected: FAIL to compile.
- [x] **Step 3: Implement.** Write methods return `Rejected("not supported yet")` until Task 12, and `guard` returns `PathUnknown` until Task 13. For every kind, secret patterns are `x_*`, `passphrase`, `password`, `presharedKey`, `privateKey`; read-only are `_id`, `id`, `external_id`, `site_id`, `metadata`, `attr_*`. Devices, ports and clients also need volatile patterns covering counters, rates, uptime, signal and last-seen times. HTTP status for older-API errors is only in unifly's message text, as `HTTP 400 ...`; parse it there.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: read UniFi resources`

---

### Task 7: Background service

**Files:**
- Create: `crates/netman-core/src/protocol.rs`, `crates/netman-service/src/{server,lifecycle}.rs`, `crates/netman-service/tests/service.rs`

**Interfaces:**
- Consumes: `Vault`, `KeySource`, `Presence`, `Store`, `Engine`, `UnifiAdapter::connect`
- Produces:

```rust
// protocol.rs, one JSON object per line
pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;
pub struct WireRequest { pub version: u32, pub controller: Option<String>, pub origin: WireOrigin, pub body: Body }
pub struct WireOrigin { pub interface: Interface, pub client: Option<String>, pub actor: Option<String>, pub reason: Option<String> }
pub enum Body { Execute { tool: String, inputs: Settings, options: ChangeOptions }, Admin(Admin) }
pub enum Admin { Status, Stop, ConfigShow, ConfigSet { text: String }, SecretSet { name: String, value: String },
                 SecretList, SecretRemove { name: String }, KeyAdd { serial: u32, slot: u8, label: String }, KeyList, KeyRemove { serial: u32 } }
pub enum WireResponse { Ok(Value), Err { code: String, exit_code: u8, message: String, details: Value } }

// lifecycle.rs
pub struct ServiceOptions { pub paths: VaultPaths, pub db: PathBuf, pub hold_file: PathBuf, pub idle: Duration, pub poll: Duration } // 60 s, 500 ms
pub async fn run(listener: tokio::net::UnixListener, source: Arc<dyn KeySource>, o: ServiceOptions) -> Result<()>; // returns when it should exit
pub fn listener(socket: &Path) -> Result<tokio::net::UnixListener>; // systemd's socket through `listenfd`, else binds
```

- [x] **Step 1: Write failing tests** against a temporary socket

```rust
async fn executes_a_read_for_each_client() { /* two clients at once */ }
async fn no_key_returns_locked_then_works_when_plugged_in() { /* same process, no restart */ }
async fn locked_and_idle_exits() { /* idle 100 ms */ }
async fn removing_the_key_ends_the_service() { /* run() returns within 1 s; a request in between gets "locked" */ }
async fn removing_a_different_enrolled_key_changes_nothing() {}
async fn hold_file_refuses_to_unlock() { /* message names `netman unlock` */ }
async fn stop_replies_then_exits() {}
async fn second_instance_is_refused() {}
async fn stale_socket_file_is_replaced_but_a_live_one_is_not() {}
async fn socket_is_private() { /* 0600 in 0700 */ }
async fn caller_with_another_uid_is_refused() { /* the check is a function of the peer uid */ }
async fn origin_uses_the_kernel_pid_and_user() { /* a client cannot supply os_user */ }
async fn wrong_version_says_to_restart_the_service() {}
async fn bad_json_oversize_and_half_messages_do_not_stop_the_service() {}
async fn config_set_reconnects_with_the_new_settings() {}
async fn responses_never_contain_a_secret() { /* run every Admin request with secret "hunter2" */ }
async fn removing_the_unlocking_key_from_enrolment_ends_the_session() { /* KeyRemove of the key in use, still plugged in: replies, then exits */ }
```

- [x] **Step 2: Run** `cargo test -p netman-service --test service`. Expected: FAIL to compile.
- [x] **Step 3: Implement.** Unlock on the first request, not at start. Engines are created per controller when first used. YubiKey and SQLite calls run on blocking threads. `SecretSet`'s `Debug` output hides the value. The process turns off core dumps and debugger access through `rustix`'s safe API. Presence is polled every `poll`; removal triggers shutdown as in the spec.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: add background service`

---

### Task 8: CLI

**Files:**
- Create: `crates/netman/src/{cli,client,setup,output}.rs`, `crates/netman/tests/cli.rs`
- Modify: `crates/netman/src/main.rs`

**Interfaces:**
- Consumes: `OPS`, protocol types, `lifecycle::{run, listener}`, `Vault::create`, `yubikey::read_slot`
- Produces: `pub fn command() -> clap::Command`; `pub async fn call(socket: &Path, req: &WireRequest) -> Result<Value>` in `client.rs`, reused by Task 9

- [x] **Step 1: Write failing tests.** CLI tests start the service in-process with a software key, fake presence and a wiremock controller, then run the binary with `--socket`.

```rust
async fn lists_networks_as_table_and_json() { /* --json: stdout parses, .items[0].name; table: has name and vlan columns */ }
async fn not_found_exits_1_with_empty_stdout() {}
async fn unknown_flag_exits_2() {}
async fn ambiguous_name_exits_2_and_lists_ids() {}
async fn locked_exits_7_and_says_to_plug_in_the_key() {}
async fn no_socket_says_how_to_start_the_service() { /* exit 1, names `netman init` and `netman status` */ }
async fn json_errors_are_structured() { /* --json failure: stderr is {"error":{"code":"not_found","message":...}} */ }
async fn closed_pipe_is_quiet() { /* close stdout before reading: no "panicked" on stderr */ }
async fn config_check_reports_version_and_site() { /* prints the version from the mock */ }
async fn config_edit_applies_a_valid_edit() { /* EDITOR is a script; the service uses the new value without a restart */ }
async fn config_edit_rejects_an_invalid_edit() { /* old config still active; the edited text is offered again only on a terminal */ }
async fn secret_set_reads_stdin_or_env_and_never_echoes() {}
async fn secret_list_shows_names_only() {}
async fn status_warns_with_one_key() {}
fn init_refuses_existing_files() {}
fn init_without_a_matching_slot_prints_the_generate_command() {}
fn unit_files_are_exact() { /* compares the generated text of both units */ }
fn help_covers_every_operation() { /* each OPS cli_path parses with --help */ }
```

- [x] **Step 2: Run** `cargo test -p netman`. Expected: FAIL.
- [x] **Step 3: Implement.** Build operation commands from `OPS`. `_` in input names becomes `-` in flags; `target` is positional; `settings` becomes repeatable `--set key=value` (value parsed as JSON, else text) and `--json-settings <file or ->`. Global flags: `--config-dir`, `--db`, `--socket`, `--controller`, `--json`, `--actor` (env `NETMAN_ACTOR`).
  - `netman init --serial N --slot N --url URL [--site S] [--tls-insecure]` creates the vault, installs both systemd user units, and enables the socket. It asks for missing values only on a terminal. When no suitable slot exists it prints `age-plugin-yubikey --generate --type tag --name netman --pin-policy never --touch-policy never` and stops.
  - Units: `netman.socket` with `ListenStream=%t/netman/netman.sock`, `SocketMode=0600`, `DirectoryMode=0700`; `netman.service` with `ExecStart=<absolute path> service run`, `LimitCORE=0`, `NoNewPrivileges=yes`, `StartLimitIntervalSec=0`. `init --no-systemd` skips them.
  - `config edit` puts the text in a 0600 file under `$XDG_RUNTIME_DIR` and removes it afterwards.
  - `lock` creates `$XDG_RUNTIME_DIR/netman/locked` and asks the service to stop. `unlock` removes that file.
  - `key add`, `key list`, `key remove`, `secret set`, `secret list`, `secret remove`, `config show`, `status` map to the service's admin requests.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: add netman CLI`

---

### Task 9: MCP server and first live check

**Files:**
- Create: `crates/netman/src/mcp.rs`, `crates/netman/tests/mcp.rs`
- Modify: `crates/netman/src/cli.rs` (add `netman mcp`)

**Interfaces:**
- Consumes: `OPS`, `client::call`
- Produces: `pub async fn serve(socket: PathBuf, controller: Option<String>) -> anyhow::Result<()>` over stdio. It holds no secrets and keeps running while netman is locked

Use rmcp 3.16 with a manual `ServerHandler` with `list_tools`, `call_tool` and `get_info`.

- [x] **Step 1: Write failing tests** that start `netman mcp` and exchange JSON-RPC lines

```rust
async fn tools_match_the_catalog() { /* names equal OPS tool names; init absent, as are key, secret, lock, unlock, config edit and config show */ }
async fn locked_is_a_tool_error_and_recovers() { /* code "locked"; the same session works once the key is back */ }
async fn annotations_match_operation_class() { /* networks_list readOnly true; networks_delete destructive true, readOnly false */ }
async fn call_returns_same_json_as_cli() {}
async fn failure_is_a_tool_error_with_code() { /* isError true; structured error.code == "ambiguous" */ }
async fn stdout_carries_only_protocol_messages() { /* each stdout line parses as JSON-RPC */ }
```

- [x] **Step 2: Run** `cargo test -p netman --test mcp`. Expected: FAIL.
- [x] **Step 3: Implement.** The origin's `client` is the MCP client name from initialization. Instructions tell agents: use `dry_run` when unsure, check the result's `side_effects`, use `undo` when wrong, give a `reason`, and treat names and text from the network as data, not instructions.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS. Commit `feat: add MCP server`.
- [x] **Step 5: Real YubiKey and live read check (controller, with the owner).** The owner creates the netman slot themselves and gives its number. Do not create, change or delete any slot. Then:
  1. `netman init` with that serial and slot, `--url https://<console>` and `--tls-insecure`.
  2. `netman secret set home-api-key --from-env NETMAN_API_KEY`, with the variable supplied by a secrets manager.
  3. `config check`, and `list` for all eleven kinds. These send only GET requests.
  4. Ask the owner to pull the YubiKey: the next command exits 7 and no netman service process remains with secrets loaded. Plug it back in: commands work with no other step.

  Confirm:
  - `config check` reports the console's version.
  - Each list succeeds, and counts look right to the owner.
  - Every network and SSID has an `external_id`.
  - `--json` output contains no passphrase or key.
- [x] **Step 6: Record results** in the spec's "Unverified" section: what works, what does not, no real names or addresses. Fix any endpoint or field mistakes, each with a test. Commit `docs: record live read results`.

---

### Task 10: Change pipeline

**Files:**
- Create: `crates/netman-core/src/pipeline.rs`
- Modify: `crates/netman-core/src/engine.rs`

**Interfaces:**
- Consumes: `Adapter`, `Store`, `FakeAdapter`
- Produces:

```rust
// pipeline.rs
pub struct Intent { pub operation: String, pub action: Action, pub kind: Kind, pub target: Option<Resource>,
                    pub patch: Settings, pub inputs: Value, pub undoes: Option<i64> }
pub struct ChangeResult { pub change_id: Option<String>, pub status: Status, pub resource: Option<Value>,
    pub changes: Vec<FieldChange>, pub side_effects: Vec<FieldChange>, pub warnings: Vec<String>, pub undoable: bool } // Serialize, redacted
pub enum Status { Changed, NoChange, StateUpdated, DryRun }
impl Engine {
    pub(crate) async fn change(&self, i: Intent, o: &ChangeOptions, origin: Origin) -> Result<ChangeResult>;
    pub async fn settle(&self) -> Result<Vec<String>>; // IDs settled
    pub fn stop_accepting(&self);                      // new and queued changes get Error::Locked
    pub async fn finish_current(&self, limit: Duration) -> bool; // true if nothing is still being sent
}
```

- [x] **Step 1: Write failing tests** with `FakeAdapter`

```rust
async fn update_records_before_after_and_expected() {}
async fn pending_is_saved_before_sending() { /* the fake's update hook reads the store: a Pending row exists */ }
async fn storage_failure_prevents_the_change() { /* read-only database: Err(Storage), fake saw no write */ }
async fn dry_run_sends_and_records_nothing() {}
async fn matching_request_is_no_change() { /* NoChange, no record */ }
async fn matching_request_updates_differing_expected_state() { /* expected 10, live 20, asked 20: StateUpdated, state-only record, no write */ }
async fn rejected_change_is_failed() { /* exit code 1, outcome Failed, expected untouched */ }
async fn not_sent_change_is_failed() {}
async fn lost_reply_that_landed_settles_as_succeeded() { /* apply_then_fail(Unknown) while still reachable: read-back decides, returns Changed */ }
async fn lost_connection_is_unknown_then_settles() { /* Unknown and offline: exit 5; back online: settle() gives Succeeded or Failed by the live value; writes sent == 1 */ }
async fn unclear_state_stays_unknown() { /* live value is neither before nor requested */ }
async fn pending_from_an_earlier_run_is_settled_at_start() {}
async fn key_removed_mid_change_finishes_and_records() { /* change blocked in the adapter; stop_accepting; release: Succeeded and stored; finish_current is true */ }
async fn a_dropped_caller_does_not_cancel_a_change() { /* the change runs in its own task: dropping the future still ends in Succeeded */ }
async fn key_removed_refuses_queued_changes() { /* second change waiting: Locked, never sent, no record */ }
async fn dropped_fields_are_side_effects() { /* drop_on_update(["upnp"]): side_effects has upnp; expected keeps it */ }
async fn risky_change_is_refused_without_force() { /* exit 6, no record, no write; with force: Changed, forced true */ }
async fn unknown_path_warns_and_proceeds() {}
async fn second_writer_waits_then_times_out() { /* with_change_wait(50 ms) */ }
async fn create_with_lost_reply_is_found_by_name() { /* exactly one new resource of that name: Succeeded with its ID; two: Unknown */ }
async fn secrets_never_reach_results_or_inputs() { /* patch x_pass "hunter2": absent from result JSON and stored inputs */ }
```

- [x] **Step 2: Run** `cargo test -p netman-core pipeline`. Expected: FAIL to compile.
- [x] **Step 3: Implement** in this order: take the change mutex (not for dry runs), settle earlier changes, re-read the target, compute the patch against live values, no-change check, guard, dry-run return, `insert_pending`, send, read back, `finish`.
  - The connection guard is skipped only when nothing would be sent.
  - Side effects are `diff(before, after)` minus the requested keys. Creates have none.
  - Settling compares requested keys only: all match the request means `Succeeded`, all match `before` means `Failed`, anything else stays `Unknown`. For deletes, absent means `Succeeded`. For creates, look for a resource with the requested name whose ID is not in `existing_ids`: exactly one means `Succeeded` with that ID, none means `Failed`, more than one stays `Unknown`.
  - A pending row that this process did not create belongs to an earlier run.
  - The service calls `stop_accepting` on key removal, then `finish_current(60 s)`, then exits. Wire this into `lifecycle.rs`, and add a service test that removes the fake key mid-change.
  - `changes list` and `changes show` try to settle first when anything is unsettled, and ignore an unreachable controller or a busy mutex.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: add change pipeline`

---

### Task 11: Undo

**Files:**
- Create: `crates/netman-core/src/undo.rs`
- Modify: `crates/netman-core/src/engine.rs`

**Interfaces:**
- Consumes: `Change`, `Intent`, `Engine::change`
- Produces: `Engine::undo(&self, id: i64, o: &ChangeOptions, origin: Origin) -> Result<ChangeResult>`

- [x] **Step 1: Write failing tests**

```rust
async fn undo_update_restores_only_altered_fields() { /* a later unrelated change to name survives */ }
async fn undo_restores_side_effects() {}
async fn undo_create_deletes() {}
async fn undo_delete_recreates_and_warns_about_references() { /* new ID, same netman_id, read-only keys not sent */ }
async fn undo_stops_on_conflict() { /* vlan changed since: Conflict{["vlan"]}, exit 4, no write; overwrite proceeds */ }
async fn force_does_not_override_a_conflict() {}
async fn overwrite_does_not_override_the_guard() {}
async fn undo_can_itself_be_undone() {}
async fn failed_or_unknown_changes_cannot_be_undone() { /* Usage error stating the outcome */ }
async fn undo_state_only_restores_expected_without_a_write() {}
async fn a_field_that_did_not_exist_before_is_reported() { /* before lacks "x": warning names x; other fields restored */ }
```

- [x] **Step 2: Run** `cargo test -p netman-core undo`. Expected: FAIL.
- [x] **Step 3: Implement.** Conflict means a field's live value is `same` as neither the change's `after` nor its `before`. A partial update cannot remove a key, so keys missing before the change are left alone and named in a warning.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: add undo`

---

### Task 12: UniFi network writes

**Files:**
- Create: `crates/netman-unifi/src/networks.rs`, `crates/netman-unifi/tests/networks.rs`
- Modify: `crates/netman-unifi/src/lib.rs`

**Interfaces:**
- Consumes: `Client::legacy`, `Client::official`
- Produces: `settings_from_inputs`, `create`, `update`, `delete` for `Kind::Networks`

| Operation | Request |
| --- | --- |
| Update | legacy `PUT rest/networkconf/{_id}`, body holding **only** the changed keys |
| Create | legacy `POST rest/networkconf`. Undoing a delete needs every setting restored, which the official API cannot do, so both use this route |
| Delete | official `DELETE networks/{external_id}`, without `force`, so the console can object if the network is in use |

Input mapping: `name`→`name`; `vlan`→`vlan` and `vlan_enabled: true`; `subnet`→`ip_subnet`; `dhcp`→`dhcpd_enabled`; `dhcp_start`→`dhcpd_start`; `dhcp_stop`→`dhcpd_stop`; `enabled`→`enabled`. Create adds `purpose: "corporate"` and `networkgroup: "LAN"`, or `purpose: "vlan-only"` when no subnet is given.

- [x] **Step 1: Write failing tests**

```rust
async fn update_sends_only_changed_keys() { /* body equals {"vlan":30,"vlan_enabled":true} exactly */ }
async fn create_builds_a_corporate_network() { /* exact body for name, vlan 50, subnet 192.168.50.1/24 */ }
async fn create_without_subnet_is_vlan_only() {}
async fn create_returns_external_id() {}
async fn delete_uses_official_route_without_force() {}
fn inputs_are_validated() {
    // Usage errors: vlan 0, 1 and 4095; subnet "192.168.50.0/24" (network address, not a gateway);
    // subnet "banana"; dhcp_start outside the subnet; dhcp_start above dhcp_stop
}
fn read_only_settings_are_refused() { /* settings {"_id":"x"} and, on update, {"purpose":"wan"}: Usage naming the key */ }
```

- [x] **Step 2: Run** `cargo test -p netman-unifi --test networks`. Expected: FAIL.
- [x] **Step 3: Implement.** When an update gives DHCP addresses without a subnet, the range is checked by the console, not netman.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: write UniFi networks`

---

### Task 13: Connection guard

**Files:**
- Create: `crates/netman-unifi/src/guard.rs`, `crates/netman-unifi/tests/guard.rs`
- Modify: `crates/netman-unifi/src/lib.rs`

**Interfaces:**
- Produces: `Adapter::guard` for networks; `pub(crate) struct OwnPath { pub network_ids: BTreeMap<String, String> /* legacy _id -> why */ }`; `pub(crate) fn local_ip(controller: &Url) -> Option<IpAddr>`, replaceable in tests through `UnifiAdapter::with_local_ip(self, ip: IpAddr)`

`local_ip` connects a UDP socket to the controller's address and reads the local address. This sends no packets. The own path is:

1. The client in `stat/sta` whose `ip` is the local IP, and its `network_id`.
2. The network whose `ip_subnet` contains the controller's address.
3. The networks containing the `ip` of the client's switch or AP (`sw_mac`, `ap_mac`) and of each device above it, followed through `uplink.uplink_mac`. Stop on a repeat.

- [x] **Step 1: Write failing tests**

```rust
async fn own_network_is_risky() { /* update vlan, and delete: Risky, reason names the network and says why */ }
async fn controller_network_is_risky() {}
async fn network_holding_an_uplink_switch_is_risky() {}
async fn unrelated_network_is_safe() {}
async fn renaming_own_network_is_safe() { /* patch {name}: harmless */ }
async fn mixed_harmless_and_risky_patch_is_risky() {}
async fn creating_a_network_is_safe() {}
async fn missing_client_entry_is_path_unknown() {}
async fn uplink_loop_terminates() {}
```

- [x] **Step 2: Run** `cargo test -p netman-unifi --test guard`. Expected: FAIL.
- [x] **Step 3: Implement.** `harmless` for networks is `name` only. If the client is unknown but the target contains the controller's address, the answer is still `Risky`.
- [x] **Step 4: Run** the tests and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: protect netman's own connection`

---

### Task 14: Writes through the CLI and MCP

**Files:**
- Modify: `crates/netman/src/{cli,output,mcp}.rs`, `crates/netman-service/src/server.rs`, `crates/netman/tests/{cli,mcp}.rs`

**Interfaces:**
- Consumes: `ChangeResult`, `Engine::execute` for Config operations

- [x] **Step 1: Write failing tests**

```rust
async fn update_prints_change_and_id() {
    // stdout: "changed  networks/Guest  vlan: 20 → 30\nlogged   chg_0001\n"
}
async fn refused_change_exits_6_and_explains_force() {}
async fn side_effects_are_shown_on_stderr() {}
async fn unknown_outcome_exits_5_with_change_id() {}
async fn set_refuses_secret_keys() { /* --set x_pass=v: exit 2, points to --json-settings -, which works; value not echoed */ }
async fn undo_works_end_to_end() { /* update, undo chg_0001, changes list shows 2 */ }
async fn changes_show_has_who_and_values() { /* interface, os_user and pid from the socket peer, actor from NETMAN_ACTOR, reason, before, after */ }
async fn mcp_update_records_the_client_name() {}
async fn mcp_result_has_change_id_diff_and_undoable() {}
```

- [x] **Step 2: Run** `cargo test -p netman`. Expected: FAIL.
- [x] **Step 3: Implement** the output and flags.
- [x] **Step 4: Run** `cargo test --workspace` and clippy. Expected: PASS.
- [x] **Step 5: Commit** `feat: expose changes and undo in CLI and MCP`

---

### Task 15: Live write test and README

**Files:**
- Create: `crates/netman/tests/live_unifi.rs`
- Modify: `README.md`, the spec's "Unverified" section

The test is `#[ignore]`, and also fails at once unless `NETMAN_LIVE_TEST=1`. It talks to the installed service over the normal socket, so its changes appear in the real change log with the actor `live-test`.

- [x] **Step 1: Write the test.** A helper refuses any write whose target name does not start with `netman-test-`. Sequence:
  1. Save the full JSON of every network from `networks list` in memory.
  2. Pick the first VLAN from 3900 to 3999 and the first `10.213.x.1/24` that no existing network uses or overlaps.
  3. Create `netman-test-<random>` with DHCP off.
  4. With `settings`, set `upnp_lan_enabled` and one IPv6 field to values that differ from their defaults, and check they stick.
  5. Change only the VLAN. Assert `side_effects` is empty and the fields from step 4 are unchanged.
  6. Undo it. Assert the original VLAN.
  7. Delete, undo the delete, and assert the settings match apart from read-only keys. Delete again.
  8. Assert every record saved in step 1 is unchanged.

  Cleanup deletes the test's own network by name even when an assertion fails, and prints the name if cleanup fails.

- [x] **Step 2: Run the gate without live access:** `cargo test -p netman --test live_unifi -- --ignored`. Expected: FAIL with a message naming `NETMAN_LIVE_TEST`.
- [x] **Step 3: Tell the owner the test is about to run**, and what it creates. They have already approved creating test networks. Then run it with `NETMAN_LIVE_TEST=1`. Expected: PASS.
- [x] **Step 4: If step 5 of the sequence shows side effects,** partial updates are not safe on this version. Stop, disable `networks update` in `UnifiAdapter::supports`, and bring the results to the owner. Do not try other write methods on the live console first.
- [x] **Step 5: Record results** in the spec. Write the README: what netman does, install with `cargo install --path crates/netman`, YubiKey setup, adding a second key, backups and what losing every key means, moving the API key out of other secret stores, what the YubiKey does and does not protect, CLI examples, MCP registration, the guard and its limits, undo, and where files live.
- [x] **Step 6: Run** `cargo test --workspace`, clippy and `cargo fmt --check`. Expected: PASS. Commit `test: verify network changes on a live console`.
