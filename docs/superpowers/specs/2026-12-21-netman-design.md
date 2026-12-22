# netman design

Date: 2026-12-21
Status: approved by the owner 2026-12-21; revision for the YubiKey and background service approved the same day

Items marked **(my call)** were filled in by the author, not decided by the owner.

## Intent

The owner wants AI agents to manage their UniFi network for them, and wants to write scripts and automations against the same tool. netman is a Rust CLI and MCP server that does this. UniFi is the first vendor. Routers, switches and APs from other vendors come later.

Agents act without waiting for approval. The safeguards are therefore a complete change log, undo, and a record of what the network is supposed to look like.

## Decisions by the owner

- Rust, with a CLI and an MCP server. UniFi first, more vendors later.
- Agents and scripts can make any change without approval, and every change is logged.
- Telemetry goes to a self-hosted OpenObserve server: logs, traces/spans and metrics. Profiles were also asked for; see "Telemetry".
- netman's own activity is recorded first. Collecting network data (device health, client counts, port traffic, UniFi events) comes later.
- Shared core with vendor adapters, using unifly's library for UniFi.
- A TOML config file, and a SQLite database that tracks expected state. Both live in XDG directories under the home directory.
- netman works only while an enrolled YubiKey is plugged in. The config and database are encrypted with it. No PIN and no touch for now.
- netman gets its own key on the YubiKey, separate from keys used by other tools.
- Several YubiKeys can be enrolled. The owner will add a second one later.
- A background service owns the database and all contact with network devices. The CLI and MCP server talk to it over a socket. It shuts down when the YubiKey is removed.
- A change that could cut netman off from the controller is refused unless it is repeated with `--force`. No human approval is involved.
- The first controller is a UniFi OS gateway running Network 11.1. Tests may create new networks, VLANs, SSIDs and similar items on it.
- When the network differs from expected state, netman reports it and the caller decides what to do.

## Goals

- An agent can do everyday UniFi work through MCP: inspect, change, check and undo.
- A script can do the same through the CLI, with JSON output and dependable exit codes.
- Every attempted change can be traced to who made it, with values before and after.
- Drift from expected state is visible, and can be reversed or accepted with one command.
- A second vendor can be added without changing the change log, undo, state or telemetry code.

## Non-goals for the first version

- Collecting network data. The design leaves room for a `netman collect` command run by a timer.
- A second vendor adapter.
- A hosted or HTTP MCP server, or a service reachable over the network. MCP runs over stdio on the owner's machine **(my call)**.
- A GUI.
- A YubiKey PIN or touch requirement. The file format allows it later.
- Unlocking without a YubiKey. If every enrolled key is lost, the config and history are lost.
- Profiles.
- Editing desired state as files. The database holds it.
- Controller administration: admins, site creation or deletion, backups, power-off, firmware upgrades **(my call)**.

## Anti-goals

- Changing the network to correct drift when nobody asked.
- A change that happens without a record.
- Secrets in telemetry, terminal output, MCP results or the config file.
- Pretending vendors are alike. Features only one vendor has stay in that vendor's namespace.

## Approaches considered

1. **Shared core with unifly behind the UniFi adapter (chosen).** unifly already covers most of what is needed. It is young and changes often, so the version is pinned exactly and its types stay inside the adapter crate.
2. Shared core with our own UniFi client. More control and fewer dependencies, but it repeats unifly's work, including the undocumented API.
3. Desired state in files, in the style of Terraform. Good for repeatable setups, awkward for one-off actions, and in conflict with edits made in the UniFi app. Expected state in SQLite gives the useful part of this.

**Process model.** The first version of this design ran everything inside each command. The owner chose a background service instead once the YubiKey was required. Without one, every command would have to use the YubiKey, and nothing could react to its removal.

## Background service

```
netman (CLI) --+
netman mcp ----+--> private socket --> netman service --> controller
timers --------+                         |-- encrypted config and database
                                         |-- telemetry
                                         `-- watches the YubiKey
```

- **The service does the work.** It alone decrypts the config, opens the database, talks to controllers and sends telemetry. The CLI and MCP server hold no secrets and send it catalog operations.
- **Starting.** systemd user units, installed by `netman init`, listen on `$XDG_RUNTIME_DIR/netman/netman.sock` and start the service on the first request. Nobody has to unlock it, so timers work after a reboot if the key is plugged in and the user's systemd session is running.
- **Without the YubiKey.** Requests get a `locked` error, exit code 7. The service checks again on each request, and exits after 60 idle seconds while locked.
- **YubiKey removed.** The service is tied to the key that unlocked it and checks for it twice a second. On removal it refuses new and queued work at once. A change already being sent is allowed to finish, be read back and be recorded, for at most 60 seconds. Then the service clears its secrets and exits. If another enrolled key is still plugged in, the next request starts the service with that one.
- **Locking by hand.** `netman lock` stops the service and keeps it stopped until `netman unlock` or a reboot. `netman status` shows whether it is running, which key unlocked it, and a warning when only one key is enrolled. Lock and unlock are not MCP tools. **(my call)**
- **Socket.** Mode 0600 in a 0700 directory. The service also checks that the caller has the same user ID. Messages are one JSON object per line, with a protocol version, at most 4 MiB. A version mismatch says to restart the service.
- **One instance.** A lock on the data directory stops a second service from starting.

## YubiKey and encryption

This follows the approach of an earlier project: an age identity held in a PIV slot of the YubiKey, used through `age-plugin-yubikey`.

- The slot is created with PIN policy `never` and touch policy `never`. `netman init` refuses other policies, because the service has no way to ask. It never creates or overwrites a slot itself; it prints the command to run.
- **`keys.toml`** lists the enrolled keys: serial, slot, label, and the public age identity and recipient. It holds no secrets.
- **`config.toml.age`** holds the config text, the named secrets and a random 256-bit database key, encrypted to every enrolled key. It also holds its own copy of the enrolled key list. netman encrypts only to keys that are in both lists, so a key added to a copy of `keys.toml` never gains access. Such keys are reported.
- **`netman.db`** is encrypted with SQLCipher using that database key.
- `netman key add`, `key list` and `key remove` manage keys. Adding or removing one encrypts the config again for the new set, writing a new file and swapping it in. The last key cannot be removed. Removing a key also gives the database a new key, so the removed key cannot open later copies of it. If this is interrupted, including after saving the reduced key list, netman finishes re-encryption and database key rotation the next time it opens the database. Removal does not protect old backups that key could open, or secrets it could already read. The command says so and advises replacing the controller's API key if the YubiKey was lost.

**What this protects.** A stolen disk or backup is unreadable without a YubiKey, and netman stops when the key is pulled out.

**What it does not protect.** With no PIN or touch, any program running as the owner while the key is plugged in can use the socket, or decrypt the config itself. Agents are not given the API key, but a hostile one running as the owner could get it. A PIN would narrow this.

## Structure

A Cargo workspace, in the style of o2man and starstar **(my call)**:

| Crate | Responsibility |
| --- | --- |
| `netman-core` | Operation catalog, common model, vendor adapter trait, change pipeline, state, SQLite, config, telemetry, socket message types |
| `netman-unifi` | UniFi adapter. The only crate that depends on `unifly-api` |
| `netman-service` | The background service: YubiKey, encrypted config, socket server |
| `netman` | One binary: the CLI, `netman mcp` for the stdio MCP server, and `netman service run` |

**One operation catalog.** Each operation is declared once with its name, description, typed inputs, and kind: `read`, `config` (changes lasting configuration) or `action` (a one-time effect such as a restart). The CLI and MCP tools are both generated from it, as in zictl. MCP tools carry the matching read-only and destructive annotations.

**Resources.** Each piece of configuration is a resource with a controller, site, kind, the vendor's ID, a display name and its settings. Each tracked resource also has a permanent netman ID, separate from the vendor's ID, which can change. Common kinds have a small set of shared, typed fields, plus the vendor's full settings as JSON. State, diff and undo work on the full settings, so they need no vendor-specific code. The adapter declares which fields are writable, which are secret, which are live status, and which hold references to other resources. Live status, timestamps and counters never enter state or diffs.

**Adapter trait.** An adapter can list resources of a kind, get one, create, update and delete it, run an action, and report which operations it supports. An unsupported operation returns a clear error naming the vendor.

**UniFi access.** The adapter uses the official API where that covers the feature, and the undocumented one otherwise. unifly reports that one API key works for both on UniFi OS. Only UniFi OS controllers with an API key are supported at first **(my call)**. The exception is any update where the official API would lose settings; see "Settings lost by official updates". unifly has no port-forward function, so the adapter uses its raw request methods for that.

### Settings lost by official updates

The official API replaces a whole network when updating it, and has no partial update. In a [third-party test on Network 11.1.65](https://github.com/spatiumnorth/spatiumddi/issues/5581), saving a network back unchanged returned success but silently removed 15 settings the official API does not know about, including IPv6 and UPnP. So:

- Updates to existing networks go through the undocumented API and send only the changed fields. The test above did not try this, so the first live test must confirm it before network updates ship.
- For every kind with an undocumented record, netman reads that record as well as the official one, and keeps both in the change record.
- After any write, netman compares all settings, not only the ones it meant to change. Unexpected differences are reported as side effects, in the result and the change log. Undo restores them too. Expected state is not updated with them, so they also show as drift.
- WiFi has the same whole-object update in the official API. Treat it as having the same problem until a live test on a `netman-test-*` SSID shows otherwise. Firewall policies have a partial update, which netman uses where it covers the field.

## First version operations

| Command group | Operations | Notes |
| --- | --- | --- |
| `devices` | list, show, restart | common |
| `ports` | list, show, update, power-cycle | common |
| `clients` | list, show, block, unblock | common |
| `networks` | list, show, create, update, delete | common, VLANs and DHCP scope |
| `wifi` | list, show, create, update, delete | common |
| `dns` | list, show, create, update, delete | common, local DNS records |
| `reservations` | list, show, create, update, delete | common, DHCP fixed IPs |
| `port-forwards` | list, show, create, update, delete | common |
| `unifi firewall-policies` | list, show, create, update, delete, reorder | UniFi only |
| `unifi firewall-zones` | list, show, create, update, delete | UniFi only |
| `unifi acl-rules` | list, show, create, update, delete | UniFi only |
| `state` | show, adopt, set, unset, diff, apply | see below |
| `changes` | list, show | the change log |
| `undo` | one change | see below |
| `telemetry` | status, flush | see below |
| `config` | show, edit, check | `check` tests the controller and telemetry connections |
| `secret` | set, list, remove | CLI only |
| `key` | add, list, remove | CLI only |
| `init`, `lock`, `unlock`, `status`, `service run` | | CLI only |

This list is **my call**. From `config`, only `check` is an MCP tool. Every group not marked CLI only is available to MCP.

Resources are named by display name or ID. If a name matches more than one resource, the command fails and lists the matching IDs. Common fields have flags. Any other writable vendor setting can be given with `--set path=value` or `--json`. Blocking a client is a `config` operation, because it lasts.

## Files

| File | Location |
| --- | --- |
| Enrolled keys | `$XDG_CONFIG_HOME/netman/keys.toml`, default `~/.config/netman/keys.toml` |
| Encrypted config | `$XDG_CONFIG_HOME/netman/config.toml.age`, default `~/.config/netman/config.toml.age` |
| Encrypted database | `$XDG_DATA_HOME/netman/netman.db`, default `~/.local/share/netman/netman.db` |
| Socket | `$XDG_RUNTIME_DIR/netman/netman.sock` |

The data directory is used because the change log and expected state must last. Directories are created with mode 0700 and files with 0600. A backup needs the first three files and an enrolled YubiKey. Stop the service before copying `netman.db`, or recent changes still in `netman.db-wal` can be missing from the copy. `--config-dir`, `--db` and `--socket` override the paths for tests.

```toml
default_controller = "home"

[controllers.home]
vendor = "unifi"
url = "https://192.0.2.1"
site = "default"
api_key_secret = "home-api-key"
# ca_file = "/path/to/controller-ca.pem"
# tls_insecure = true

[telemetry]
enabled = true
endpoint = "https://openobserve.example.com/api/default"
stream = "netman"
auth_header_secret = "otlp-auth"
```

`netman config show` and `config edit` work on this text, which holds only the names of secrets. The service checks an edit before saving it. `netman secret set NAME` reads a value from stdin, or from an environment variable with `--from-env`. `secret list` shows names only, and no command prints a value. This lets the owner move the UniFi API key out of any other secret store where it could be used without the YubiKey. TLS is verified unless `ca_file` or `tls_insecure` is set. `--controller` selects another controller.

## How a change works

1. Validate the inputs, and read the current resource from the controller.
2. Work out the new settings, and check them with the connection guard below. With `--dry-run`, print the difference and any guard finding, then stop: nothing is sent or logged as a change. Dry run is optional and never required.
3. Write a `pending` change record to SQLite. If this fails, the change is not made.
4. Send the change, then read the resource back.
5. In one database transaction, save the outcome and update expected state.
6. Send telemetry.

Outcomes are `succeeded`, `failed` or `unknown`. `unknown` means the request may have reached the controller but no answer came, for example when the change cut the connection. A record still `pending` when the service starts is also treated as `unknown`. When the controller is next reachable, netman reads the resource back and settles an `unknown` change as succeeded or failed. It never resends one. Actions that cannot be checked stay `unknown`. They block further changes to the same resource during the settle delay or while the state cannot be read. After the delay and a successful read, they warn and remain unavailable for undo. A later successful change to the resource also ends the blocking. A create with no returned ID can settle by name only when every sent field matches, except secret fields unavailable in clear text, and no other create in scope owns that ID. Undo warns when the original create was matched by name.

**Already as requested (my call):** a change command means "this is what I want". If the network already matches, nothing is sent. If expected state differs, it is updated and that is recorded, so a later `state apply` does not reverse what the caller just asked for. If both match, netman reports "no change" and records nothing.

**Change record:** ID (`chg_` and a sequence number), time, controller, site, operation, inputs, resource, values before and after, outcome, error, trace ID, and who made it. "Who" is the interface (`cli` or `mcp`), the operating system user and process ID as reported by the kernel, the MCP client name when there is one, and an optional `--actor` or `NETMAN_ACTOR` label so automations can name themselves. An optional `--reason` is stored too. These labels are for tracing and are not proof of identity.

**Connection guard:** undo needs a working path to the controller, so netman protects its own. Before a `config` change or action, the adapter works out what the machine running netman depends on: its client entry, network, WiFi or switch port, the switches and APs between it and the gateway, and the gateway. A change that touches any of these, or a firewall or ACL change that could match traffic from this machine to the controller, is refused with the reason. `--force` allows it, and the change record notes that it was forced. An agent may use `--force` itself.

- The guard also covers `undo` and `state apply`. An apply checks everything before it changes anything, and refuses as a whole.
- Harmless edits, such as a display name, are not refused. The adapter lists which fields are harmless **(my call)**.
- If the path cannot be worked out, for example from a remote network, changes to networks, ports, WiFi, firewall and ACL rules are allowed with a warning **(my call)**.
- The guard is best effort. It cannot predict every firewall interaction, and the documentation must say so.

**Concurrency:** the service makes one change at a time per controller. Others wait up to 30 seconds, then fail. Reads are not held up.

## Undo

`netman undo chg_0142` makes a new change that restores the earlier values. It is logged like any other.

- An update is undone by restoring only the fields that change altered, including side effects.
- A create is undone by deleting, and a delete by creating again. The recreated resource gets a new vendor ID; see "Recreated resources".
- If any of those fields has changed since, undo stops and shows the conflict. `--overwrite` goes ahead anyway. It is separate from `--force`, so accepting one risk does not accept the other.
- Actions such as restarts cannot be undone, and netman says so.

## Expected state

- **`state adopt`** records the network as it is now. It takes an optional kind or resource. Nothing is tracked until it has been adopted or changed through netman.
- **A successful `config` change** updates expected state for that resource. Creates start tracking it, and deletes record it as expected to be absent. If the resource was already tracked, only the fields in that change are updated, so existing drift in other fields stays visible. If it was not tracked, the whole resource as read back is recorded.
- **`state set`** edits expected state without touching the network. **`state unset`** stops tracking a resource.
- **`state diff`** compares and reports: changed fields, missing resources, and resources present on the network but not tracked, for kinds that have been adopted. It changes nothing, and records the drift it found in telemetry.
- **`state apply`** changes the network to match, for everything or for a named kind or resource. It accepts `--dry-run`. Each correction is a normal logged change. Resources that are merely untracked are reported and never deleted. Only resources recorded as absent are deleted.
- `state apply` runs in dependency order: networks first, then things that refer to them, with deletes in reverse. It stops at the first failure and reports what was done and what was not.

**Edits to expected state are changes too (my call).** `adopt`, `set` and `unset` are recorded in the change log with who made them and the old and new expected values, and can be undone. Their records are marked as state-only. Otherwise an agent could accept bad drift as the new baseline without leaving a trace.

**Recreated resources (my call).** Expected state stores references between tracked resources by netman ID and turns them into vendor IDs when comparing or sending. When undo or `state apply` recreates a resource, tracked resources that referred to it therefore show as drift against the new ID, and `state apply` repairs them. Untracked resources that still hold the old ID are listed in a warning.

**Firewall policy order (my call).** Order can change what the firewall allows, so it is tracked as its own resource: one ordered list for each set of policies the controller orders together. It has its own diff, undo and apply. `reorder` changes that resource.

Automatic correction is a script the owner chooses to run, such as `netman state apply` on a timer.

## Secrets in settings

WiFi passphrases and similar values are needed for undo and `state apply`, so the encrypted database stores them **(my call)**. They are replaced with `[redacted]` in telemetry, CLI and MCP output, and shown in diffs only as "changed". A secret is supplied through an environment variable or stdin, not a flag, so it does not land in shell history. Over MCP it is an ordinary tool input, and is redacted before being recorded in the inputs.

## Telemetry

SQLite is the permanent record. The telemetry server may expire old data, so it only receives a copy.

- **Traces:** one per operation, with a span for each controller request and database step. Reads are traced as well. MCP calls carry the tool name.
- **Logs:** one structured record per change and per drift finding, redacted, with the trace ID.
- **Metrics:** operation count and duration by operation and outcome, controller request count, duration and errors, drift count, and records waiting to be sent.
- **Transport:** OTLP over HTTP with protobuf. Resource attributes include `service.name=netman`, version and host.

**Outbox.** All telemetry is written to an outbox table in SQLite first and then sent. This matters because the telemetry server may be reached through the same network netman manages, so a bad change can cut off the log. The service sends in the background and retries with increasing delays. `netman telemetry flush` sends at once, and `netman telemetry status` shows what is waiting. Telemetry failure never fails an operation. Traces and metrics are dropped after 7 days or 50 MB, oldest first. Change records are kept until sent.

**Profiles** are left out of the first version. OpenObserve accepts them as an alpha feature, but the Rust OpenTelemetry SDK does not list support. The background service makes them more useful than before, so revisit once that changes.

**Setup outside this repo:** a service account in OpenObserve for the sending machine. The owner creates or approves it.

## Output for scripts and agents

- Readable tables by default, `--json` for a stable JSON form. Data goes to stdout and messages to stderr.
- Exit codes: 0 success, 1 failure, 2 bad usage, 3 drift found by `state diff`, 4 conflict, 5 outcome unknown or earlier change unsettled, 6 refused by the connection guard or protected network, 7 locked.
- No interactive prompts, other than in `init` and the editor opened by `config edit`.
- MCP results use the same JSON. Change results include the change ID, the difference, and whether it can be undone.
- An agent skill in `skills/netman/SKILL.md` teaches the workflow: look, change, verify, undo if wrong.

## Testing

- Core: unit tests for diff, state, undo, outcomes and redaction, using a fake adapter and a temporary database.
- Encryption: tests use a software age key and a fake key-presence signal, both compiled only into tests. One opt-in test uses a real YubiKey.
- UniFi adapter: HTTP mock tests with recorded and scrubbed responses.
- Failure cases that need tests: connection lost mid-change, service killed while pending, YubiKey removed while idle, queued and mid-change, telemetry down, two writers at once, and a secret appearing in any output.
- Connection guard tests: own network, port, WiFi and uplink, a matching firewall rule, a harmless edit, and an unknown path.
- Live write tests run against the owner's own console. They are opt-in through an environment variable and never run in CI. They create, change and delete only items named `netman-test-*`: a spare VLAN network, a disabled SSID, a DNS record, and similar new items. They never change an existing item, restart a device or alter a port. They check first that the VLAN and subnet are unused, and clean up afterwards, including after a failure.

## Build order

1. Workspace, encrypted config and database, YubiKey enrolment, catalog, UniFi reads, the background service, and reads through the CLI and MCP.
2. Change pipeline, connection guard, change log and undo, with one resource kind (`networks`) end to end, confirmed by a live test.
3. Telemetry and outbox.
4. The remaining resource kinds.
5. Expected state: adopt, set, diff and apply.
6. Agent skill, README and install instructions.

## Confirmed by the live read check

Run on 2026-12-22 against a UniFi OS gateway running Network 11.1, with a real YubiKey. Only reads were sent.

- One API key reads all eleven kinds, through the official API and the undocumented one. No second login is needed for reads.
- Every network and WiFi network has an `external_id`, which links the two APIs.
- Unlocking needs no PIN or touch. After the key is unplugged the service ends in under two seconds, and commands exit 7. When the key is back, the next command works with no other step.
- Other YubiKey software, such as `ykman`, resets the card. PC/SC reports a reset and a removal differently, so a reset does not lock netman.
- Device records hold secrets whose names do not start with `x_`, such as a syslog key and a guest token. Secret names are matched by ending as well.
- Many fields of devices, ports and clients change by themselves within seconds. They are treated as live status and never count as changes.

## Confirmed by the live write test

Run on 2026-12-22 on the same gateway, with one test network that was removed afterwards.

- An API key can create, update and delete networks. No second login is needed.
- A partial update through the undocumented API changes only the fields sent. Changing the VLAN alone left every other setting as it was, including the domain name and the IPv6 router priority set just before.
- Undoing a delete creates the network again with the same settings and a new ID.
- For a moment after a network is created, official reads can fail: the network's own detail record, and once the list of firewall zones with HTTP 422. Reads are therefore tried again for up to about four seconds. Writes are never repeated.
- After the test, all networks, WiFi networks, firewall zones and firewall policies were identical to before.
- The first two runs stopped at those failed reads. The third passed from start to end.

## Unverified

- Ubiquiti's own documentation site could not be read. unifly 0.17.0 includes an API description labelled 11.1.61. It has create, update and delete for networks, WiFi, DNS, firewall policies and zones, and ACL rules. It has none for port forwards, DHCP reservations or switch port settings, which need the undocumented API.
- Whether an API key can write reservations, port forwards and port settings through the undocumented API on this version. Reading with a key is reported to work. Step 1 confirms versions and reads, and each kind's writes are confirmed by a live test before it ships. Port settings cannot be tested under the live test rules, so they need the owner's agreement to a test on a named port. An operation that does not work is left out and reported to the owner. No second login method is added without asking.
- `unifly-api` 0.17.0 declares Rust 1.94 as its minimum. The owner chose a newer minimum for netman, Rust 1.100, with edition 2024. The live tests ran with `unifly-api` 0.16.0; the request, error and TLS code that netman uses is the same in 0.17.0.

## Left to the builder

SQLite library and schema, migrations, crate-internal layout, exact flag names for common fields, table formatting, error wording, and how OTLP payloads are stored in the outbox. The license stays MIT, as in the repo.
