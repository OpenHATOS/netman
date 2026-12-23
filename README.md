# netman

Netman is a Rust command-line tool and MCP server for managing network devices, starting with UniFi. It reads network configuration and device information, creates, changes and deletes networks, and keeps an encrypted change history with undo. Writes for other resource types and telemetry are still to be built.

## Install and set up

With Rust 1.100 or newer, install from the repository.

```sh
cargo install --locked --path crates/netman
```

Install `age-plugin-yubikey` and have a YubiKey with a suitable PIV slot. For unattended operation the slot must use PIN and touch policies of `never`. Choose an empty slot; `netman init` will tell you how to generate one if needed. For example, after confirming slot 1 is empty on your own key (the serial and address below are invented):

```sh
age-plugin-yubikey --generate --serial 12345678 --slot 1 --type tag --name netman --pin-policy never --touch-policy never
netman init --serial 12345678 --slot 1 --url https://192.0.2.1
netman secret set home-api-key
netman config check
```

Enter the UniFi API key at the secret prompt. Controller URLs must use HTTPS except for loopback addresses. Keep TLS verification enabled and use `netman config edit` to configure a controller CA if needed. `init` installs user systemd socket and service units. If you use a custom `XDG_CONFIG_HOME`, systemd may not look there for units. You can use `init --no-systemd` and run `netman service run` yourself.

### Keys and backups

Create an empty PIV slot with the same policies on a second YubiKey. With an enrolled key available to unlock the service, enroll the spare, then keep it somewhere safe.

```sh
netman key add --serial 87654321 --slot 1 --label spare
netman key list
```

Back up `keys.toml`, `config.toml.age` and `netman.db` together. Stop the socket and service first (`systemctl --user stop netman.socket netman.service`) so pending SQLite WAL changes are flushed to the database. Keep a working enrolled YubiKey separate from the backup. If you lose every enrolled key, you lose access to the encrypted configuration, secrets and change history, including backups.

`netman key remove 12345678` removes an enrolled key and rotates the database key. Old copies remain readable by a removed key. If a YubiKey is lost, replace the UniFi API key on the controller and store the replacement in netman.

To restore, stop both units, move any existing files aside, restore all three files to their original paths, and use `netman init --units-only` if units are missing. Start the socket again with `systemctl --user start netman.socket`.

### API key and access

If your API key is currently in sops, move it directly into netman using stdin (for example, `sops --decrypt --extract '["unifi_api_key"]' secrets.yaml | netman secret set home-api-key`) or `netman secret set home-api-key --from-env UNIFI_API_KEY`. Verify with `netman config check`, remove the old copy from sops, and rotate the controller key if older copies remain accessible. Avoid storing secrets in the TOML configuration or command arguments.

The YubiKey protects configuration and history at rest. When its key is removed, the service allows up to 60 seconds for in-flight work, clears secrets and exits. Interrupted changes are settled on the next start. Subsequent commands report that it is locked. With PIN and touch disabled, any program running as your user while the key is plugged in can use the socket or decrypt the configuration itself. Agents can change networks without asking, by your choice when granting them access. Changes are logged and successful network changes can be undone, subject to conflicts and guard checks.

## CLI

```sh
netman status
netman networks list --json
netman networks show lab
netman networks create --name lab --vlan 42 --subnet 198.51.100.1/24 --dhcp false --dry-run
netman networks update lab --vlan 43 --reason 'Move lab VLAN' --dry-run
netman changes list
netman changes show chg_0001
netman undo chg_0001 --dry-run
```

Use `--help` for the full command list. `--controller` selects a configured controller. Use `--set KEY=VALUE` or `--json-settings FILE` for vendor-specific settings. `--actor` or `NETMAN_ACTOR` labels your changes.

The connection guard checks VLAN and subnet conflicts and whether a change could disrupt the service's path to the controller, including its network, client and uplink devices. It refuses risky changes, including deletes and non-harmless updates when the path is unclear. A create with a subnet and an unknown path gives a warning, and a new subnet containing this computer’s or the console’s address is risky. `--force` overrides that refusal and can disconnect you. It also overrides an earlier change still settling or whose state cannot be read. After the settle delay, a successful read that leaves the outcome unknown produces a warning. WAN, VPN and system networks cannot be changed. The default network can be edited but cannot be deleted. Other networks may have edit or delete protection. The guard is best effort and cannot predict every interaction. `--dry-run` previews the change without sending it.

Undo creates a new logged change, restores altered fields, and recreates a deleted network with a new vendor ID. If fields have changed since the original write, undo refuses the conflict unless `--overwrite` is provided. A write with an unknown outcome must be checked in the change log before retrying. Undo restores requested fields, which can also reverse their official differences. It does not restore differences seen only in the official record. An empty official_changes list with a warning means they could not be compared.

## MCP

Register the installed executable in your MCP client as a stdio server, for example:

```json
{
  "mcpServers": {
    "netman": { "command": "netman", "args": ["mcp"] }
  }
}
```

The server uses the same private socket, guard and change history as the CLI. Use an absolute executable path if your client does not inherit your PATH. If the client does not inherit `XDG_RUNTIME_DIR`, supply it in the server environment or pass `--socket` with the socket path. If repeated startup failures disable the socket, restart it after fixing the cause.

## Files

| File | Default location |
| --- | --- |
| Public key enrollment | `~/.config/netman/keys.toml` |
| Encrypted config and secrets | `~/.config/netman/config.toml.age` |
| Encrypted history | `~/.local/share/netman/netman.db` |
| Private service socket | `$XDG_RUNTIME_DIR/netman/netman.sock` |

`XDG_CONFIG_HOME` and `XDG_DATA_HOME` override the config and data directories. The global `--config-dir` and `--db` flags override the config directory and database file for init and service run only. `--socket` overrides the service socket. `netman lock` and `netman unlock` control service access.

See the [design specification](docs/superpowers/specs/2026-12-21-netman-design.md) for details.
