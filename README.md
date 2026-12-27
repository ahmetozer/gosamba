# gosamba

A small, dependency-light SMB file server written in pure Go.

`gosamba` speaks the SMB2/SMB3 protocol directly, so it ships as a single static
binary. It is designed to be easy to run on Linux for sharing a few directories
with macOS, Windows, and iOS clients over the network.

It also builds and runs natively on macOS (`darwin/amd64`, `darwin/arm64`).
Windows is not supported as a host platform. On macOS, binding `:445`
requires that the built-in SMB service (File Sharing / `smbd`) isn't already
holding the port — disable macOS File Sharing or run `gosamba` on an
alternate port with `-l`.

On macOS the change-notify watcher needs one file descriptor per watched
directory (and per file it watches for in-place edits), so the number of
watches is capped process-wide — roughly an eighth of `RLIMIT_NOFILE`,
clamped to 32–512. Past that cap, creates, deletes and renames are still
reported; only in-place modifications of the extra files are missed, and a
client recovers by re-enumerating the directory. Raise `ulimit -n` if you
watch very large trees and want the cap to scale with it.

## Features

- **SMB2/SMB3 dialects** — negotiates 2.0.2, 2.1, 3.0, 3.0.2, and 3.1.1.
- **Authentication** — NTLMv2 over SPNEGO; passwords stored as NT hashes.
- **Encryption & signing** — SMB3 encryption and message signing, required by
  default (configurable to preferred/off).
- **Durable handles** — opens survive a dropped TCP connection and can be
  reclaimed after reconnect.
- **Byte-range locking and change-notify** for correct multi-client access.
  (Leases are negotiated but granted as `LEASE_NONE`: the server implements no
  lease-break, so it never promises a client a cache it cannot revoke.)
- **Apple client support** — AAPL create-context extensions and a synthesized
  `AFP_AfpInfo` stream so macOS Finder and the iOS Files app work smoothly.
- **Extended attributes & alternate data streams** — kept in extended attributes
  of the file, which limits the size of a stream such as a resource fork: about
  4 KB on ext4, at most 64 KB on other Linux filesystems, and 64 MB on macOS. A
  write beyond that fails with "disk full".
- **Safe path handling** — symlinks are followed inside the share only, and the
  kernel enforces it at the moment of access, so swapping a folder for a symlink
  does not lead out of the share.
- **Per-share access control** — read-only and guest shares, with per-user
  share allow-lists.
- **Time Machine shares** — checked settings and an optional size limit; see
  [Time Machine](#time-machine).
- **Files with the rights of a system user** *(optional, as root)* — the kernel
  decides what each SMB user may do; see [user mapping](#user-mapping).
- **Zero-config discovery** — advertises the service over mDNS/Bonjour so Apple
  clients find it automatically.
- **Flexible config** — command-line flags, a TOML file, or both.

## Build

Requires Go 1.25 or newer.

```sh
make build        # produces ./gosamba
# or
go build -o gosamba ./cmd/gosamba
```

## Quick start

Share a single directory for one user — no system account required:

```sh
sudo mkdir -p /srv/files
sudo ./gosamba \
  --share /srv/files=public \
  --user alice:s3cret
```

This listens on `:445` (the privileged SMB port, hence `sudo`), serves
`/srv/files` as the share `public`, and authenticates the SMB user `alice` with
password `s3cret`. Because no `system_user` was given, file operations run as the
user that launched the server (here `root`). To drop to a specific account or
uid instead, add a third field — see [user mapping](#user-mapping).

Connect from another machine:

```sh
smbclient //your-host/public -U alice
```

> **Note:** passing a password on the command line with `-u` exposes it to other
> processes via `/proc/<pid>/cmdline`. For anything beyond a quick test, use a
> config file with a pre-computed `nt_hash` instead (see below).

## Configuration

### Command-line flags

| Flag | Description |
| --- | --- |
| `-s`, `--share <path>[=<name>]` | Share a directory (repeatable). Name defaults to the basename. |
| `-u`, `--user <smb_user>:<password>[:<system_user>]` | Define a user (repeatable). See [user mapping](#user-mapping). |
| `-c`, `--config <file>` | Load a TOML config file. |
| `-l`, `--listen <addr>` | Listen address (default `:445`). |
| `--netbios` | **Not implemented** — rejected at startup. Nothing binds `:139`; SMB2/3 uses `:445` only. |
| `--mdns` | Advertise via mDNS/Bonjour (default on). |
| `--no-encryption` | Allow non-encrypted SMB3 sessions. |
| `--no-signing` | Allow unsigned messages. |
| `--durable-timeout <dur>` | Durable-handle timeout, e.g. `60s`. |
| `--state-dir <path>` | Reserved — parsed and stored, but nothing reads it yet. |
| `--per-user-privdrop` | Serve each connection in a process of its own that drops to the user's uid/gid (requires root). Not for Time Machine; see [user mapping](#user-mapping). |
| `--log-level <level>` | `debug` \| `info` \| `warn` \| `error`. |
| `--log-format <fmt>` | `text` \| `json`. |
| `-V`, `--version` | Print version and exit. |

### User mapping

The optional `system_user` field decides whose rights a user has on the files. It
only has an effect if the server runs as root:

| `-u` form | Files are accessed as | Reads `/etc/passwd`? |
| --- | --- | --- |
| `smb:pass` | the user that runs the server | no |
| `smb:pass:1000` | uid 1000, gid 1000 | no |
| `smb:pass:1000/1001` | uid 1000, gid 1001 | no |
| `smb:pass:alice` | system user `alice` | yes |

Use a **numeric** `system_user` (or omit it) on minimal images such as the
`scratch` container, which has no `/etc/passwd` — a **named** `system_user`
requires it.

- **On Linux** one process serves everybody and takes on the user's identity while
  it works on files. It needs the capabilities `CAP_SETUID` and `CAP_SETGID`, which
  root has unless a container takes them away, and does not start without them.
  The user must be able to enter every folder above the share. Guests act as
  `nobody`.
- **`per_user_privdrop = true`**, and macOS as soon as there is a `system_user`,
  serve each connection in a process of its own, which gives up root after the
  login. That separates users more strictly. But open files do not survive a
  reconnect, and clients do not see each other's exclusive opens, so do not use it
  for Time Machine.

### TOML config file

For production use, prefer a config file with NT-hashed passwords. The file must
not be group/world-writable (mode `≤ 0640`).

```toml
[server]
listen     = ":445"
encryption = "required"   # required | preferred | off
signing    = "required"   # required | preferred
mdns       = true

[log]
level  = "info"           # debug | info | warn | error
format = "text"           # text | json

[[share]]
name      = "public"
path      = "/srv/files"
read_only = false
guest_ok  = false

[[user]]
name         = "alice"
nt_hash      = "d4c619cb16d4632b275658316a7e657e"  # 32 hex chars (16-byte NT hash)
system_user  = "alice"    # optional: name, uid (e.g. "1000"), or uid/gid ("1000/1001")
allow_shares = ["public"]
```

`guest_ok = true` lets anyone connect to the share without a password. A guest
has no key, so its traffic is neither encrypted nor signed. The server therefore
refuses to start if a share has `guest_ok = true` while `encryption` is
`required` (the default): set it to `preferred` or `off` (or pass
`--no-encryption`), or remove `guest_ok`.

An unknown or misspelled setting in a `[[share]]` or `[[user]]` block is an error
at startup. In `[server]` and `[log]` it is ignored.

`time_machine` and `time_machine_max_size` are described under
[Time Machine](#time-machine).

Generate an `nt_hash` from a password with the built-in `hash` subcommand:

```sh
gosamba hash                          # prompts for the password
printf '%s' 's3cret' | gosamba hash   # or read it from stdin
```

Run with:

```sh
sudo ./gosamba -c /etc/gosamba.toml
```

Flags and the config file can be combined — explicit flags override file values.

### Time Machine

Set `time_machine` on a share that Macs back up to:

```toml
[[share]]
name                  = "backup"
path                  = "/srv/backup"
time_machine          = true
time_machine_max_size = "300G"   # optional
```

- `time_machine = true` makes the server refuse to start with settings that
  backups cannot work with: `read_only = true`, or a `durable_timeout` of zero.
  It also warns if each connection runs in its own process; see
  [user mapping](#user-mapping).
- `time_machine_max_size` is the disk size that Macs are shown, with a unit of
  `M`, `G`, `T` or `P` (powers of 1024). Time Machine deletes old backups to stay
  below it. If a client goes on anyway, writes that need more space fail with
  "disk full" at about 2% beyond the limit, or a little later, because the server
  counts again before it refuses anything. Deleting and overwriting always work.
  Everything stored below the share's path counts as used.
- What clients write and delete counts at once. The whole share is measured in the
  background, at most once a minute and less often if there are many files, so
  changes by other programs can take up to about an hour to show. Until the first
  count after a start is done, a Mac can see too much free space and nothing is
  refused.

The share is not announced as a backup disk on the network. Connect to it in
Finder first, then choose it in the Time Machine settings.

## Architecture

The codebase is split into focused internal packages:

| Package | Responsibility |
| --- | --- |
| `cmd/gosamba` | Entry point, flag/config wiring, server lifecycle. |
| `internal/config` | CLI + TOML parsing, merge, and validation. |
| `internal/transport` | SMB direct-TCP framing. |
| `internal/smb2` / `internal/smb3` | Protocol message codecs and negotiate logic. |
| `internal/parent` | Connection/session handling, dispatch, and per-connection worker model. |
| `internal/identity` | Acting as another system user on one thread (Linux). |
| `internal/ntlm` | NTLMv2 authentication. |
| `internal/userdb` | In-memory user store. |
| `internal/vfs` | Safe filesystem access (path resolution, traversal guards). |
| `internal/discovery` | mDNS/Bonjour advertisement. |
| `internal/inotify` | Filesystem change notifications. |
| `internal/logging` | Structured logging. |

The only external dependencies are the `golang.org/x` extensions
(`crypto`, `sys`, `net`, `text`).

## Development

```sh
make test         # go test ./...
make test-race    # race detector
make test-e2e     # smbclient-driven end-to-end tests (needs `make e2e-deps`)
make vet          # go vet
make fmt          # go fmt
```

Some end-to-end tests drive a real `smbclient` against the server. They sit
behind the `smbclient_e2e` build tag, so a plain `make test` skips them —
use `make test-e2e` (CI runs it on Linux). Install `smbclient` with:

```sh
make e2e-deps     # apt-get install smbclient
```

## Security notes

- Encryption and signing are **required by default**; only relax them
  (`--no-encryption` / `--no-signing`) on trusted networks.
- Prefer config-file `nt_hash` entries over plaintext `-u` passwords.
- Binding `:445` requires elevated privileges. As root, give every user a
  `system_user`, so that the kernel checks their access to files. On Linux the
  server itself stays root; with `--per-user-privdrop` the process that serves a
  connection does not.
- A connection has 60 seconds to log in. At most 64 connections (32 with a
  process per connection) may be logging in at once; beyond that the server
  closes the oldest one of the address that has the most of them. Connections
  that are logged in are not affected.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
