# credfeto-ssh-key-server

SSH key server built with .NET 10 and Kestrel. Stores and serves SSH public keys indexed by host and username, providing a public API compatible with `sshd`'s `AuthorizedKeysCommand`.

## Build Status

| Branch  | Status                                                                                                                                                                                                                                              |
|---------|-----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| main    | [![Build: Pre-Release](https://github.com/credfeto/credfeto-ssh-key-server/actions/workflows/build-and-publish-pre-release.yml/badge.svg)](https://github.com/credfeto/credfeto-ssh-key-server/actions/workflows/build-and-publish-pre-release.yml) |
| release | [![Build: Release](https://github.com/credfeto/credfeto-ssh-key-server/actions/workflows/build-and-publish-release.yml/badge.svg)](https://github.com/credfeto/credfeto-ssh-key-server/actions/workflows/build-and-publish-release.yml)             |

## Documentation

- [API Reference](docs/api.md)
- [Configuration](docs/configuration.md)

## Container Self-Test

The server accepts a `--self-test` switch. When it is passed, the server:

- builds the web application and its dependency injection container without starting it, so no ports are bound and no external connections are opened;
- supplies placeholder values for required secrets (such as `Challenge:HmacSecret`), because none are available at image build time;
- loads its native dependencies by looking up a culture and computing a hash and an HMAC;
- exits with code `0` on success, or `1` if anything throws.

The `Dockerfile` runs it straight after the published output is copied in:

```dockerfile
RUN [ "/usr/src/app/Credfeto.Keys.Server", "--self-test" ]
```

The exec form is required because the chiseled base image has no shell. A binary that cannot run on the base image (for example, one built against a newer glibc than the image provides) then fails `docker build` instead of failing when the container starts. Keep this `RUN` line, before `ENTRYPOINT`, as the default for new services, and change the base image only to one that passes it.

## Admin CLI

The server binary also manages keys directly in the key store, without the HTTP challenge and signature flow. Use it to add the first key for a user, or to remove a key that has been lost.

```sh
Credfeto.Keys.Server list --host <host> --username <username>
Credfeto.Keys.Server list --host <host> --username <username> --fingerprints
Credfeto.Keys.Server add --host <host> --username <username> --key "<public key line>"
Credfeto.Keys.Server delete --host <host> --username <username> --key "<public key line>"
Credfeto.Keys.Server delete --host <host> --username <username> --fingerprint SHA256:<fingerprint>
```

- `--host` and `--username` are always required; there is no default host.
- `--key` takes a whole public key line, such as the contents of `~/.ssh/id_ed25519.pub`. The key types allowed by `KeyTypes:Allowed` are accepted: by default `ssh-mldsa87-p384`, `ssh-mldsa44-ed25519`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`.
- Adding a key that is already stored changes nothing and still succeeds.
- `delete --key` matches on the key type and key data only, so the comment does not need to match. Every stored copy of the key is removed.
- `delete --fingerprint` takes the SHA256 fingerprint printed by `ssh-keygen -lf`.

`list` prints each key as a full OpenSSH public key line, `<type> <base64> <comment>`, the same format as `ssh-key-mgr show` and `authorized_keys`, so the output can be compared directly or passed to `ssh-keygen -lf`. Add `--fingerprints` to print `<fingerprint> <type> <comment>` instead, for use with `delete --fingerprint`.

`add` and `delete` print each key as `<fingerprint> <type> <comment>`, prefixed with `Added:`, `Deleted:` or `Already present, nothing changed:`. Admin commands never print the server's `Listening on ...` startup lines. Results go to standard output and errors to standard error. Only public key data is ever printed.

### Running it in the container

The command must run as the user that owns the key store, so the files it writes stay readable by the server. In the container image this is the server user (`1654:1654`), and the keys live in `/var/lib/ssh-key-server/keys` on the `keyserver-data` volume. Run the command inside the running container:

```sh
docker compose exec <service> /usr/src/app/Credfeto.Keys.Server add --host server1.example.com --username mark --key "ssh-ed25519 AAAA... mark@laptop"
docker compose exec <service> /usr/src/app/Credfeto.Keys.Server list --host server1.example.com --username mark
```

If the key store does not exist, or is not owned by the user running the command, the command refuses to touch it and exits with code `3`.

### Exit codes

| Code | Meaning                                                              |
|------|----------------------------------------------------------------------|
| `0`  | Success, including adding a key that is already stored               |
| `1`  | Invalid host, username, key or fingerprint, or no matching key found |
| `2`  | Usage error, such as a missing `--host` or an unknown option         |
| `3`  | Key store not owned by the current user, missing, unreadable or bad  |

## Host names

Keys are looked up by the host name exactly as the client sends it. There is no fallback to another name: keys stored under `proxy-01.lan` are not returned for `proxy-01`, `proxy-01.dmz.lan` or `PROXY-01.LAN`, and the other way round. Clients always send their full host name (for example `proxy-01.dmz.lan`), never the short one, because short names are not unique across VLANs. A host name is one or more dot-separated labels of letters, digits and inner hyphens; anything else (an empty name, `..`, `/`, `_`, spaces, or a leading or trailing dot or hyphen) is rejected.

### Renaming a host

Because the lookup is exact, renaming a host (for example into a per-VLAN zone) needs its keys copied to the new name first, or key-server SSH logins to it fail:

1. Add each user's keys under the new full name, with the [admin CLI](#admin-cli): `list --host <old name> --username <user>`, then `add --host <new name> --username <user> --key "<public key line>"` for each key.
2. Change the host's name, so `AuthorizedKeysCommand` sends the new name.
3. Check that a key-server login to the host works, keeping a second session open until it does.
4. Remove the keys stored under the old name (`delete --host <old name> ...`).

## Logging

Log levels come from the `Logging:LogLevel` section of `appsettings.json`: `Default` is `Information` and `Microsoft.AspNetCore` is `Warning`, so requests (including the healthcheck `/ping`) are not logged. Override any category from the environment, for example `Logging__LogLevel__Microsoft.AspNetCore=Information` to log requests again, or `Logging__LogLevel__Default=Debug` for debug output. Levels are `Trace`, `Debug`, `Information`, `Warning`, `Error`, `Critical` and `None`.

## Changelog

View [changelog](CHANGELOG.md)

## Contributors

<!-- ALL-CONTRIBUTORS-LIST:START - Do not remove or modify this section -->
<!-- prettier-ignore-start -->
<!-- markdownlint-disable -->

<!-- markdownlint-restore -->
<!-- prettier-ignore-end -->

<!-- ALL-CONTRIBUTORS-LIST:END -->
