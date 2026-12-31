# Configuration

The server is configured via `appsettings.json` or environment variables.

## Keys section

| Key | Type | Default | Description |
| --- | ---- | ------- | ----------- |
| `Keys:BasePath` | `string` | `/var/lib/ssh-key-server/keys` | Root directory for file system key storage |

Example `appsettings.json`:

```json
{
  "Keys": {
    "BasePath": "/var/lib/ssh-key-server/keys"
  }
}
```

## KeyTypes section

| Key | Type | Default | Description |
| --- | ---- | ------- | ----------- |
| `KeyTypes:Allowed` | `string[]` | every supported type | Key types that may be added, by the API and the admin CLI |

Supported types, in the default order: `ssh-mldsa44-ed25519`, `ecdsa-sha2-nistp384`,
`ecdsa-sha2-nistp521`, `ssh-ed25519`, `sk-ssh-ed25519@openssh.com`. Listing any other type stops
the server at startup. The list only limits what can be added: `GET /keys/{host}/{user}` serves
every stored key unchanged, and an admin can still delete a key of any type.

Example, to accept only post-quantum keys from now on:

```json
{
  "KeyTypes": {
    "Allowed": ["ssh-mldsa44-ed25519"]
  }
}
```

Or from the environment: `KeyTypes__Allowed__0=ssh-mldsa44-ed25519`.

## Storage

Keys are stored as JSON files at `{BasePath}/{host}/{username}.json`. The storage backend is abstracted behind `ISshKeyDataStore` to allow future migration to a database backend without changing the API.

## Docker

Run with a named volume:

```bash
docker run -p 8080:8080 \
  -v ssh-keys:/var/lib/ssh-key-server/keys \
  credfeto-keys-server
```

Or bind-mount a host directory:

```bash
docker run -p 8080:8080 \
  -v /srv/ssh-keys:/var/lib/ssh-key-server/keys \
  credfeto-keys-server
```
