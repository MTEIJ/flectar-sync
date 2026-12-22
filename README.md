# flectar-sync

A self-hosted server for [Flectar Mail Sync](https://github.com/flectar/mail-sync-client)
protocol version 1, the end-to-end encrypted sync of
[Flectar Mail](https://github.com/flectar/flectar-mail). It is written from the
published specification and has nothing to do with Flectar itself: not made,
endorsed or supported by them.

The server only ever sees ciphertext, public keys, sizes and times. It does
not have billing: every group syncs for free.

## Before you start

**Released versions of Flectar Mail offer only Flectar's own server.** A
debug build picks another one from `FLECTAR_MAIL_SYNC_URL`. Devices that
already sync keep the server they use.

## Running it

```sh
curl -O https://raw.githubusercontent.com/MTEIJ/flectar-sync/main/compose.yaml
echo 'PUBLIC_URL=https://sync.example.com' > .env
docker compose up -d
```

The server speaks plain HTTP and belongs behind a reverse proxy that does
HTTPS. The proxy must not buffer responses, for events arrive as a stream, and
must let bodies of 26 MiB through.

| Variable (`FLECTAR_MAIL_SYNC_…`) | Default | |
|---|---|---|
| `PUBLIC_URL` | required | The address devices use. Logins are bound to it, so it has to match exactly. |
| `LISTEN` | `127.0.0.1:8080`, in the image `0.0.0.0:8080` | |
| `DATABASE` | `sync.db`, in the image `/data/sync.db` | |
| `FILES_DIR` | none, in the image `/data/files` | Where encrypted files go. Without it the server stores none. |
| `TRUSTED_PROXIES` | none | Networks whose `X-Forwarded-For` is believed. Without your proxy here, all clients share one rate limit. |
| `MAX_GROUPS` | `0`, in `compose.yaml` `1` | Groups the server takes; `0` is no limit. |
| `MAX_DEVICES` | `25` | Per group. |
| `MAX_GROUP_BYTES` | 64 MiB | Records per group. |
| `MAX_FILE_BYTES` | 26 MiB | |
| `MAX_GROUP_FILE_BYTES` | 512 MiB | |
| `MIN_FREE_BYTES` | 512 MiB | New data is refused once the disk has less room. |

Anyone who can reach the server can create a group until `MAX_GROUPS` is
reached, so create yours before you expose it.

### Backups

Copying a database in use can break the copy. This makes a good one:

```sh
docker compose exec flectar-sync /flectar-mail-sync-server backup /data/backup.db
```

## Security

- The server holds no keys that open anything. Devices prove who they are by
  signing a challenge that works once.
- Sessions live in memory and end when a device is removed or the server
  restarts.
- Requests, connections, pairing codes and storage are all limited, per client
  and per group. Slow clients are cut off.
- The image holds one static binary, runs without root or capabilities, and
  works on a read-only file system.

Please report a weakness through
[a private advisory](https://github.com/MTEIJ/flectar-sync/security/advisories/new).

## Development

`cargo test` runs the server against Flectar's own client library. Flectar
Mail's end-to-end tests also take the binary:

```sh
cargo build --release
cd ../flectar-mail
FLECTAR_MAIL_SYNC_SERVER=../flectar-sync/target/release/flectar-mail-sync-server \
    cargo test -p flectar-mail-core --test device_sync_e2e
```

The tests about payments fail, for there are none.

## Licence

[Apache-2.0](LICENSE). The page's font, Atkinson Hyperlegible Next, is under the
[SIL Open Font License](src/page/OFL.txt).
