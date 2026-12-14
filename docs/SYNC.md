# User-owned profile backups

`cn sync` stores one client-encrypted `CNS1` snapshot in an object you choose.
There is no ClashNext-hosted service. WebDAV and S3 are manual CLI operations,
not background replication. iCloud Drive, OneDrive and Google Drive are
host-side document providers and are not implemented in the core.

## Set up

Inject `CN_SYNC_PASSWORD` from a password manager into the process environment
on each device. Use a separate, strong vault password and keep a recovery copy
offline. There is no password reset. Never put credentials in a URL, profile,
command argument, object name or shell history. The CLI takes no secret flags.

WebDAV also reads `CN_WEBDAV_PASSWORD` for Basic authentication. Supply the
HTTPS **file** URL. On first upload a depth-zero PROPFIND checks its immediate
parent and MKCOL creates it if missing. Higher collections must already exist.

```sh
cn sync webdav push --profile work.yaml --username alice \
  --target https://dav.example.org/files/alice/backups/work.cns
cn sync webdav pull --profile laptop.yaml --username alice \
  --target https://dav.example.org/files/alice/backups/work.cns
```

S3 reads `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` for SigV4, without
an AWS SDK or session tokens. Use an existing bucket and an unescaped key.
Grant read/write access and permission to distinguish missing keys (404)
from denied access (403). The default is virtual-hosted regional AWS S3.
For compatible storage specify a bare origin and optionally `--path-style`.

```sh
cn sync s3 push --profile work.yaml --region us-east-1 \
  --bucket my-backups --key profiles/work.cns
cn sync s3 status --profile work.yaml --region us-east-1 \
  --endpoint https://storage.example.org --path-style \
  --bucket my-backups --key profiles/work.cns
```

Use the **same target options** for `push`, `pull` and `status` on a given
profile. Both providers use WebPKI roots and support an additional private CA
with `--tls-ca-cert ca.der`. Redirects are not followed. S3 also accepts HTTP
on a literal loopback IP for local testing only. The server must issue strong
ETags and atomically enforce conditional PUT. A network I/O error is retried
once with the same write precondition.

## Data and conflicts

Only the encrypted bytes of the selected Clash YAML file (16 MiB maximum)
are uploaded. The provider can observe the object name, size and access times.
Sync credentials are never injected into YAML. Inline password, secret, token,
private-key and similar fields and URLs with credentials or queries are rejected.
Use a credential-free profile: comments and arbitrary strings are not a secret
store and are included verbatim. The profile's local `work.yaml.sync.json`
sidecar holds provider, path, enabled flag, credential reference, strong ETag
and local SHA-256. Never replicate the sidecar between devices. A disabled or
mismatched sidecar stops sync. To switch destinations, archive it first.

- Start by pushing from one device, then pull to a missing file on the other.
  Creation uses `If-None-Match: *`; updates use `If-Match` with the saved ETag.
- `status` reports `unchanged`, `local_changed`, `remote_changed` or `conflict`.
  Push local changes; pull remote changes. Pull authenticates and parses the
  snapshot before replacing the file atomically. An explicit pull can discard
  local-only edits; the previous file is saved as `work.yaml.bak`.
- Divergent edits (including two different files without a baseline) or a
  racing PUT preserve the local file and save `work.remote-<etag>.yaml` when
  the remote is available and valid. Unsafe tags use their SHA-256 instead.
  No deletion propagates. No automatic merge occurs. Push/pull exit nonzero
  on conflict. To resolve, set aside local edits, put the remote copy in the
  profile path and pull to establish the baseline. Merge your edits and push.
- Backups and conflict files are **plaintext**. Protect the local directory,
  serialize local edits and sync operations, and remove old copies securely.
  Storage versioning is recommended; ETags do not prevent server rollback.

The `cn-sync` `http` feature gates the transport and profile API. The standalone
`cn-ffi` store build does not depend on it.
