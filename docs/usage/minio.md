# Running against MinIO

`objgitd` keeps every repository, the SSH host key, and webhook settings in one
S3-compatible bucket. Tigris is the default, but the daemon can be pointed at
[MinIO](https://min.io/) or any other S3-compatible store with the `-s3-*`
flags. Leaving all of them empty keeps the previous behavior unchanged.

## Start MinIO

```sh
docker run -d --name objgit-minio \
  -p 9000:9000 -p 9001:9001 \
  -e MINIO_ROOT_USER=minioadmin \
  -e MINIO_ROOT_PASSWORD=minioadmin \
  minio/minio server /data --console-address ":9001"
```

`objgitd` never creates buckets, so create one first:

```sh
mc alias set local http://127.0.0.1:9000 minioadmin minioadmin
mc mb local/objgit
```

## Run objgitd

```sh
./objgitd \
  -bucket objgit \
  -http-bind :8080 \
  -allow-push \
  -s3-endpoint http://127.0.0.1:9000 \
  -s3-region us-east-1 \
  -s3-access-key-id minioadmin \
  -s3-secret-access-key minioadmin
```

Setting `-s3-endpoint` also turns on path-style addressing
(`endpoint/bucket/key`), which is what MinIO wants. Pass
`-s3-path-style=false` only if the server has virtual-host addressing
configured, as with `MINIO_DOMAIN`.

Boolean flags take their value with `=`: write `-s3-path-style=false`, not
`-s3-path-style false`. Go's flag package treats the space form as a bare
`-s3-path-style` (which means true) followed by a positional argument, and
stops parsing there — every flag after it is silently ignored, which surfaces
as an authentication error against the default endpoint. `objgitd` now refuses
such leftover arguments at startup.

Every flag has an environment fallback through `flagenv`: `S3_ENDPOINT`,
`S3_REGION`, `S3_PATH_STYLE`, `S3_ACCESS_KEY_ID`, and `S3_SECRET_ACCESS_KEY`.
Without `-s3-access-key-id`/`-s3-secret-access-key`, credentials still come
from `TIGRIS_STORAGE_ACCESS_KEY_ID`/`TIGRIS_STORAGE_SECRET_ACCESS_KEY` or the
standard AWS SDK chain.

Then push as usual:

```sh
git push http://127.0.0.1:8080/acme/demo.git main
```

## Other S3-compatible stores

The same flags work for Aliyun OSS, Cloudflare R2, and similar stores, with one
rule: `-s3-endpoint` is the **service** endpoint, never a bucket endpoint.

```sh
# Aliyun OSS (Beijing), path style against the regional endpoint.
./objgitd -bucket mys3git -http-bind :8080 \
  -s3-endpoint https://oss-cn-beijing.aliyuncs.com \
  -s3-region cn-beijing \
  -s3-access-key-id "$OSS_ACCESS_KEY_ID" \
  -s3-secret-access-key "$OSS_ACCESS_KEY_SECRET"
```

Do not pass `https://mys3git.oss-cn-beijing.aliyuncs.com`. The SDK adds the
bucket to every request by itself, so a bucket endpoint doubles it. OSS
tolerates the resulting GET and PUT — it stores them under keys with the
bucket name prepended — but answers `ListObjectsV2` with `404 NoSuchKey`.
Every push then looks successful and every clone fails with `object not
found`. `objgitd` refuses a bucket-scoped endpoint at startup and prints the
message above instead.

## Startup check

Before it listens, `objgitd` writes, reads back, lists, and deletes one small
object under `.objgit/probe/`, and then checks that a create-if-absent request
is refused. The listing step is the important one: virtual-host addressing
against a MinIO without `MINIO_DOMAIN`, or path style against a bucket
endpoint, still serves GET and PUT requests, but the listing does not describe
the bucket's real contents. The pack index then comes up empty and every clone
fails with `object not found` after pushes that looked fine. The check turns
that into a startup error that names the flags.

Disable it with `-s3-check-bucket=false` for a read-only bucket.

## Caveats

- Do not point a virtual-host mode (`-s3-path-style=false`) at MinIO unless
  `MINIO_DOMAIN` covers the bucket host; plain `127.0.0.1` has no wildcard
  DNS. This misconfiguration is the one the startup check catches.
- A repository pushed while the addressing was wrong was written under keys
  that miss the `org/name` segment, such as `app/...` instead of
  `demo/app/...`, so it is invisible to the fixed daemon. Either copy those
  objects under the right prefix (objgit never lists a prefix it did not
  write) or delete them and push the repository again.
- `-s3-region` must match the server's region (`MINIO_REGION`, `us-east-1` by
  default). SigV4 rejects a credential scope for the wrong region.
- Every request `objgitd` makes disables the SDK's default request framing
  (`RequestChecksumCalculation: when_required`), so bodies go out plain instead
  of as `Content-Encoding: aws-chunked` with a streaming trailer. Aliyun OSS
  refuses that framing with `NotImplemented: Aws MultiChunkedEncoding
  STREAMING-UNSIGNED-PAYLOAD-TRAILER is not supported`, which used to fail the
  first ref write of a push.
- Packed refs are written with conditional PUTs (`If-Match` and
  `If-None-Match: *`). MinIO honors them as of RELEASE.2025-09-07. Aliyun OSS
  does not: it answers `400 NotImplemented` for either header, so on OSS run
  with `-packed-refs=false`. Refs then land as one object per ref, without a
  compare-and-swap, which is safe for a single writer and loses concurrent
  push atomicity. Do not silence this with `-s3-check-bucket=false`; the
  startup check names the flag for you.
- Git LFS transfers are presigned against `-s3-endpoint`, so that address must
  be reachable by the git client, not just by the daemon. Set `-external-url`
  when the daemon sits behind a proxy or serves LFS over `ssh://`.

## Verify against MinIO

The live-bucket tests accept the same settings with an `OBJGIT_` prefix:

```sh
OBJGIT_TIGRIS_LIVE_BUCKET=objgit \
OBJGIT_S3_ENDPOINT=http://127.0.0.1:9000 \
OBJGIT_S3_REGION=us-east-1 \
OBJGIT_S3_ACCESS_KEY_ID=minioadmin \
OBJGIT_S3_SECRET_ACCESS_KEY=minioadmin \
go test ./internal/storage/tigris -run TestLiveBucket -count=1 -v
```

The tests default to path style whenever `OBJGIT_S3_ENDPOINT` is set; export
`OBJGIT_S3_PATH_STYLE=false` to opt out.

`TestLiveBucketConditionalWrites` is the gate: it fails loudly if the store
does not reject a stale `If-Match`, which is what the packed-refs
compare-and-swap depends on.
