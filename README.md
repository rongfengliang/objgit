# objgit

![GitHub Issues or Pull Requests by label](https://img.shields.io/github/issues/tigrisdata/objgit)
![GitHub go.mod Go version](https://img.shields.io/github/go-mod/go-version/tigrisdata/objgit)
![language count](https://img.shields.io/github/languages/count/tigrisdata/objgit)
![repo size](https://img.shields.io/github/repo-size/tigrisdata/objgit)

A git server backed by [Tigris](https://www.tigrisdata.com/). This handles Git repository and LFS storage. The vision is that objgit is the backbone of a git server that handles storage in the cloud so your repos don't have to live on your own disks.

Notable features:

- ssh, http, and git protocol support.
- [post-receive hooks](./docs/usage/hooks.md) powered by userspace sandboxed shells and [Kefka](https://xeiaso.net/blog/2026/dancing-mad-sandboxing/).
- SSH sandbox access to the environment hooks run in.
- [Kustomize, Kubernetes, and Tekton commands](./docs/usage/kubernetes-hooks.md) in hooks, so a push can start a PipelineRun.
- [Git LFS](./docs/usage/lfs.md) with presigned transfers, so large files move straight between the client and Tigris instead of through the daemon. LFS object bytes are deduplicated across every repository in the bucket.
- EROFS snapshots per tree (including LFS pointer resolution).
- basic prometheus metrics.
- [optional authorization](./docs/usage/authz.md): clients use standard HTTP Basic or a GitHub-style token, and objgitd forwards the credential to your own HTTP service (or checks a local file of bcrypt users and hashed tokens); without either the daemon stays fully permissive.
- [webhooks](./docs/usage/webhooks.md) on a per-repository basis.

## Roadmap

- Integration with Tekton or other services for CI pipelines.
- Some kind of scraper-resistant web UI using [the Xe Design System](https://design.within.website).
- Deployment to Kubernetes (via Helm).
- HTTPS support with TLS termination.
- A robust authentication scheme for agents and users.
- MCP support.
- Integration with Jev / other decision engines in the hook environment.

## Deployment to production

There is a kustomize deployment in [`manifest/`](./manifest/). See
[docs/usage/kubernetes.md](./docs/usage/kubernetes.md) for configuration and
caveats.

For local development without Tigris, see
[docs/usage/minio.md](./docs/usage/minio.md), which points the daemon at
MinIO with the `-s3-*` flags.

### systemd

A systemd unit is available at
[`deploy/systemd/objgitd.service`](./deploy/systemd/objgitd.service). Install
the binary, create a dedicated account, then install and configure the unit:

```sh
sudo install -Dm0755 objgitd /usr/local/bin/objgitd
sudo groupadd --system objgitd
sudo useradd --system --gid objgitd --home-dir /nonexistent \
  --shell /usr/sbin/nologin objgitd
sudo install -Dm0644 deploy/systemd/objgitd.service \
  /etc/systemd/system/objgitd.service
sudo install -Dm0600 deploy/systemd/objgitd.env.example \
  /etc/objgitd/objgitd.env
```

Set `BUCKET` and any optional overrides in `/etc/objgitd/objgitd.env`. The unit
passes those values to objgitd as command-line arguments. Add additional
environment variables and matching `-flag=${VARIABLE}` entries to `ExecStart`
when more daemon options are needed, then start the service:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now objgitd
sudo systemctl status objgitd
```
