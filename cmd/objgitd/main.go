package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/facebookgo/flagenv"
	"github.com/gliderlabs/ssh"
	"github.com/go-git/go-git/v6/storage"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/tigrisdata/objgit"
	"github.com/tigrisdata/objgit/internal"
	"github.com/tigrisdata/objgit/internal/auth"
	"github.com/tigrisdata/objgit/internal/basicauth"
	"github.com/tigrisdata/objgit/internal/httpauthz"
	"github.com/tigrisdata/objgit/internal/kube"
	"github.com/tigrisdata/objgit/internal/lfs"
	"github.com/tigrisdata/objgit/internal/metrics"
	"github.com/tigrisdata/objgit/internal/repofs"
	"github.com/tigrisdata/objgit/internal/s3fs"
	"github.com/tigrisdata/objgit/internal/storage/tigris"
	"github.com/tigrisdata/objgit/internal/wasmbin"
	tstorage "github.com/tigrisdata/storage-go"
	"golang.org/x/sync/errgroup"

	_ "github.com/joho/godotenv/autoload"
)

var (
	httpBind    = flag.String("http-bind", ":8080", "TCP address to listen on for the git smart-HTTP protocol; empty disables it")
	sshBind     = flag.String("ssh-bind", "", "TCP address to listen on for the git-over-SSH protocol; empty disables it")
	metricsBind = flag.String("metrics-bind", ":9090", "TCP address to serve the Prometheus /metrics endpoint; empty disables it")
	bucket      = flag.String("bucket", "", "bucket holding daemon system state and every repository (one bucket, key-prefixed per repo); it must already exist")
	allowPush   = flag.Bool("allow-push", false, "allow unauthenticated git-receive-pack (push) requests")
	slogLevel   = flag.String("slog-level", "INFO", "log level (DEBUG, INFO, WARN, ERROR)")

	authCredentials = flag.String("auth-credentials", "", "optional JSON file of bcrypt users and hashed personal access tokens, verified locally; leave it empty to let -auth-url verify HTTP Basic credentials instead. Setting either flag turns -allow-push off")
	authURL         = flag.String("auth-url", "", "HTTP endpoint that decides every authorization request; empty keeps the built-in permissive authorizer (read and admin for everyone, write only under -allow-push). Must be HTTPS, or HTTP to a loopback host")
	authMode        = flag.String("auth-mode", string(httpauthz.ModeRelay), "how a credential reaches -auth-url: relay forwards the client's own Authorization header (standard HTTP Basic or Bearer, so any Basic-protected service works), json sends it in a JSON body for a policy endpoint")
	authForward     = flag.String("auth-forward-headers", "", "comma-separated client headers the relay mode also sends to -auth-url, such as Cookie,X-Forwarded-For; empty forwards every header except hop-by-hop ones and objgit's own, and the value none forwards only the credential")
	authToken       = flag.String("auth-token", "", "token that authenticates objgitd to -auth-url; relay mode sends it as X-Objgit-Service-Token, json mode as a bearer credential. Prefer AUTH_TOKEN so it does not show up in the process list")
	authTimeout     = flag.Duration("auth-timeout", httpauthz.DefaultTimeout, "wall-clock limit for one -auth-url call; a call that times out or fails denies the request")

	s3Endpoint        = flag.String("s3-endpoint", "", "S3-compatible endpoint, such as http://127.0.0.1:9000 for MinIO; empty uses the storage-go default (Tigris at https://t3.storage.dev)")
	s3Region          = flag.String("s3-region", "", "region used for SigV4 signing; empty uses the storage-go default (auto), MinIO usually needs us-east-1 or its MINIO_REGION")
	s3PathStyle       = flag.Bool("s3-path-style", false, "address buckets as a path on the endpoint (endpoint/bucket) instead of a host (bucket.endpoint); defaults to on whenever -s3-endpoint is set, because MinIO and most local gateways need it, and explicit -s3-path-style=false opts back into virtual-host addressing")
	s3CheckBucket     = flag.Bool("s3-check-bucket", true, "at startup, write, read back, list, and delete a small object under .objgit/probe/ to prove the bucket works; disable it for a read-only bucket")
	s3AccessKeyID     = flag.String("s3-access-key-id", "", "S3 access key id; empty uses TIGRIS_STORAGE_ACCESS_KEY_ID or the standard AWS credential chain")
	s3SecretAccessKey = flag.String("s3-secret-access-key", "", "S3 secret access key; empty uses TIGRIS_STORAGE_SECRET_ACCESS_KEY or the standard AWS credential chain")

	allowHooks  = flag.Bool("allow-hooks", false, "run .objgit/hooks/receive-pack in a sandbox after a successful push")
	hookTimeout = flag.Duration("hook-timeout", 60*time.Second, "wall-clock limit for a single hook run")

	wasmPath     = flag.String("wasm-path", "/app/wasm/bin,/usr/libexec/objgit/bin", "comma-separated directories of WASI programs that hooks and the SSH sh command can run; each *.wasm file is a command named after the file, the first directory with a name wins, as in PATH, and a directory that does not exist is skipped")
	wasmCacheDir = flag.String("wasm-cache-dir", "", "directory that keeps compiled WASI programs from -wasm-path across restarts; empty keeps them in memory only, so each start compiles each program again on its first run")

	allowKubernetes = flag.Bool("allow-kubernetes", false, "enable the kube:apply and tekton:pipelinerun commands in hooks and the SSH sh command; they act with the pod's in-cluster ServiceAccount, so anybody who can push a hook gets its Kubernetes permissions. Needs -allow-hooks")

	packCacheDir   = flag.String("pack-cache-dir", "", "parent directory for the local pack cache; empty uses the OS temp directory")
	packCacheBytes = flag.Int64("pack-cache-bytes", 2<<30, "disk budget for the local pack cache, least-recently-used eviction; 0 disables caching")

	erofsSnapshots       = flag.Bool("erofs-snapshots", true, "build a zstd-compressed erofs image of the tree at each updated branch and tag tip after a push, and store it next to the repository; the push waits for the build")
	snapshotTimeout      = flag.Duration("snapshot-timeout", 2*time.Minute, "wall-clock limit for the erofs snapshots of one push")
	snapshotCacheBytes   = flag.Int64("snapshot-cache-bytes", 2<<30, "disk budget for the local erofs snapshot cache, least-recently-used eviction; 0 disables caching")
	snapshotCacheMaxIdle = flag.Duration("snapshot-cache-max-idle", time.Hour, "evict a cached erofs snapshot that nobody opened for this long; 0 disables the idle sweep")

	packCompression = flag.Bool("pack-compression", true, "store zstd-compressed payloads in newly written pack containers; reading compressed containers is always enabled, so this is safe to turn off for one release before a rollback")
	packedRefs      = flag.Bool("packed-refs", true, "write every ref into one packed-refs object under a compare-and-swap, instead of one object per ref; reading packed refs is always enabled, so this is safe to turn off for one release before a rollback")

	encoderConcurrency = flag.Int("encoder-concurrency", 4, "how many concurrent zstd EncodeAll calls the process-wide pack encoder serves; each state retains a match-history buffer, so this caps encoder heap that would otherwise scale with GOMAXPROCS. Set with the concurrent push cap in mind")

	maxConcurrentPushes = flag.Int("max-concurrent-pushes", 4, "pushes allowed to unpack a packfile at the same time; each one costs roughly 400 MiB of resident set for a large repository, so this is what bounds memory under concurrent pushes; 0 disables the limit")
	pushQueueTimeout    = flag.Duration("push-queue-timeout", 2*time.Minute, "how long a push waits for a slot before it fails")

	allowLFS      = flag.Bool("allow-lfs", false, "serve the Git LFS API; client transfers use presigned bucket URLs, and erofs snapshots can read verified LFS objects")
	allowLFSLocks = flag.Bool("allow-lfs-locks", true, "serve the Git LFS file locking API; without a user store every anonymous caller is the same owner, so locking is advisory only")
	externalURL   = flag.String("external-url", "", "public base URL of this server, such as https://git.example.com; required for Git LFS over ssh:// because git-lfs-authenticate has to name the HTTP API")
	lfsURLTTL     = flag.Duration("lfs-url-ttl", 15*time.Minute, "how long a presigned Git LFS transfer URL stays valid")
	lfsMaxSize    = flag.Int64("lfs-max-size", 5<<30, "largest Git LFS object accepted, in bytes; one presigned PUT caps at 5 GiB")
	lfsMaxBatch   = flag.Int("lfs-max-batch", 500, "most objects accepted in one Git LFS batch request")
)

// tigrisBase adapts *tigris.Storer to repofs.Base: Storer.Scoped returns the
// concrete *tigris.Storer (useful for chaining/tests), but the Base interface
// needs the abstract storage.Storer go-git works with.
type tigrisBase struct{ s *tigris.Storer }

func (b tigrisBase) Scoped(prefix string) storage.Storer { return b.s.Scoped(prefix) }

// authOptions is the configuration one daemon's authorization needs. It is a
// struct so tests can describe a deployment without touching the flag globals.
type authOptions struct {
	// credentialsFile holds bcrypt users and hashed personal access tokens.
	// Empty disables local Basic authentication.
	credentialsFile string
	// url is the remote decision endpoint. Empty disables it.
	url  string
	mode httpauthz.Mode
	// forwardHeaders restricts the relayed headers; nil keeps the default set.
	forwardHeaders []string
	token          string
	timeout        time.Duration
	// allowPush configures the built-in permissive authorizer, and only that.
	allowPush bool
}

// buildAuthorizer returns the one Authorizer every transport shares.
//
// No credentials file and no URL keeps the permissive default. Either one on
// its own is the whole authorizer. Both together become a Chain: a client
// whose Basic password or token the local file knows is decided locally, and
// an SSH key (or an unknown HTTP credential) falls through to the endpoint.
func buildAuthorizer(opts authOptions) (auth.Authorizer, error) {
	if opts.credentialsFile == "" && opts.url == "" {
		if opts.token != "" {
			slog.Warn("-auth-token is set but -auth-url is empty; the token is unused")
		}
		return auth.AllowAnonymous{AllowWrite: opts.allowPush}, nil
	}
	if opts.allowPush {
		slog.Warn("-allow-push is ignored while -auth-credentials or -auth-url is set; the authorizer decides every write")
	}

	var chain auth.Chain
	if opts.credentialsFile != "" {
		store, err := basicauth.Load(opts.credentialsFile)
		if err != nil {
			return nil, err
		}
		chain = append(chain, store)
		slog.Info("authorizing HTTP Basic credentials from a local file",
			"auth_credentials", opts.credentialsFile)
	}
	if opts.url != "" {
		if opts.token == "" {
			slog.Warn("-auth-url is set without -auth-token; the endpoint must accept unauthenticated callers")
		}
		c, err := httpauthz.New(opts.url, httpauthz.Options{
			Token:          opts.token,
			Timeout:        opts.timeout,
			Mode:           opts.mode,
			ForwardHeaders: opts.forwardHeaders,
		})
		if err != nil {
			return nil, err
		}
		chain = append(chain, c)
		slog.Info("authorizing through a remote HTTP endpoint",
			"auth_url", opts.url, "auth_mode", string(opts.mode), "auth_timeout", opts.timeout, "auth_token", opts.token != "")
	}
	if len(chain) == 1 {
		return chain[0], nil
	}
	return chain, nil
}

// splitHeaderList turns the comma-separated -auth-forward-headers value into
// the slice the authorizer takes. An empty value stays nil, which selects the
// default set.
func splitHeaderList(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make([]string, 0, 4)
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

func main() {
	flagenv.Parse()
	flag.Parse()

	logger, err := internal.InitSlog(*slogLevel)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error initializing logging stack:", err)
		os.Exit(1)
	}
	slog.SetDefault(logger)

	// Go's flag package stops at the first argument that is not a flag, and
	// a boolean flag only takes its value with "=". `-s3-path-style false`
	// therefore leaves "false" as that argument and silently ignores every
	// flag after it: the daemon then dials the default endpoint with the
	// ambient credentials and reports a misleading auth failure. Refuse the
	// leftovers instead.
	if err := checkStrayArgs(flag.Args()); err != nil {
		slog.Error("unexpected command-line arguments", "args", flag.Args(), "err", err)
		os.Exit(1)
	}

	if *bucket == "" {
		slog.Error("-bucket is required")
		os.Exit(1)
	}

	if (*s3AccessKeyID == "") != (*s3SecretAccessKey == "") {
		slog.Error("-s3-access-key-id and -s3-secret-access-key must be set together")
		os.Exit(1)
	}

	if err := checkS3Endpoint(*bucket, *s3Endpoint); err != nil {
		slog.Error("-s3-endpoint is not usable", "bucket", *bucket, "s3_endpoint", *s3Endpoint, "err", err)
		os.Exit(1)
	}

	if *httpBind == "" && *sshBind == "" {
		slog.Error("at least one of -http-bind or -ssh-bind must be set")
		os.Exit(1)
	}

	if *allowLFS {
		if *httpBind == "" {
			// Every LFS transfer is negotiated over HTTP, even for an ssh://
			// remote: git-lfs-authenticate exists only to name that endpoint.
			slog.Error("-allow-lfs needs -http-bind; the Git LFS API is HTTP even for ssh:// remotes")
			os.Exit(1)
		}
		if err := checkExternalURL(*externalURL); err != nil {
			slog.Error("-external-url is not usable", "err", err)
			os.Exit(1)
		}
		if *externalURL == "" && *sshBind != "" {
			slog.Error("-allow-lfs with -ssh-bind needs -external-url; git-lfs-authenticate has to name a public HTTP URL")
			os.Exit(1)
		}
	}

	if *allowKubernetes && !*allowHooks {
		slog.Error("-allow-kubernetes needs -allow-hooks; the Kubernetes commands only run in hooks and the SSH sh command")
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Route s3fs S3 round-trips into Prometheus before any filesystem use.
	s3fs.SetMetricsObserver(metrics.ObserveS3)

	// Cap the process-wide pack encoder's concurrency before the first encode.
	// Left at its GOMAXPROCS default, each internal state retains a
	// match-history buffer and the retained floor scales with core count.
	tigris.SetEncoderConcurrency(*encoderConcurrency)

	rawClient, err := tstorage.New(ctx, s3Options()...)
	if err != nil {
		slog.Error("can't create storage client", "s3_endpoint", *s3Endpoint, "err", err)
		os.Exit(1)
	}
	// Harden the client's HTTP path so stale keep-alive connections to the
	// bucket fail fast and retry on a fresh connection instead of hanging the
	// request forever, and so the SDK sends plain bodies instead of
	// aws-chunked ones (see internal/s3fs/resilient.go). Every request path
	// uses this wrapper: sysFS, the LFS store, and the repository storer. A
	// store that refuses the chunked framing — Aliyun OSS answers
	// "NotImplemented: ... STREAMING-UNSIGNED-PAYLOAD-TRAILER" — otherwise
	// fails at the first ref write. rawClient survives only for the presigner,
	// which makes no network call.
	client := s3fs.Harden(rawClient)

	// Prove the bucket works before any listener starts. A store that reads
	// and writes but returns an empty listing passes every other check and
	// then fails every clone, because the pack index is a listing; see
	// s3fs.CheckBucket.
	checkCtx, cancelCheck := context.WithTimeout(ctx, bucketCheckTimeout)
	var checkErr error
	if *s3CheckBucket {
		checkErr = s3fs.CheckBucket(checkCtx, client, *bucket, *packedRefs)
	}
	cancelCheck()
	if checkErr != nil {
		attrs := []any{
			"bucket", *bucket,
			"s3_endpoint", *s3Endpoint,
			"s3_region", *s3Region,
			"s3_path_style", s3PathStyleEnabled(),
			"err", checkErr,
		}
		switch {
		case s3fs.IsAuthFailure(checkErr):
			slog.Error("bucket rejected the credentials; the access key is unknown or its secret does not match, and the endpoint answered 403. If the -s3-* flags all read empty above, a bare boolean flag swallowed them: write -s3-path-style=false, not \"-s3-path-style false\"", attrs...)
		case errors.Is(checkErr, s3fs.ErrConditionalUnsupported):
			slog.Error("bucket accepted the probe object but refused the conditional write; this store cannot back packed refs, so run with -packed-refs=false (refs then land as one object each, without a compare-and-swap)", attrs...)
		case errors.Is(checkErr, s3fs.ErrListMismatch):
			slog.Error("bucket listing disagrees with object reads; for MinIO check -s3-path-style and -s3-region, and that the bucket exists", attrs...)
		case *packedRefs:
			slog.Error("bucket startup check failed; check -s3-endpoint, -s3-region, -s3-path-style, and credentials, or run -packed-refs=false if the store cannot enforce conditional writes", attrs...)
		default:
			slog.Error("bucket startup check failed; check -s3-endpoint, -s3-region, -s3-path-style, and credentials", attrs...)
		}
		os.Exit(1)
	}

	fsys, err := s3fs.NewS3FS(client, *bucket)
	if err != nil {
		slog.Error("can't create s3fs", "bucket", *bucket, "err", err)
		os.Exit(1)
	}

	// One pack cache for the whole process, shared by every repository's Storer
	// (its keys are content hashes, so sharing is deduplication). Without it,
	// each request that bulk-fetches a pack throws the copy away when it ends.
	storerOpts := []tigris.Option{
		tigris.WithObserver(metrics.ObserveS3),
		tigris.WithPayloadObserver(metrics.ObservePackPayload),
		tigris.WithRefCASObserver(metrics.ObserveRefCASRetry),
		tigris.WithPackCompression(*packCompression),
		tigris.WithPackedRefs(*packedRefs),
	}
	var packCache *tigris.PackCache
	if *packCacheBytes > 0 {
		packCache, err = tigris.NewPackCache(*packCacheDir, *packCacheBytes)
		if err != nil {
			slog.Error("can't create pack cache", "pack_cache_dir", *packCacheDir, "err", err)
			os.Exit(1)
		}
		storerOpts = append(storerOpts, tigris.WithPackCache(packCache))
	}

	// The snapshot cache sits next to the pack cache, under the same parent,
	// with its own budget. snapshot.Open downloads whole images into it.
	var snapCache *tigris.PackCache
	if *snapshotCacheBytes > 0 {
		snapCache, err = tigris.NewSnapshotCache(*packCacheDir, *snapshotCacheBytes, metrics.ObserveSnapshotCache)
		if err != nil {
			slog.Error("can't create snapshot cache", "pack_cache_dir", *packCacheDir, "err", err)
			os.Exit(1)
		}
		storerOpts = append(storerOpts, tigris.WithSnapshotCache(snapCache))
	}

	// Every repository lives in the same bucket as daemon system state, keyed
	// by an "orgID/name" prefix (repofs.BucketResolver via tigrisBase.Scoped).
	base, err := tigris.New(ctx, *bucket, append(storerOpts, tigris.WithS3Client(client))...)
	if err != nil {
		slog.Error("can't create tigris storer", "bucket", *bucket, "err", err)
		os.Exit(1)
	}

	// Authorization is one seam for every transport, so choosing the
	// implementation here covers smart HTTP, SSH, LFS, the branch API, and the
	// webhook settings commands at once. A remote authorizer replaces
	// -allow-push rather than combining with it.
	mode, err := httpauthz.ParseMode(*authMode)
	if err != nil {
		slog.Error("can't parse -auth-mode", "auth_mode", *authMode, "err", err)
		os.Exit(1)
	}
	authorizer, err := buildAuthorizer(authOptions{
		credentialsFile: *authCredentials,
		url:             *authURL,
		mode:            mode,
		forwardHeaders:  splitHeaderList(*authForward),
		token:           *authToken,
		timeout:         *authTimeout,
		allowPush:       *allowPush,
	})
	if err != nil {
		slog.Error("can't build the authorizer", "auth_url", *authURL, "err", err)
		os.Exit(1)
	}

	d := &daemon{
		sysFS:       fsys,
		resolver:    repofs.BucketResolver{Base: tigrisBase{s: base}},
		authz:       authorizer,
		allowHooks:  *allowHooks,
		hookTimeout: *hookTimeout,
		pushes:      newPushLimiter(*maxConcurrentPushes, *pushQueueTimeout),

		snapshots:       *erofsSnapshots,
		snapshotTimeout: *snapshotTimeout,
		snapshotTmpDir:  *packCacheDir,
	}

	if *allowKubernetes {
		kc, err := kube.InCluster()
		if err != nil {
			slog.Error("-allow-kubernetes needs an in-cluster ServiceAccount", "err", err)
			os.Exit(1)
		}
		d.kube = kc
	}

	if *allowHooks {
		// Load only lists the directories. Each program is read and compiled
		// on its first run, which for kustomize takes seconds without a cache.
		bins, err := wasmbin.Load(ctx, strings.Split(*wasmPath, ","), *wasmCacheDir)
		if err != nil {
			slog.Error("can't load WASI programs", "wasm_path", *wasmPath, "err", err)
			os.Exit(1)
		}
		defer bins.Close(context.Background())
		if len(bins.Names()) == 0 {
			slog.Warn("no WASI programs found; hooks cannot run kustomize", "wasm_path", *wasmPath)
		}
		d.bins = bins
	}

	if *allowLFS {
		// The store talks to the bucket, so it gets the hardened client like
		// every other request path. rawClient survives only for the presigner:
		// s3.NewPresignClient needs the concrete *s3.Client, and hardening buys
		// nothing there because presigning makes no network call.
		d.lfs = &lfsService{
			store: lfs.NewStore(client,
				lfs.NewPresigner(rawClient.Client, *bucket), *bucket),
			ttl:         lfsURLTTLFunc(rawClient, *lfsURLTTL),
			maxSize:     *lfsMaxSize,
			maxBatch:    *lfsMaxBatch,
			externalURL: strings.TrimSuffix(*externalURL, "/"),
			allowLocks:  *allowLFSLocks,
		}
	}

	slog.Info("objgitd listening",
		"version", objgit.Version,
		"http_bind", *httpBind,
		"ssh_bind", *sshBind,
		"metrics_bind", *metricsBind,
		"bucket", *bucket,
		"s3_endpoint", *s3Endpoint,
		"s3_region", *s3Region,
		"s3_path_style", s3PathStyleEnabled(),
		"allow_push", *allowPush,
		"auth_credentials", *authCredentials,
		"auth_url", *authURL,
		"auth_mode", *authMode,
		"auth_forward_headers", *authForward,
		"allow_hooks", *allowHooks,
		"allow_kubernetes", *allowKubernetes,
		"wasm_commands", d.bins.Names(),
		"allow_lfs", *allowLFS,
		"external_url", *externalURL,
		"pack_cache_bytes", *packCacheBytes,
		"erofs_snapshots", *erofsSnapshots,
		"snapshot_cache_bytes", *snapshotCacheBytes,
		"max_concurrent_pushes", *maxConcurrentPushes,
		"push_queue_timeout", *pushQueueTimeout,
	)

	g, gCtx := errgroup.WithContext(ctx)

	// The budget alone only evicts when a new image arrives. This sweep also
	// cycles out images that nobody opened for a while.
	if snapCache != nil && *snapshotCacheMaxIdle > 0 {
		g.Go(func() error {
			tick := time.NewTicker(*snapshotCacheMaxIdle / 4)
			defer tick.Stop()
			for {
				select {
				case <-gCtx.Done():
					return nil
				case <-tick.C:
					if n := snapCache.EvictIdle(*snapshotCacheMaxIdle); n > 0 {
						slog.Debug("evicted idle snapshots", "count", n)
					}
				}
			}
		})
	}

	if *metricsBind != "" {
		ln, err := net.Listen("tcp", *metricsBind)
		if err != nil {
			slog.Error("can't listen", "metrics_bind", *metricsBind, "err", err)
			os.Exit(1)
		}
		runtime.SetBlockProfileRate(100)
		srv := &http.Server{Handler: newMetricsMux()}
		g.Go(func() error {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
		g.Go(func() error {
			<-gCtx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(shutdownCtx)
		})
	}

	if *httpBind != "" {
		ln, err := net.Listen("tcp", *httpBind)
		if err != nil {
			slog.Error("can't listen", "http_bind", *httpBind, "err", err)
			os.Exit(1)
		}
		srv := &http.Server{Handler: d.httpHandler()}
		g.Go(func() error {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		})
		g.Go(func() error {
			<-gCtx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(shutdownCtx)
		})
	}

	if *sshBind != "" {
		srv, err := newSSHServer(d, *sshBind)
		if err != nil {
			slog.Error("can't create ssh server", "ssh_bind", *sshBind, "err", err)
			os.Exit(1)
		}
		g.Go(func() error {
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, ssh.ErrServerClosed) {
				return err
			}
			return nil
		})
		g.Go(func() error {
			<-gCtx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			return srv.Shutdown(shutdownCtx)
		})
	}

	err = g.Wait()

	// Explicit, not deferred: the exit below skips defers. Descriptors already
	// handed out keep working, so this is safe even mid-request.
	if cerr := packCache.Cleanup(); cerr != nil {
		slog.Warn("can't remove the pack cache directory", "err", cerr)
	}
	if cerr := snapCache.Cleanup(); cerr != nil {
		slog.Warn("can't remove the snapshot cache directory", "err", cerr)
	}

	if err != nil {
		slog.Error("server stopped", "err", err)
		os.Exit(1)
	}
}

// bucketCheckTimeout bounds the startup probe so a black-holed endpoint fails
// startup in seconds instead of hanging before any listener is up.
const bucketCheckTimeout = 20 * time.Second

// s3Options maps the -s3-* flags onto storage-go options. Every empty flag
// keeps the storage-go default, which points at Tigris, so a run that sets
// none of them behaves exactly as before. Setting -s3-endpoint targets
// another S3-compatible store and turns on path-style addressing, which is
// what MinIO and most local gateways require.
func s3Options() []tstorage.Option {
	var opts []tstorage.Option
	if *s3Endpoint != "" {
		opts = append(opts, tstorage.WithEndpoint(*s3Endpoint))
	}
	if *s3Region != "" {
		opts = append(opts, tstorage.WithRegion(*s3Region))
	}
	if s3PathStyleEnabled() {
		opts = append(opts, tstorage.WithPathStyle(true))
	}
	if *s3AccessKeyID != "" || *s3SecretAccessKey != "" {
		opts = append(opts, tstorage.WithAccessKeypair(*s3AccessKeyID, *s3SecretAccessKey))
	}
	return opts
}

// checkStrayArgs rejects positional arguments left on the command line. The
// daemon takes none, so anything here means flag parsing stopped early, and
// the most common cause is a boolean flag written with a space.
func checkStrayArgs(args []string) error {
	if len(args) == 0 {
		return nil
	}
	return fmt.Errorf("flag parsing stopped at %q; a boolean flag takes its value with \"=\" (-s3-path-style=false), and every argument after a non-flag is ignored", args[0])
}

// checkS3Endpoint rejects an endpoint that is scoped to the bucket itself.
//
// The AWS SDK always puts the bucket in the request: in the host for
// virtual-host addressing, in the path for path-style. Pointing it at a
// bucket-scoped endpoint therefore doubles the bucket, and stores disagree
// about what that means. Aliyun OSS, for one, accepts the GET and PUT that
// result — under an unexpected key with the bucket name prepended — and then
// answers ListObjectsV2 with 404 NoSuchKey. The daemon then looks healthy
// while every clone says "object not found", which is exactly the failure the
// startup check exists to catch. Refusing the shape here names the fix while
// the operator is still looking at the flags.
//
// A host equal to the bucket with no dots is left alone: that is an ordinary
// Compose or Kubernetes service name, not a bucket endpoint.
func checkS3Endpoint(bucket, endpoint string) error {
	if endpoint == "" {
		return nil
	}
	u, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("parsing %q: %w", endpoint, err)
	}
	if u.Host == "" {
		return fmt.Errorf("%q names no host", endpoint)
	}
	host := u.Hostname()
	if !strings.ContainsRune(host, '.') {
		return nil
	}
	if host == bucket || strings.HasPrefix(host, bucket+".") {
		return fmt.Errorf("%q looks like a bucket endpoint (the host starts with the bucket name); pass the service endpoint instead, such as https://oss-cn-beijing.aliyuncs.com for Aliyun OSS or https://s3.<region>.amazonaws.com for S3, and keep -bucket %s", endpoint, bucket)
	}
	return nil
}

// s3PathStyleEnabled reports whether requests should carry the bucket in the
// path.
//
// A custom endpoint defaults to path style: 127.0.0.1 has no wildcard DNS, and
// MinIO only answers virtual-host requests when MINIO_DOMAIN is configured.
// Virtual-host addressing against an unconfigured MinIO is not a loud failure —
// object reads and writes still work, while ListObjectsV2 is answered as a
// ListBuckets and returns nothing, so every clone dies with "object not found"
// and every push looks successful. Defaulting the common local case to what
// works, and checking the bucket at startup, keeps that from being a silent
// trap. -s3-path-style=false opts back in explicitly.
func s3PathStyleEnabled() bool {
	explicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "s3-path-style" {
			explicit = true
		}
	})
	return pathStyleFor(*s3Endpoint, *s3PathStyle, explicit)
}

// pathStyleFor is s3PathStyleEnabled's decision, split out so tests can state
// the three inputs directly. endpoint is the -s3-endpoint value, pathStyle the
// flag's value, and explicit whether the flag was given at all.
func pathStyleFor(endpoint string, pathStyle, explicit bool) bool {
	if pathStyle {
		return true
	}
	if endpoint == "" {
		return false
	}
	return !explicit
}

// newMetricsMux builds the metrics listener's handler: the Prometheus scrape
// endpoint, pprof, and /healthz for probes and load balancers.
func newMetricsMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("GET /healthz", handleHealthz)
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	return mux
}

// handleHealthz answers 200 while the process is serving. The daemon has no
// deeper signal to report. A dead transport listener fails the errgroup and
// exits the process, and the probe turns that exit into a restart. The
// handler reads no bucket state, so a Tigris outage does not fail the probes
// of every pod at the same time.
func handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "ok")
}

// checkExternalURL rejects an -external-url that cannot be used to build an
// absolute LFS endpoint. An empty value is allowed: the HTTP side then derives
// the base from the request, and only SSH needs the flag.
func checkExternalURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("parsing %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%q needs an http or https scheme", raw)
	}
	if u.Host == "" {
		return fmt.Errorf("%q names no host", raw)
	}
	return nil
}

// lfsURLTTLFunc builds the per-request presigned-URL lifetime.
//
// The answer is computed per request and never frozen at startup. A temporary
// credential is refreshed by the SDK while the process runs, so a daemon that
// happened to start two minutes before an expiry would otherwise clamp every
// URL it ever signs to the floor below, long after the credential behind it was
// replaced. Retrieve reads the SDK's credential cache and only reaches the
// provider when the credential has actually expired, so this is cheap enough to
// run on every LFS request.
//
// The returned function logs a clamp when it starts and when it stops, and not
// on every request: git-lfs asks for a batch on every fetch and every push.
func lfsURLTTLFunc(client *tstorage.Client, want time.Duration) func(context.Context) time.Duration {
	var clamped, unreadable atomic.Bool
	return func(ctx context.Context) time.Duration {
		got, err := lfsTTL(ctx, client, want)
		switch {
		case err != nil && !unreadable.Swap(true):
			slog.Warn("cannot inspect credentials for lfs url lifetime; using the configured value",
				"lfs_url_ttl", want, "err", err)
		case err == nil:
			unreadable.Store(false)
		}
		switch {
		case got < want && !clamped.Swap(true):
			slog.Warn("credentials expire before the configured lfs url lifetime; clamping",
				"lfs_url_ttl", want, "clamped_to", got)
		case got >= want && clamped.Swap(false):
			slog.Info("credentials now outlive the configured lfs url lifetime",
				"lfs_url_ttl", want)
		}
		return got
	}
}

// lfsTTL clamps the presigned-URL lifetime to what the credentials can outlive.
//
// A presigned URL carries the session token of the credential that signed it,
// so a temporary credential (SSO, IMDS, assume-role) invalidates every URL it
// signed the moment it expires, whatever -lfs-url-ttl says. Static Tigris
// keypairs do not expire and keep the configured value.
//
// An error is reported rather than logged, because the caller runs this on every
// request and decides what is worth saying twice.
func lfsTTL(ctx context.Context, client *tstorage.Client, want time.Duration) (time.Duration, error) {
	creds, err := client.Options().Credentials.Retrieve(ctx)
	if err != nil {
		return want, err
	}
	if !creds.CanExpire {
		return want, nil
	}

	// Leave a margin so a URL minted just before the clamp still outlives the
	// round trip that uses it.
	const margin = time.Minute
	// A floor keeps a short-lived credential from producing a zero or negative
	// expiry, which would sign URLs that are dead on arrival. Credentials this
	// close to expiry are refreshed by the SDK well before the floor runs out.
	const floor = time.Minute

	left := time.Until(creds.Expires) - margin
	if left >= want {
		return want, nil
	}
	if left < floor {
		left = floor
	}
	return left, nil
}
