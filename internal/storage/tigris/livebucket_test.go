package tigris

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/go-git/go-git/v6/plumbing"
	formatcfg "github.com/go-git/go-git/v6/plumbing/format/config"
	"github.com/go-git/go-git/v6/plumbing/storer"
	tstorage "github.com/tigrisdata/storage-go"
)

// liveStorer builds the Storer the live-bucket tests run against.
//
// By default it keeps the storage-go defaults, which point at Tigris. The
// OBJGIT_S3_* variables mirror objgitd's -s3-* flags and let the tests run
// against any S3-compatible store, such as MinIO:
//
//	OBJGIT_S3_ENDPOINT=http://127.0.0.1:9000
//	OBJGIT_S3_REGION=us-east-1
//	OBJGIT_S3_PATH_STYLE=true
//	OBJGIT_S3_ACCESS_KEY_ID=minioadmin
//	OBJGIT_S3_SECRET_ACCESS_KEY=minioadmin
//
// The prefix keeps a shell that exports S3_* for other tools from redirecting
// the tests by accident.
func liveStorer(t *testing.T, bucket string) *Storer {
	t.Helper()

	var opts []tstorage.Option
	if v := os.Getenv("OBJGIT_S3_ENDPOINT"); v != "" {
		opts = append(opts, tstorage.WithEndpoint(v))
	}
	if v := os.Getenv("OBJGIT_S3_REGION"); v != "" {
		opts = append(opts, tstorage.WithRegion(v))
	}
	// A custom endpoint defaults to path style, matching objgitd's -s3-*
	// handling: MinIO only answers virtual-host requests when MINIO_DOMAIN is
	// set, and without it object reads work while listings come back empty.
	pathStyle := os.Getenv("OBJGIT_S3_ENDPOINT") != ""
	if v := os.Getenv("OBJGIT_S3_PATH_STYLE"); v != "" {
		enabled, err := strconv.ParseBool(v)
		if err != nil {
			t.Fatalf("OBJGIT_S3_PATH_STYLE: %v", err)
		}
		pathStyle = enabled
	}
	if pathStyle {
		opts = append(opts, tstorage.WithPathStyle(true))
	}
	key, secret := os.Getenv("OBJGIT_S3_ACCESS_KEY_ID"), os.Getenv("OBJGIT_S3_SECRET_ACCESS_KEY")
	switch {
	case key == "" && secret == "":
		// Fall through to TIGRIS_STORAGE_* and the standard AWS chain.
	case key == "" || secret == "":
		t.Fatal("OBJGIT_S3_ACCESS_KEY_ID and OBJGIT_S3_SECRET_ACCESS_KEY must be set together")
	default:
		opts = append(opts, tstorage.WithAccessKeypair(key, secret))
	}

	client, err := tstorage.New(context.Background(), opts...)
	if err != nil {
		t.Fatalf("live client: %v", err)
	}
	s, err := New(context.Background(), bucket,
		WithS3Client(client),
		WithObserver(func(op string, dur time.Duration, oerr error) {
			t.Logf("s3 %-14s dur=%-12s err=%v", op, dur, oerr)
		}))
	if err != nil {
		t.Fatalf("live construct: %v", err)
	}
	return s
}

// TestLiveBucketRoundTrip runs only when OBJGIT_TIGRIS_LIVE_BUCKET points at
// a writable bucket. Without it (CI, laptop runs) the test skips. It pins the
// spec's build-order item 2: confirm which error REAL Tigris emits for a
// missing key, and exercise the full write→read→iterate cycle over the wire.
func TestLiveBucketRoundTrip(t *testing.T) {
	bucket := os.Getenv("OBJGIT_TIGRIS_LIVE_BUCKET")
	if bucket == "" {
		t.Skip("OBJGIT_TIGRIS_LIVE_BUCKET not set; skipping live-bucket verification")
	}

	ctx := context.Background()
	s := liveStorer(t, bucket)

	// Valid-format digest no sane bucket contains; probes Head-miss mapping.
	ghostHex := strings.Repeat("f", 40)
	ghost, ok := plumbing.FromHex(ghostHex)
	if !ok || ghost.String() != ghostHex {
		t.Fatalf("fixture broken: %#v", ghost)
	}
	err := s.HasEncodedObject(ghost)
	if !errors.Is(err, plumbing.ErrObjectNotFound) {
		t.Fatalf("real Tigris absence surfaced as %v — wire actual codes into isNotFound()", err)
	}
	t.Logf("live Head-miss mapped correctly (observed above)")

	// One genuine object lifecycle.
	const body = "live bucket body"
	obj := plumbing.NewMemoryObject(plumbing.FromObjectFormat(formatcfg.DefaultObjectFormat))
	obj.SetType(plumbing.BlobObject)
	obj.SetSize(int64(len(body)))
	if _, werr := obj.Write([]byte(body)); werr != nil {
		t.Fatalf("buffer: %v", werr)
	}

	stored, serr := s.SetEncodedObject(obj)
	if serr != nil {
		t.Fatalf("set: %v", serr)
	}
	if ferr := s.up.flush(); ferr != nil {
		t.Fatalf("flush: %v", ferr)
	}
	t.Cleanup(func() {
		_, _ = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: sp(keyOf(stored))})
	})

	if herr := s.HasEncodedObject(stored); herr != nil {
		t.Fatalf("has: %v", herr)
	}

	got, gerr := s.EncodedObject(plumbing.BlobObject, stored)
	if gerr != nil {
		t.Fatalf("get: %v", gerr)
	}
	rd, rdrErr := got.Reader()
	if rdrErr != nil {
		t.Fatalf("reader: %v", rdrErr)
	}
	back, rerr := io.ReadAll(rd)
	rd.Close()
	if rerr != nil {
		t.Fatalf("body read: %v", rerr)
	}
	if string(back) != body {
		t.Fatalf("bytes survived the round trip changed: %q", back)
	}

	sz, szerr := s.EncodedObjectSize(stored)
	if szerr != nil || sz != int64(len(body)) {
		t.Fatalf("size: %d err=%v", sz, szerr)
	}

	it, ierr := s.IterEncodedObjects(plumbing.BlobObject)
	if ierr != nil {
		t.Fatalf("iter: %v", ierr)
	}
	defer it.Close()
	found := false
	if ferr := it.ForEach(func(o plumbing.EncodedObject) error {
		if o.Hash().String() == stored.String() {
			found = true
			return storer.ErrStop
		}
		return nil
	}); ferr != nil {
		t.Fatalf("iterate: %v", ferr)
	}
	if !found {
		t.Error("just-written object missing from live iteration")
	}
}

// TestLiveBucketPackRoundTrip pins the two real-Tigris behaviors the fake S3
// client can only approximate for the bin/cue pack path: that a single-range
// GetObject returns exactly the requested slice (the sub-threshold read
// tier), and that a whole-object GetObject of the same .bin returns bytes
// whose sha256 matches the pack id (the bulk-download tier's integrity
// check). Skips unless OBJGIT_TIGRIS_LIVE_BUCKET points at a writable bucket.
func TestLiveBucketPackRoundTrip(t *testing.T) {
	bucket := os.Getenv("OBJGIT_TIGRIS_LIVE_BUCKET")
	if bucket == "" {
		t.Skip("OBJGIT_TIGRIS_LIVE_BUCKET not set; skipping live-bucket verification")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	// A distinct prefix per run keeps this test's packs out of the way of the
	// bucket's real contents, and makes cleanup a single listing.
	prefix := "objgit-live-pack-test-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	base := liveStorer(t, bucket)
	s := base.Scoped(prefix)

	// Enough objects to exercise every read tier on one pack.
	fx := buildPackFixture(t, 40, false)
	writePack(t, s, fx)
	if ferr := s.up.flush(); ferr != nil {
		t.Fatalf("flush: %v", ferr)
	}

	t.Cleanup(func() {
		keys, lerr := s.listKeys(s.prefix)
		if lerr != nil {
			t.Logf("cleanup listing failed, leaving %s behind: %v", prefix, lerr)
			return
		}
		for _, k := range keys {
			if derr := s.removeSimple(k); derr != nil {
				t.Logf("cleanup of %s failed: %v", k, derr)
			}
		}
	})

	// Fresh Storer: cold cue-index build, then reads straight off the wire.
	reader := base.Scoped(prefix)

	blobs := blobHashes(fx)
	if len(blobs) < 4 {
		t.Fatalf("fixture produced only %d blobs, need at least 4", len(blobs))
	}

	// The first packed read is a ranged GET, and it also starts the whole
	// container's download in the background.
	obj, gerr := reader.EncodedObject(plumbing.AnyObject, blobs[0])
	if gerr != nil {
		t.Fatalf("ranged read of %s: %v", blobs[0], gerr)
	}
	assertLiveBlob(t, obj, fx.byHash[blobs[0]])

	e, ok, lerr := reader.packLookup(blobs[0])
	if lerr != nil || !ok {
		t.Fatalf("pack lookup of %s: ok=%v err=%v", blobs[0], ok, lerr)
	}

	// Reads keep flowing while that download runs — some over ranged GETs, some
	// out of the part of the container already on disk. Which one a given read
	// takes is a race with the network, and correctness is the same either way.
	for _, h := range blobs[1:] {
		obj, gerr := reader.EncodedObject(plumbing.AnyObject, h)
		if gerr != nil {
			t.Fatalf("read of %s during the download: %v", h, gerr)
		}
		assertLiveBlob(t, obj, fx.byHash[h])
	}

	// The download verifies the container's sha256 against the pack id — a real
	// end-to-end integrity check — and every read after it comes off the local
	// copy.
	waitPackFetch(t, reader, e.id)
	for _, h := range blobs[:3] {
		obj, gerr := reader.EncodedObject(plumbing.AnyObject, h)
		if gerr != nil {
			t.Fatalf("read of %s after the download landed: %v", h, gerr)
		}
		assertLiveBlob(t, obj, fx.byHash[h])
	}
}

func assertLiveBlob(t *testing.T, obj plumbing.EncodedObject, want fixtureObj) {
	t.Helper()
	if obj.Type() != want.typ {
		t.Errorf("type = %v, want %v", obj.Type(), want.typ)
	}
	if obj.Size() != want.size {
		t.Errorf("size = %d, want %d", obj.Size(), want.size)
	}
	if want.blob == nil {
		return
	}
	rd, err := obj.Reader()
	if err != nil {
		t.Fatalf("reader: %v", err)
	}
	defer rd.Close()
	got, err := io.ReadAll(rd)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(got, want.blob) {
		t.Errorf("body mismatch:\ngot:  %q\nwant: %q", got, want.blob)
	}
}

// TestLiveBucketConditionalWrites is the gate on the packed-refs design (see
// docs/superpowers/specs/2026-08-28-packed-refs-cas-design.md). Every other
// part of that design assumes real Tigris rejects a failed precondition with
// an error whose code is "PreconditionFailed". Nothing else in this repository
// sends a conditional header, so this is the only place that claim is checked.
//
// CAUTION: conditional operations evaluate against the latest state only on
// Single-region and Multi-region buckets. A Global or Dual-region bucket reads
// eventually, and this test can pass there while production races.
// See https://www.tigrisdata.com/docs/concepts/consistency/
func TestLiveBucketConditionalWrites(t *testing.T) {
	bucket := os.Getenv("OBJGIT_TIGRIS_LIVE_BUCKET")
	if bucket == "" {
		t.Skip("OBJGIT_TIGRIS_LIVE_BUCKET not set; skipping conditional-write verification")
	}

	ctx := context.Background()
	s := liveStorer(t, bucket)

	key := "conditional-write-probe-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	t.Cleanup(func() {
		if derr := s.removeSimple(key); derr != nil {
			t.Logf("probe cleanup failed (harmless, key %q): %v", key, derr)
		}
	})

	// 1. Create-if-absent succeeds on a key that does not exist, and reports an
	//    ETag we can compare against later.
	first, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      sp(bucket),
		Key:         sp(key),
		Body:        strings.NewReader("one"),
		IfNoneMatch: sp("*"),
	})
	if err != nil {
		t.Fatalf("IfNoneMatch:* on an absent key must succeed, got: %v", err)
	}
	etag := sv(first.ETag)
	if etag == "" {
		t.Fatal("PutObject returned no ETag; packed-refs has no CAS token without one")
	}
	t.Logf("live create-if-absent succeeded, etag=%s", etag)

	// 2. Create-if-absent now fails, because the key exists.
	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      sp(bucket),
		Key:         sp(key),
		Body:        strings.NewReader("two"),
		IfNoneMatch: sp("*"),
	})
	if !isPreconditionFailed(err) {
		t.Fatalf("IfNoneMatch:* on a present key must fail the precondition, got: %v", err)
	}
	t.Logf("live create-if-absent correctly refused the second write")

	// 3. Compare-and-swap succeeds against the current ETag.
	second, err := s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  sp(bucket),
		Key:     sp(key),
		Body:    strings.NewReader("three"),
		IfMatch: sp(etag),
	})
	if err != nil {
		t.Fatalf("IfMatch against the current ETag must succeed, got: %v", err)
	}
	if sv(second.ETag) == etag {
		t.Error("ETag did not change across a write; it cannot serve as a CAS token")
	}

	// 4. Compare-and-swap fails against the now-stale ETag. This is the case
	//    commitRefs retries on, and the reason CheckAndSetReference becomes
	//    atomic.
	_, err = s.client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:  sp(bucket),
		Key:     sp(key),
		Body:    strings.NewReader("four"),
		IfMatch: sp(etag),
	})
	if !isPreconditionFailed(err) {
		t.Fatalf("IfMatch against a stale ETag must fail the precondition, got: %v", err)
	}
	t.Logf("live compare-and-swap correctly refused a stale ETag")
}
