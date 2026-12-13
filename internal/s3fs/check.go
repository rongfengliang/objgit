package s3fs

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// ProbePrefix is where CheckBucket writes its temporary object. It sits under
// the daemon's own ".objgit/" key prefix, next to the SSH host key, so the
// probe needs exactly the permissions the daemon already needs and never
// touches a repository. repofs.Parse rejects dot-prefixed segments, so no
// repository can collide with it.
const ProbePrefix = ".objgit/probe/"

// ErrListMismatch marks the probe's one dangerous failure mode: a write that
// reads back but does not appear in a listing. Object GETs and LISTs then
// disagree about where the bucket is, which is what virtual-host addressing
// against a path-style-only server (MinIO without MINIO_DOMAIN) looks like.
var ErrListMismatch = errors.New("s3fs: an object written by the probe was not returned by ListObjectsV2")

// ErrConditionalUnsupported marks a store that refuses If-None-Match and
// If-Match outright, with NotImplemented or 501, instead of evaluating them.
// Packed refs need those headers, so such a store must run with
// -packed-refs=false.
var ErrConditionalUnsupported = errors.New("s3fs: the store does not implement conditional writes; run with -packed-refs=false")

// CheckBucket proves the daemon can use the bucket before it serves traffic.
//
// It writes one small object, reads it back, lists it, and deletes it. That
// sequence is deliberately redundant: a store that accepts reads and writes
// but returns an empty listing for the same prefix passes every superficial
// health check and then fails clones halfway through, because the pack index
// is built from a ListObjectsV2. Failing at startup instead names the problem
// while the operator is still looking at the flags.
//
// wantConditional additionally proves that a failed precondition is reported
// as an error. Every ref write goes through a compare-and-swap on the
// packed-refs object, so a store that silently ignores If-None-Match or
// If-Match loses concurrent pushes instead of rejecting them.
func CheckBucket(ctx context.Context, client s3Client, bucket string, wantConditional bool) error {
	key, err := probeKey()
	if err != nil {
		return err
	}
	body := []byte("objgit bucket probe")

	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
		Body:   bytes.NewReader(body),
	})
	if err != nil {
		return fmt.Errorf("write %q: %w", key, err)
	}
	defer func() {
		// Best effort: a leftover probe object is harmless, and cleaning it up
		// must not mask the check's own verdict.
		_, _ = client.DeleteObject(context.WithoutCancel(ctx), &s3.DeleteObjectInput{
			Bucket: aws.String(bucket),
			Key:    aws.String(key),
		})
	}()

	got, err := client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return fmt.Errorf("read back %q: %w", key, err)
	}
	stored, rerr := io.ReadAll(got.Body)
	_ = got.Body.Close()
	if rerr != nil {
		return fmt.Errorf("read back %q: %w", key, rerr)
	}
	if !bytes.Equal(stored, body) {
		return fmt.Errorf("read back %q: got %q, want %q", key, stored, body)
	}

	listed, err := client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket: aws.String(bucket),
		Prefix: aws.String(ProbePrefix),
	})
	if err != nil {
		// Aliyun OSS (and other gateways that put the bucket in the host and
		// route the path as an object) answer a list at the wrong URL with
		// NoSuchKey rather than an empty page. That is the same disagreement
		// between GET and LIST as an empty result, so it gets the same label.
		if isNoSuchKey(err) {
			return fmt.Errorf("%w: listing %q answered 404 NoSuchKey, so LIST is not reaching the bucket root; check that -s3-endpoint is the service endpoint, not a bucket endpoint, and that -s3-path-style matches the store: %w", ErrListMismatch, ProbePrefix, err)
		}
		return fmt.Errorf("list %q: %w", ProbePrefix, err)
	}
	found := false
	for _, obj := range listed.Contents {
		if aws.ToString(obj.Key) == key {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("%w: wrote %q, then listed %q and did not see it", ErrListMismatch, key, ProbePrefix)
	}

	if !wantConditional {
		return nil
	}
	// The key exists now, so create-if-absent must be refused. A 5xx is a
	// real error, not a pass: only a failed precondition proves the store
	// evaluates conditions.
	_, err = client.PutObject(ctx, &s3.PutObjectInput{
		Bucket:      aws.String(bucket),
		Key:         aws.String(key),
		Body:        strings.NewReader("must not land"),
		IfNoneMatch: aws.String("*"),
	})
	if err == nil {
		return errors.New("If-None-Match:* on an existing key was accepted; conditional writes are not enforced")
	}
	if isConditionalUnsupported(err) {
		return fmt.Errorf("%w: %w", ErrConditionalUnsupported, err)
	}
	if !isPreconditionRejected(err) {
		return fmt.Errorf("If-None-Match:* on an existing key failed with something other than a precondition error: %w", err)
	}
	return nil
}

// isConditionalUnsupported reports whether the store refused a conditional
// header instead of evaluating it. Aliyun OSS answers 400 NotImplemented.
func isConditionalUnsupported(err error) bool {
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "NotImplemented", "NotSupported":
			return true
		}
	}
	var resp *smithyhttp.ResponseError
	return errors.As(err, &resp) && resp.HTTPStatusCode() == 501
}

// IsAuthFailure reports whether err says the store did not accept the
// credentials, rather than that the bucket is missing or misaddressed. It
// exists so the startup check can name that cause instead of listing every
// flag; a 403 whose code says nothing about auth is included, because that is
// what a store returns for an unknown key on some providers.
func IsAuthFailure(err error) bool {
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "InvalidAccessKeyId", "SignatureDoesNotMatch", "AccessDenied",
			"InvalidSecurity", "InvalidToken", "ExpiredToken", "TokenRefreshRequired":
			return true
		}
	}
	var resp *smithyhttp.ResponseError
	return errors.As(err, &resp) && resp.HTTPStatusCode() == 403
}

// isNoSuchKey reports whether err is the store saying the key does not exist.
// A list that answers this way instead of returning an empty page is talking
// about an object path where the daemon meant the bucket root.
func isNoSuchKey(err error) bool {
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "NoSuchKey", "NotFound":
			return true
		}
		return false
	}
	var resp *smithyhttp.ResponseError
	return errors.As(err, &resp) && resp.HTTPStatusCode() == 404
}

// isPreconditionRejected reports whether err is the store refusing a
// conditional request. AWS answers 412 (PreconditionFailed) or 409
// (ConditionalRequestConflict); both mean the condition was evaluated.
func isPreconditionRejected(err error) bool {
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "PreconditionFailed", "ConditionalRequestConflict":
			return true
		}
		return false
	}
	var resp *smithyhttp.ResponseError
	return errors.As(err, &resp) && (resp.HTTPStatusCode() == 412 || resp.HTTPStatusCode() == 409)
}

func probeKey() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate probe key: %w", err)
	}
	return ProbePrefix + hex.EncodeToString(b[:]), nil
}
