package s3fs_test

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/go-git/go-git/v6/plumbing"
	"github.com/tigrisdata/objgit/internal/s3fs"
	"github.com/tigrisdata/objgit/internal/storage/tigris"
)

// optionRecorder is an S3 client that records the per-call options the tigris
// storer hands it. Only the methods the storer calls are implemented; the
// embedded nil interface turns any other call into a clear panic.
type optionRecorder struct {
	putOpts []func(*s3.Options)
}

func (r *optionRecorder) GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	return nil, errors.New("not used")
}

func (r *optionRecorder) PutObject(_ context.Context, _ *s3.PutObjectInput, opts ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	r.putOpts = opts
	return &s3.PutObjectOutput{ETag: aws.String("etag")}, nil
}

func (r *optionRecorder) HeadObject(context.Context, *s3.HeadObjectInput, ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	return nil, errors.New("not used")
}

func (r *optionRecorder) ListObjectsV2(context.Context, *s3.ListObjectsV2Input, ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	return &s3.ListObjectsV2Output{}, nil
}

func (r *optionRecorder) DeleteObject(context.Context, *s3.DeleteObjectInput, ...func(*s3.Options)) (*s3.DeleteObjectOutput, error) {
	return &s3.DeleteObjectOutput{}, nil
}

func (r *optionRecorder) DeleteObjects(context.Context, *s3.DeleteObjectsInput, ...func(*s3.Options)) (*s3.DeleteObjectsOutput, error) {
	return &s3.DeleteObjectsOutput{}, nil
}

// The remaining s3Client methods are unused here; Harden's wrapper delegates
// them, so the recorder only has to satisfy the interface.

func (r *optionRecorder) RenameObject(context.Context, *s3.CopyObjectInput, ...func(*s3.Options)) (*s3.CopyObjectOutput, error) {
	return &s3.CopyObjectOutput{}, nil
}

func (r *optionRecorder) CreateMultipartUpload(context.Context, *s3.CreateMultipartUploadInput, ...func(*s3.Options)) (*s3.CreateMultipartUploadOutput, error) {
	return &s3.CreateMultipartUploadOutput{}, nil
}

func (r *optionRecorder) UploadPart(context.Context, *s3.UploadPartInput, ...func(*s3.Options)) (*s3.UploadPartOutput, error) {
	return &s3.UploadPartOutput{}, nil
}

func (r *optionRecorder) CompleteMultipartUpload(context.Context, *s3.CompleteMultipartUploadInput, ...func(*s3.Options)) (*s3.CompleteMultipartUploadOutput, error) {
	return &s3.CompleteMultipartUploadOutput{}, nil
}

// TestHardenedClientReachesTheStorer pins the client-chain contract that
// main.go relies on: a client wrapped by Harden can be handed to the tigris
// storer, and the storer's writes then carry "checksum when required".
//
// That setting is what stops aws-sdk-go-v2 from framing a PUT as
// Content-Encoding: aws-chunked with a streaming trailer. Aliyun OSS refuses
// that framing outright ("NotImplemented: Aws MultiChunkedEncoding
// STREAMING-UNSIGNED-PAYLOAD-TRAILER is not supported"), which used to make
// the very first ref write of a push fail.
func TestHardenedClientReachesTheStorer(t *testing.T) {
	rec := &optionRecorder{}
	st, err := tigris.New(context.Background(), "bucket",
		tigris.WithPackedRefs(false), // loose refs: one plain PutObject
		tigris.WithS3Client(s3fs.Harden(rec)))
	if err != nil {
		t.Fatalf("tigris.New: %v", err)
	}

	ref := plumbing.NewHashReference(plumbing.NewBranchReferenceName("main"), plumbing.NewHash("1111111111111111111111111111111111111111"))
	if err := st.SetReference(ref); err != nil {
		t.Fatalf("SetReference: %v", err)
	}
	if len(rec.putOpts) == 0 {
		t.Fatal("the storer called PutObject without any options; the hardened client was bypassed")
	}

	var got s3.Options
	for _, opt := range rec.putOpts {
		opt(&got)
	}
	if got.RequestChecksumCalculation != aws.RequestChecksumCalculationWhenRequired {
		t.Errorf("RequestChecksumCalculation = %v, want when_required", got.RequestChecksumCalculation)
	}
	if got.ResponseChecksumValidation != aws.ResponseChecksumValidationWhenRequired {
		t.Errorf("ResponseChecksumValidation = %v, want when_required", got.ResponseChecksumValidation)
	}
	if got.HTTPClient == nil {
		t.Error("no hardened HTTP client reached the storer's request")
	}
}
