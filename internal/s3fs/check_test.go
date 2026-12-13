package s3fs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// probeFake is the subset of s3Client CheckBucket touches. The embedded nil
// interface satisfies the rest; calling any other method panics, which is the
// signal that the probe grew a dependency it did not declare.
type probeFake struct {
	s3Client

	objs map[string][]byte // nil map means the store is unreachable

	putErr error
	getErr error
	// hideFromList makes ListObjectsV2 return nothing even though the write
	// succeeded. This is the virtual-host-against-MinIO shape.
	hideFromList bool
	// listErr replaces the listing result, so a store that answers a list
	// with 404 NoSuchKey can be exercised.
	listErr error
	// acceptConditional makes create-if-absent succeed on an existing key.
	acceptConditional bool
	// conditionalErr replaces the store's precondition error.
	conditionalErr error

	deleted []string
}

func newProbeFake() *probeFake { return &probeFake{objs: map[string][]byte{}} }

func (f *probeFake) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if f.putErr != nil {
		return nil, f.putErr
	}
	key := aws.ToString(in.Key)
	_, exists := f.objs[key]
	if aws.ToString(in.IfNoneMatch) == "*" && exists && !f.acceptConditional {
		if f.conditionalErr != nil {
			return nil, f.conditionalErr
		}
		return nil, &smithy.GenericAPIError{Code: "PreconditionFailed", Message: "precondition failed"}
	}
	body, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	f.objs[key] = body
	return &s3.PutObjectOutput{}, nil
}

func (f *probeFake) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	body, ok := f.objs[aws.ToString(in.Key)]
	if !ok {
		return nil, &smithy.GenericAPIError{Code: "NoSuchKey", Message: "no such key"}
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(body))}, nil
}

func (f *probeFake) ListObjectsV2(_ context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := &s3.ListObjectsV2Output{}
	if f.hideFromList {
		return out, nil
	}
	prefix := aws.ToString(in.Prefix)
	// Map iteration order is fine: the probe only asks whether its own key is
	// present.
	for k := range f.objs {
		if strings.HasPrefix(k, prefix) {
			out.Contents = append(out.Contents, types.Object{Key: aws.String(k)})
		}
	}
	return out, nil
}

func (f *probeFake) DeleteObject(_ context.Context, in *s3.DeleteObjectInput, _ ...func(*s3.Options)) (*s3.DeleteObjectOutput, error) {
	key := aws.ToString(in.Key)
	f.deleted = append(f.deleted, key)
	delete(f.objs, key)
	return &s3.DeleteObjectOutput{}, nil
}

func TestCheckBucket(t *testing.T) {
	httpErr := func(status int, msg string) error {
		return &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
			Err:      errors.New(msg),
		}
	}
	unreachable := func() error { return httpErr(503, "Service Unavailable") }

	tests := []struct {
		name            string
		wantConditional bool
		fake            func() *probeFake
		wantErr         error
		wantContains    string
	}{
		{
			name: "round trip and listing agree",
			fake: newProbeFake,
		},
		{
			name:            "conditional write enforced",
			wantConditional: true,
			fake:            newProbeFake,
		},
		{
			name:            "conditional write silently ignored",
			wantConditional: true,
			fake: func() *probeFake {
				f := newProbeFake()
				f.acceptConditional = true
				return f
			},
			wantContains: "conditional writes are not enforced",
		},
		{
			// Aliyun OSS refuses the header rather than evaluating it. The
			// remedy is -packed-refs=false, so it gets its own sentinel.
			name:            "conditional write not implemented",
			wantConditional: true,
			fake: func() *probeFake {
				f := newProbeFake()
				f.conditionalErr = &smithy.GenericAPIError{Code: "NotImplemented", Message: "A header you provided implies functionality that is not implemented."}
				return f
			},
			wantErr: ErrConditionalUnsupported,
		},
		{
			name:            "conditional write fails for another reason",
			wantConditional: true,
			fake: func() *probeFake {
				f := newProbeFake()
				f.conditionalErr = httpErr(400, "Bad Request")
				return f
			},
			wantContains: "something other than a precondition error",
		},
		{
			name: "write refused",
			fake: func() *probeFake {
				f := newProbeFake()
				f.putErr = unreachable()
				return f
			},
			wantContains: "write",
		},
		{
			name: "read back refused",
			fake: func() *probeFake {
				f := newProbeFake()
				f.getErr = unreachable()
				return f
			},
			wantContains: "read back",
		},
		{
			// Aliyun OSS answers a list aimed at an object path this way. It
			// must land on ErrListMismatch, not on a generic failure, because
			// the remedy is the addressing, not the credentials.
			name: "listing answers 404 NoSuchKey",
			fake: func() *probeFake {
				f := newProbeFake()
				f.listErr = &smithy.GenericAPIError{Code: "NoSuchKey", Message: "The specified key does not exist."}
				return f
			},
			wantErr: ErrListMismatch,
		},
		{
			// The failure this check exists for: writes and reads work, but
			// the listing is empty, so the pack index would come up blank.
			name: "listing does not see the write",
			fake: func() *probeFake {
				f := newProbeFake()
				f.hideFromList = true
				return f
			},
			wantErr: ErrListMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.fake()
			err := CheckBucket(context.Background(), f, "b", tt.wantConditional)
			switch {
			case tt.wantErr != nil:
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("CheckBucket: got %v, want %v", err, tt.wantErr)
				}
			case tt.wantContains != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantContains) {
					t.Fatalf("CheckBucket: got %v, want an error containing %q", err, tt.wantContains)
				}
			default:
				if err != nil {
					t.Fatalf("CheckBucket: %v", err)
				}
			}
			if len(f.deleted) > 1 {
				t.Errorf("probe cleaned up %d keys, want at most 1", len(f.deleted))
			}
			for _, k := range f.deleted {
				if !strings.HasPrefix(k, ProbePrefix) {
					t.Errorf("deleted %q, which is outside %q", k, ProbePrefix)
				}
			}
		})
	}
}

func TestCheckBucketLeavesNoObject(t *testing.T) {
	f := newProbeFake()
	if err := CheckBucket(context.Background(), f, "b", false); err != nil {
		t.Fatalf("CheckBucket: %v", err)
	}
	for k := range f.objs {
		t.Fatalf("probe left %q behind", k)
	}
}

// TestIsAuthFailure pins which errors the startup message blames on
// credentials. A 403 must count even when the store names no error code,
// because that is what an unknown access key looks like from some providers.
func TestIsAuthFailure(t *testing.T) {
	httpErr := func(status int) error {
		return &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
			Err:      errors.New("http error"),
		}
	}
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil},
		{name: "invalid access key", err: &smithy.GenericAPIError{Code: "InvalidAccessKeyId"}, want: true},
		{name: "signature mismatch", err: &smithy.GenericAPIError{Code: "SignatureDoesNotMatch"}, want: true},
		{name: "access denied", err: &smithy.GenericAPIError{Code: "AccessDenied"}, want: true},
		{name: "bare 403", err: httpErr(403), want: true},
		{name: "no such bucket", err: &smithy.GenericAPIError{Code: "NoSuchBucket"}},
		{name: "bare 404", err: httpErr(404)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsAuthFailure(tt.err); got != tt.want {
				t.Fatalf("IsAuthFailure(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}
