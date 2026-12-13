package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-billy/v6/memfs"
	"github.com/go-git/go-git/v6/plumbing"
	"github.com/go-git/go-git/v6/plumbing/object"
	"github.com/go-git/go-git/v6/storage"
	"github.com/go-git/go-git/v6/storage/memory"
	"github.com/tigrisdata/objgit/internal/auth"
	"github.com/tigrisdata/objgit/internal/repofs"
)

const branchTestRepo = "acme/widgets"

// newBranchServer serves one in-memory bucket. Each case gets its own server,
// because creating a branch mutates refs.
func newBranchServer(t *testing.T, authz auth.Authorizer) (*httptest.Server, *memBase) {
	t.Helper()
	mb := newMemBase()
	d := &daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: mb},
		authz:    authz,
	}
	ts := httptest.NewServer(d.httpHandler())
	t.Cleanup(ts.Close)
	return ts, mb
}

// seedBranchRepo writes one commit and points main and HEAD at it, which is
// the minimum storerFor needs to consider the repository to exist.
func seedBranchRepo(t *testing.T, mb *memBase) (*memory.Storage, plumbing.Hash) {
	t.Helper()
	st, ok := mb.Scoped(branchTestRepo).(*memory.Storage)
	if !ok {
		t.Fatalf("memBase handed out %T, want *memory.Storage", mb.Scoped(branchTestRepo))
	}
	commit := writeCommit(t, st)
	set := func(ref *plumbing.Reference) {
		t.Helper()
		if err := st.SetReference(ref); err != nil {
			t.Fatalf("seed ref %s: %v", ref.Name(), err)
		}
	}
	set(plumbing.NewHashReference(plumbing.NewBranchReferenceName("main"), commit))
	set(plumbing.NewSymbolicReference(plumbing.HEAD, plumbing.NewBranchReferenceName("main")))
	return st, commit
}

func doJSON(t *testing.T, method, url, body string) (*http.Response, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })

	var out map[string]any
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "application/json") {
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decoding %s response: %v", url, err)
		}
	}
	return resp, out
}

func TestCreateBranch(t *testing.T) {
	type extra func(t *testing.T, st *memory.Storage, commit plumbing.Hash) string

	byTag := func(t *testing.T, st *memory.Storage, commit plumbing.Hash) string {
		t.Helper()
		tag := writeTag(t, st, "v1", commit, plumbing.CommitObject)
		if err := st.SetReference(plumbing.NewHashReference(plumbing.NewTagReferenceName("v1"), tag)); err != nil {
			t.Fatal(err)
		}
		return tag.String()
	}
	tagOfTree := func(t *testing.T, st *memory.Storage, commit plumbing.Hash) string {
		t.Helper()
		c, err := object.GetCommit(st, commit)
		if err != nil {
			t.Fatal(err)
		}
		tag := writeTag(t, st, "tree-tag", c.TreeHash, plumbing.TreeObject)
		if err := st.SetReference(plumbing.NewHashReference(plumbing.NewTagReferenceName("tree-tag"), tag)); err != nil {
			t.Fatal(err)
		}
		return tag.String()
	}

	tests := []struct {
		name       string
		body       func(commit plumbing.Hash) string
		query      string
		seedExtra  extra
		authz      auth.Authorizer
		noRepo     bool
		wantStatus int
		wantBranch string
		wantSHA    func(commit plumbing.Hash) string
		wantErr    string
	}{
		{
			name:       "from a full hash",
			body:       func(commit plumbing.Hash) string { return fmt.Sprintf(`{"name":"feature/x","start_point":%q}`, commit) },
			wantStatus: http.StatusCreated,
			wantBranch: "feature/x",
			wantSHA:    func(commit plumbing.Hash) string { return commit.String() },
		},
		{
			name:       "from a branch name",
			body:       func(plumbing.Hash) string { return `{"name":"feature/y","start_point":"main"}` },
			wantStatus: http.StatusCreated,
			wantBranch: "feature/y",
			wantSHA:    func(commit plumbing.Hash) string { return commit.String() },
		},
		{
			name:       "empty start point means HEAD",
			body:       func(plumbing.Hash) string { return `{"name":"from-head"}` },
			wantStatus: http.StatusCreated,
			wantBranch: "from-head",
			wantSHA:    func(commit plumbing.Hash) string { return commit.String() },
		},
		{
			name:       "refs/heads prefix is accepted",
			body:       func(plumbing.Hash) string { return `{"name":"refs/heads/prefixed"}` },
			wantStatus: http.StatusCreated,
			wantBranch: "prefixed",
			wantSHA:    func(commit plumbing.Hash) string { return commit.String() },
		},
		{
			name:       "start point from the query string",
			query:      "?start_point=main",
			body:       func(plumbing.Hash) string { return `{"name":"via-query"}` },
			wantStatus: http.StatusCreated,
			wantBranch: "via-query",
			wantSHA:    func(commit plumbing.Hash) string { return commit.String() },
		},
		{
			name:       "annotated tag peels to its commit",
			body:       func(plumbing.Hash) string { return `{"name":"from-tag","start_point":"v1"}` },
			seedExtra:  byTag,
			wantStatus: http.StatusCreated,
			wantBranch: "from-tag",
			wantSHA:    func(commit plumbing.Hash) string { return commit.String() },
		},
		{
			name:       "tag of a tree is not a commit",
			body:       func(plumbing.Hash) string { return `{"name":"from-tree-tag","start_point":"tree-tag"}` },
			seedExtra:  tagOfTree,
			wantStatus: http.StatusBadRequest,
			wantErr:    "not a commit",
		},
		{
			name:       "unknown start point",
			body:       func(plumbing.Hash) string { return `{"name":"nope","start_point":"no-such-branch"}` },
			wantStatus: http.StatusNotFound,
			wantErr:    "start point not found",
		},
		{
			name:       "empty name",
			body:       func(plumbing.Hash) string { return `{"start_point":"main"}` },
			wantStatus: http.StatusBadRequest,
			wantErr:    `"name" is required`,
		},
		{
			name:       "invalid name",
			body:       func(plumbing.Hash) string { return `{"name":"bad name"}` },
			wantStatus: http.StatusBadRequest,
			wantErr:    "invalid branch name",
		},
		{
			name:       "malformed JSON",
			body:       func(plumbing.Hash) string { return `{"name":` },
			wantStatus: http.StatusBadRequest,
			wantErr:    "invalid JSON body",
		},
		{
			name:       "branch already exists",
			body:       func(plumbing.Hash) string { return `{"name":"main","start_point":"main"}` },
			wantStatus: http.StatusConflict,
			wantErr:    "already exists",
		},
		{
			name:       "write disabled",
			body:       func(plumbing.Hash) string { return `{"name":"x"}` },
			authz:      auth.AllowAnonymous{AllowWrite: false},
			wantStatus: http.StatusForbidden,
			wantErr:    "access denied",
		},
		{
			name:       "unauthenticated is a challenge",
			body:       func(plumbing.Hash) string { return `{"name":"x"}` },
			authz:      authorizeFunc(func(context.Context, auth.Request) auth.Decision { return auth.Unauthenticated }),
			wantStatus: http.StatusUnauthorized,
			wantErr:    "authentication required",
		},
		{
			name:       "repository does not exist",
			body:       func(plumbing.Hash) string { return `{"name":"x"}` },
			noRepo:     true,
			wantStatus: http.StatusNotFound,
			wantErr:    "repository not found",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			authz := tt.authz
			if authz == nil {
				authz = auth.AllowAnonymous{AllowWrite: true}
			}
			ts, mb := newBranchServer(t, authz)
			var commit plumbing.Hash
			if !tt.noRepo {
				st, c := seedBranchRepo(t, mb)
				commit = c
				if tt.seedExtra != nil {
					tt.seedExtra(t, st, c)
				}
			}

			url := ts.URL + "/_objgit/" + branchTestRepo + "/branches" + tt.query
			resp, out := doJSON(t, http.MethodPost, url, tt.body(commit))

			if resp.StatusCode != tt.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if tt.wantBranch == "" {
				return
			}
			if got := out["name"]; got != tt.wantBranch {
				t.Errorf("name = %v, want %q", got, tt.wantBranch)
			}
			if got, want := out["ref"], "refs/heads/"+tt.wantBranch; got != want {
				t.Errorf("ref = %v, want %q", got, want)
			}
			if got, want := out["sha"], tt.wantSHA(commit); got != want {
				t.Errorf("sha = %v, want %q", got, want)
			}

			// The response is only a claim; check the ref the daemon serves.
			st := mb.Scoped(branchTestRepo)
			ref, err := st.Reference(plumbing.NewBranchReferenceName(tt.wantBranch))
			if err != nil {
				t.Fatalf("created branch is not in storage: %v", err)
			}
			if ref.Hash() != commit {
				t.Errorf("stored branch points at %s, want %s", ref.Hash(), commit)
			}
		})
	}
}

// TestCreateBranchRefusesUnchangedRetry pins the 409 path when the storer
// reports the compare-and-swap expectation failed, which is what a concurrent
// creator sees in production. It also pins what the daemon asked for: a
// zero old hash, i.e. create only if absent.
func TestCreateBranchRefusesUnchangedRetry(t *testing.T) {
	st := &checkedRecordingStorer{Storage: memory.NewStorage()}
	commit := writeCommit(t, st.Storage)
	if err := st.Storage.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName("main"), commit)); err != nil {
		t.Fatal(err)
	}
	if err := st.Storage.SetReference(plumbing.NewSymbolicReference(plumbing.HEAD, plumbing.NewBranchReferenceName("main"))); err != nil {
		t.Fatal(err)
	}
	st.err = storage.ErrReferenceHasChanged

	d := &daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: fixedBase{st: st}},
		authz:    auth.AllowAnonymous{AllowWrite: true},
	}
	ts := httptest.NewServer(d.httpHandler())
	t.Cleanup(ts.Close)

	resp, _ := doJSON(t, http.MethodPost, ts.URL+"/_objgit/"+branchTestRepo+"/branches", `{"name":"again","start_point":"main"}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusConflict)
	}
	if st.expected == nil {
		t.Fatal("checked ref update was not used")
	}
	if got := st.expected[plumbing.NewBranchReferenceName("again")]; !got.IsZero() {
		t.Errorf("expected old hash = %s, want the zero hash (create-if-absent)", got)
	}
}

// fixedBase hands every prefix the same storer, which is enough for one test.
type fixedBase struct{ st storage.Storer }

func (b fixedBase) Scoped(string) storage.Storer { return b.st }

// checkedRecordingStorer stands in for the packed-refs storer: it advertises
// the atomic create-if-absent path and records what the daemon asked for.
type checkedRecordingStorer struct {
	*memory.Storage
	expected map[plumbing.ReferenceName]plumbing.Hash
	err      error
}

func (c *checkedRecordingStorer) SupportsCheckedRefUpdates() bool { return true }

func (c *checkedRecordingStorer) UpdateReferencesChecked(sets []*plumbing.Reference, removes []plumbing.ReferenceName, expected map[plumbing.ReferenceName]plumbing.Hash) (time.Time, error) {
	c.expected = expected
	if c.err != nil {
		return time.Time{}, c.err
	}
	for _, ref := range sets {
		if err := c.Storage.SetReference(ref); err != nil {
			return time.Time{}, err
		}
	}
	for _, name := range removes {
		if err := c.Storage.RemoveReference(name); err != nil {
			return time.Time{}, err
		}
	}
	return time.Now(), nil
}

func TestListBranches(t *testing.T) {
	ts, mb := newBranchServer(t, auth.AllowAnonymous{AllowWrite: false})
	st, commit := seedBranchRepo(t, mb)
	if err := st.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName("feature/a"), commit)); err != nil {
		t.Fatal(err)
	}

	resp, out := doJSON(t, http.MethodGet, ts.URL+"/_objgit/"+branchTestRepo+"/branches", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	branches, ok := out["branches"].([]any)
	if !ok {
		t.Fatalf("branches = %T %v, want an array", out["branches"], out["branches"])
	}
	var got []string
	for _, b := range branches {
		m := b.(map[string]any)
		got = append(got, fmt.Sprintf("%s=%s", m["name"], m["sha"]))
	}
	want := []string{
		"feature/a=" + commit.String(),
		"main=" + commit.String(),
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("branches = %v, want %v", got, want)
	}
}

// TestListBranchesDenied checks the read decision is enforced, not assumed.
func TestListBranchesDenied(t *testing.T) {
	ts, mb := newBranchServer(t, authorizeFunc(func(context.Context, auth.Request) auth.Decision { return auth.Deny }))
	seedBranchRepo(t, mb)

	resp, _ := doJSON(t, http.MethodGet, ts.URL+"/_objgit/"+branchTestRepo+"/branches", "")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

// TestResolveStartPointErrors covers the resolver directly, where the
// distinction between "absent" and "not a commit" is easy to get wrong.
func TestResolveStartPointErrors(t *testing.T) {
	st := memory.NewStorage()
	commit := writeCommit(t, st)
	tagOfCommit := writeTag(t, st, "v1", commit, plumbing.CommitObject)
	tagOfTag := writeTag(t, st, "v2", tagOfCommit, plumbing.TagObject)

	got, err := resolveStartPoint(st, "", tagOfTag.String())
	if err != nil {
		t.Fatalf("tag of tag: %v", err)
	}
	if got != commit {
		t.Errorf("tag of tag resolved to %s, want %s", got, commit)
	}

	if _, err := resolveStartPoint(st, "", strings.Repeat("a", 40)); !errors.Is(err, errStartPointNotFound) {
		t.Errorf("missing hash: got %v, want errStartPointNotFound", err)
	}
	if _, err := resolveStartPoint(st, "", commit.String()[:0]); err == nil {
		t.Error("empty spec should fall back to HEAD and fail, not succeed")
	}
}
