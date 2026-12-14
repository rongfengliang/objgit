package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"github.com/go-git/go-git/v6/plumbing"
	"github.com/go-git/go-git/v6/plumbing/object"
	"github.com/go-git/go-git/v6/storage"
	"github.com/tigrisdata/objgit/internal/auth"
	"github.com/tigrisdata/objgit/internal/repofs"
)

// maxBranchBody bounds the create request. The payload is two short strings,
// so anything larger is a client mistake.
const maxBranchBody = 64 << 10

// maxRefDepth bounds symbolic-ref hops. Git's own limit is 5; one more costs
// nothing and saves an off-by-one argument.
const maxRefDepth = 8

var (
	errStartPointNotFound  = errors.New("start point not found")
	errStartPointNotCommit = errors.New("start point is not a commit")
)

// branchResponse names the ref that was created, both ways, so a caller never
// has to guess how to feed it back.
type branchResponse struct {
	Name string `json:"name"` // short name, e.g. "feature/x"
	Ref  string `json:"ref"`  // full name, e.g. "refs/heads/feature/x"
	SHA  string `json:"sha"`  // the commit it points at
}

type branchListResponse struct {
	Branches []branchInfo `json:"branches"`
}

type branchInfo struct {
	Name string `json:"name"`
	SHA  string `json:"sha"`
}

type createBranchRequest struct {
	Name       string `json:"name"`
	StartPoint string `json:"start_point"`
}

// handleHTTPCreateBranch creates refs/heads/<name> at an existing commit:
//
//	POST /_objgit/{orgID}/{repoName}/branches
//	{"name": "feature/x", "start_point": "main"}
//
// The branch is created from objects that are already in the bucket, so no
// packfile, clone, or local git client is involved: one ref read to resolve
// the start point, one object probe to prove it is a commit, and one
// conditional ref write. That is what makes this cheaper than
// `git push origin HEAD:refs/heads/x` for a UI or a CI job.
//
// Creating a branch is a write, so it authorizes exactly like receive-pack:
// the default authorizer allows it only under -allow-push.
func (d *daemon) handleHTTPCreateBranch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ref, ok := repoRef(w, r)
	if !ok {
		return
	}
	fsCred, ok := d.authorizeAPI(w, r, ref, auth.Write)
	if !ok {
		return
	}

	var req createBranchRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBranchBody)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Accept either "feature/x" or "refs/heads/feature/x", because both are
	// what a caller holding a ref name from another API would pass.
	name := strings.TrimPrefix(strings.TrimSpace(req.Name), "refs/heads/")
	if name == "" {
		http.Error(w, `"name" is required`, http.StatusBadRequest)
		return
	}
	branch := plumbing.NewBranchReferenceName(name)
	if err := branch.Validate(); err != nil {
		http.Error(w, "invalid branch name: "+err.Error(), http.StatusBadRequest)
		return
	}

	st, err := d.load(r.Context(), ref, fsCred)
	if err != nil {
		writeResolveError(w, ref, "opening repository to create a branch", err)
		return
	}

	sha, err := resolveStartPoint(st, r.URL.Query().Get("start_point"), req.StartPoint)
	switch {
	case err == nil:
	case errors.Is(err, errStartPointNotFound):
		http.Error(w, "start point not found", http.StatusNotFound)
		return
	case errors.Is(err, errStartPointNotCommit):
		http.Error(w, "start point is not a commit", http.StatusBadRequest)
		return
	default:
		slog.Error("resolving branch start point", "repo", ref.Path(), "start_point", req.StartPoint, "err", err)
		http.Error(w, "cannot resolve start point", http.StatusInternalServerError)
		return
	}

	if err := createBranchRef(st, plumbing.NewHashReference(branch, sha)); err != nil {
		if errors.Is(err, storage.ErrReferenceHasChanged) {
			http.Error(w, fmt.Sprintf("branch %q already exists", name), http.StatusConflict)
			return
		}
		slog.Error("creating branch", "repo", ref.Path(), "branch", name, "err", err)
		http.Error(w, "cannot create branch", http.StatusInternalServerError)
		return
	}

	slog.Info("created branch",
		"repo", ref.Path(), "branch", name, "sha", sha, "remote", r.RemoteAddr)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(branchResponse{
		Name: name,
		Ref:  branch.String(),
		SHA:  sha.String(),
	})
}

// handleHTTPListBranches answers:
//
//	GET /_objgit/{orgID}/{repoName}/branches
//
// It exists so a caller can pick a start point without cloning. Listing is a
// read, so it stays available when pushes are disabled.
func (d *daemon) handleHTTPListBranches(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ref, ok := repoRef(w, r)
	if !ok {
		return
	}
	fsCred, ok := d.authorizeAPI(w, r, ref, auth.Read)
	if !ok {
		return
	}

	st, err := d.load(r.Context(), ref, fsCred)
	if err != nil {
		writeResolveError(w, ref, "opening repository to list branches", err)
		return
	}
	iter, err := st.IterReferences()
	if err != nil {
		slog.Error("listing branches", "repo", ref.Path(), "err", err)
		http.Error(w, "cannot list branches", http.StatusInternalServerError)
		return
	}
	defer iter.Close()

	var branches []branchInfo
	err = iter.ForEach(func(r *plumbing.Reference) error {
		if !r.Name().IsBranch() {
			return nil
		}
		resolved, err := deref(st, r)
		if err != nil {
			// A branch is a hash ref in practice. Skip a broken one rather
			// than failing the whole listing.
			slog.Warn("skipping unresolvable branch", "repo", ref.Path(), "branch", r.Name(), "err", err)
			return nil
		}
		branches = append(branches, branchInfo{
			Name: r.Name().Short(),
			SHA:  resolved.Hash().String(),
		})
		return nil
	})
	if err != nil {
		slog.Error("listing branches", "repo", ref.Path(), "err", err)
		http.Error(w, "cannot list branches", http.StatusInternalServerError)
		return
	}
	sort.Slice(branches, func(i, j int) bool { return branches[i].Name < branches[j].Name })

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(branchListResponse{Branches: branches})
}

// authorizeAPI runs the Authorizer for a non-git HTTP route and writes the
// response when the request may not proceed. It also returns the credential
// the repository resolver expects, so a route needs one call and not two.
func (d *daemon) authorizeAPI(w http.ResponseWriter, r *http.Request, ref repofs.RepoRef, op auth.Operation) (repofs.Credential, bool) {
	cred, fsCred := credFromRequest(r)
	decision := d.authorize(r.Context(), auth.Request{
		Repo:      ref.Path(),
		Operation: op,
		Cred:      cred,
		Transport: "http",
		Header:    r.Header,
	})
	switch decision {
	case auth.Allow:
		return fsCred, true
	case auth.Unauthenticated:
		w.Header().Set("WWW-Authenticate", `Basic realm="objgit"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
	default:
		slog.Warn("api request denied by authorizer",
			"repo", ref.Path(), "operation", op, "remote", r.RemoteAddr)
		http.Error(w, "access denied", http.StatusForbidden)
	}
	return repofs.Credential{}, false
}

// createBranchRef creates ref only if it does not already exist.
//
// The packed-refs storer can test for absence and write in one conditional
// PutObject, which is the same compare-and-swap a push uses; a storer without
// that support falls back to read-then-write, whose race window is exactly the
// one plain ref writes already have.
func createBranchRef(st storage.Storer, ref *plumbing.Reference) error {
	if checked, ok := st.(checkedRefUpdater); ok && checked.SupportsCheckedRefUpdates() {
		_, err := checked.UpdateReferencesChecked(
			[]*plumbing.Reference{ref}, nil,
			map[plumbing.ReferenceName]plumbing.Hash{ref.Name(): plumbing.ZeroHash},
		)
		return err
	}
	if _, err := st.Reference(ref.Name()); err == nil {
		return storage.ErrReferenceHasChanged
	} else if !errors.Is(err, plumbing.ErrReferenceNotFound) {
		return err
	}
	return st.SetReference(ref)
}

// resolveStartPoint turns a start point into the commit hash a new branch may
// point at. An empty spec means HEAD, matching `git branch <name>`. A spec may
// be a full object hash, a short branch or tag name, or a full ref name.
//
// The query-string variant exists because start_point contains a slash for
// names like "feature/x" and is easier to pass there than in JSON; body wins
// when both are set.
func resolveStartPoint(st storage.Storer, query, body string) (plumbing.Hash, error) {
	spec := strings.TrimSpace(body)
	if spec == "" {
		spec = strings.TrimSpace(query)
	}
	if spec == "" {
		spec = "HEAD"
	}

	if h, ok := plumbing.FromHex(spec); ok {
		return commitOf(st, h)
	}

	candidates := []plumbing.ReferenceName{plumbing.ReferenceName(spec)}
	if !strings.HasPrefix(spec, "refs/") {
		candidates = []plumbing.ReferenceName{
			plumbing.NewBranchReferenceName(spec),
			plumbing.NewTagReferenceName(spec),
			// HEAD, and any other pseudo-ref a caller names outright.
			plumbing.ReferenceName(spec),
		}
	}
	for _, name := range candidates {
		ref, err := st.Reference(name)
		if errors.Is(err, plumbing.ErrReferenceNotFound) {
			continue
		}
		if err != nil {
			return plumbing.ZeroHash, err
		}
		ref, err = deref(st, ref)
		if err != nil {
			if errors.Is(err, plumbing.ErrReferenceNotFound) {
				continue
			}
			return plumbing.ZeroHash, err
		}
		return commitOf(st, ref.Hash())
	}
	return plumbing.ZeroHash, fmt.Errorf("%w: %q", errStartPointNotFound, spec)
}

// deref follows a symbolic reference to the hash reference it names.
func deref(st storage.Storer, ref *plumbing.Reference) (*plumbing.Reference, error) {
	for i := 0; i < maxRefDepth && ref.Type() == plumbing.SymbolicReference; i++ {
		next, err := st.Reference(ref.Target())
		if err != nil {
			return nil, err
		}
		ref = next
	}
	if ref.Type() != plumbing.HashReference {
		return nil, plumbing.ErrReferenceNotFound
	}
	return ref, nil
}

// commitOf proves h names a commit, peeling annotated tags the way `git
// branch` does. Anything else — a tree, a blob, a tag of a tree — is refused,
// because a branch must name a commit.
func commitOf(st storage.Storer, h plumbing.Hash) (plumbing.Hash, error) {
	for i := 0; i < maxRefDepth; i++ {
		obj, err := st.EncodedObject(plumbing.AnyObject, h)
		if err != nil {
			if errors.Is(err, plumbing.ErrObjectNotFound) {
				return plumbing.ZeroHash, fmt.Errorf("%w: %s", errStartPointNotFound, h)
			}
			return plumbing.ZeroHash, err
		}
		switch obj.Type() {
		case plumbing.CommitObject:
			return h, nil
		case plumbing.TagObject:
			tag, err := object.DecodeTag(st, obj)
			if err != nil {
				return plumbing.ZeroHash, err
			}
			h = tag.Target
		default:
			return plumbing.ZeroHash, fmt.Errorf("%w: %s is a %s", errStartPointNotCommit, h, obj.Type())
		}
	}
	return plumbing.ZeroHash, fmt.Errorf("%w: %s is nested too deeply", errStartPointNotCommit, h)
}
