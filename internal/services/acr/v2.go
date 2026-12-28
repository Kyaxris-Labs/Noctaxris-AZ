package acr

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

const (
	distributionAPIVersion  = "registry/2.0"
	distributionAPIHeader   = "Docker-Distribution-API-Version"
	acrServiceName          = "containerregistry.azure.net"
	defaultManifestType     = "application/vnd.docker.distribution.manifest.v2+json"
	ociIndexType            = "application/vnd.oci.image.index.v1+json"
	maxV2Body               = 32 << 20
	acrAdminPrincipalPrefix = "acr-admin:"
)

type v2Capability int

const (
	capPull v2Capability = iota
	capPush
	capCatalog
)

func (h *Handler) serveV2(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(distributionAPIHeader, distributionAPIVersion)
	kind, name, extra := parseRegistryV2Path(r.URL.Path)
	switch kind {
	case "ping":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		if !h.authorizeV2(w, r, "", capPull, true) {
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte("{}"))
		}
	case "catalog":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		if !h.authorizeV2(w, r, "", capCatalog, false) {
			return
		}
		h.serveV2Catalog(w, r)
	case "tags":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		if !h.authorizeV2(w, r, name, capPull, false) {
			return
		}
		h.serveTagsList(w, r, name)
	case "referrers":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		if !h.authorizeV2(w, r, name, capPull, false) {
			return
		}
		h.serveReferrers(w, r, name, extra)
	case "upload":
		switch r.Method {
		case http.MethodPost:
			h.startUpload(w, r, name, extra)
		case http.MethodPatch:
			h.patchUpload(w, r, name, extra)
		case http.MethodPut:
			h.putUpload(w, r, name, extra)
		case http.MethodGet:
			h.getUploadStatus(w, r, name, extra)
		default:
			w.Header().Set("Allow", "POST, PATCH, PUT, GET")
			writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		}
	case "blob":
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			h.getBlob(w, r, name, extra, r.Method == http.MethodHead)
		default:
			w.Header().Set("Allow", "GET, HEAD")
			writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		}
	case "manifest":
		switch r.Method {
		case http.MethodPut:
			h.putManifest(w, r, name, extra)
		case http.MethodGet, http.MethodHead:
			h.getManifest(w, r, name, extra, r.Method == http.MethodHead)
		case http.MethodDelete:
			h.deleteManifest(w, r, name, extra)
		default:
			w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
			writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		}
	default:
		writeRegistryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known")
	}
}

func parseRegistryV2Path(path string) (kind, name, extra string) {
	p := strings.TrimSpace(path)
	if !strings.HasPrefix(p, "/v2") {
		return "", "", ""
	}
	p = strings.TrimPrefix(p, "/v2")
	if p == "" || p == "/" {
		return "ping", "", ""
	}
	p = strings.TrimPrefix(p, "/")
	switch {
	case p == "_catalog":
		return "catalog", "", ""
	case strings.HasSuffix(p, "/tags/list"):
		return "tags", strings.TrimSuffix(p, "/tags/list"), ""
	}
	if i := strings.Index(p, "/referrers/"); i > 0 {
		return "referrers", p[:i], p[i+len("/referrers/"):]
	}
	if i := strings.Index(p, "/blobs/uploads"); i > 0 {
		rest := strings.Trim(p[i+len("/blobs/uploads"):], "/")
		return "upload", p[:i], rest
	}
	if i := strings.Index(p, "/blobs/"); i > 0 {
		return "blob", p[:i], p[i+len("/blobs/"):]
	}
	if i := strings.Index(p, "/manifests/"); i > 0 {
		return "manifest", p[:i], p[i+len("/manifests/"):]
	}
	return "", "", ""
}

func (h *Handler) startUpload(w http.ResponseWriter, r *http.Request, name, extra string) {
	if extra != "" {
		writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload uuid unknown")
		return
	}
	if !h.authorizeV2(w, r, name, capPush, false) {
		return
	}
	if !validRepoName(name) {
		writeRegistryError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	repoKey := h.registryManifestKey(r, name)
	id, err := h.Store.CreateACRUpload(repoKey)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "could not start upload")
		return
	}
	loc := "/v2/" + name + "/blobs/uploads/" + id
	w.Header().Set("Location", loc)
	w.Header().Set("Docker-Upload-UUID", id)
	w.Header().Set("Range", "0-0")
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) patchUpload(w http.ResponseWriter, r *http.Request, name, id string) {
	if !h.authorizeV2(w, r, name, capPush, false) {
		return
	}
	if !validRepoName(name) || strings.TrimSpace(id) == "" {
		writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload uuid unknown")
		return
	}
	repoKey := h.registryManifestKey(r, name)
	ok, err := h.Store.ACRUploadBelongsTo(id, repoKey)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "upload lookup failed")
		return
	}
	if !ok {
		writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload uuid unknown")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxV2Body+1))
	if err != nil {
		writeRegistryError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "could not read upload chunk")
		return
	}
	if len(body) > maxV2Body {
		writeRegistryError(w, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "blob too large")
		return
	}
	size, err := h.Store.AppendACRUpload(id, body)
	if err != nil {
		if err == sql.ErrNoRows {
			writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload uuid unknown")
			return
		}
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "could not append upload chunk")
		return
	}
	loc := "/v2/" + name + "/blobs/uploads/" + id
	w.Header().Set("Location", loc)
	w.Header().Set("Docker-Upload-UUID", id)
	w.Header().Set("Range", "0-"+strconv.Itoa(max(0, size-1)))
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) getUploadStatus(w http.ResponseWriter, r *http.Request, name, id string) {
	if !h.authorizeV2(w, r, name, capPush, false) {
		return
	}
	repoKey := h.registryManifestKey(r, name)
	upload, ok, err := h.Store.GetACRUpload(id)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "upload lookup failed")
		return
	}
	if !ok || upload.RepoKey != repoKey {
		writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload uuid unknown")
		return
	}
	w.Header().Set("Location", "/v2/"+name+"/blobs/uploads/"+id)
	w.Header().Set("Docker-Upload-UUID", id)
	w.Header().Set("Range", "0-"+strconv.Itoa(max(0, len(upload.Content)-1)))
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) putUpload(w http.ResponseWriter, r *http.Request, name, id string) {
	if !h.authorizeV2(w, r, name, capPush, false) {
		return
	}
	if !validRepoName(name) {
		writeRegistryError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	digest := strings.TrimSpace(r.URL.Query().Get("digest"))
	if digest == "" || !validDigest(digest) {
		writeRegistryError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest is required")
		return
	}
	repoKey := h.registryManifestKey(r, name)
	upload, ok, err := h.Store.GetACRUpload(id)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "upload lookup failed")
		return
	}
	if !ok || upload.RepoKey != repoKey {
		writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload uuid unknown")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxV2Body+1))
	if err != nil {
		writeRegistryError(w, http.StatusBadRequest, "BLOB_UPLOAD_INVALID", "could not read upload body")
		return
	}
	combined := append(append([]byte(nil), upload.Content...), body...)
	if len(combined) > maxV2Body {
		writeRegistryError(w, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "blob too large")
		return
	}
	if got := sha256Digest(combined); got != digest {
		writeRegistryError(w, http.StatusBadRequest, "DIGEST_INVALID", "digest mismatch")
		return
	}
	ct := r.Header.Get("Content-Type")
	if err := h.Store.FinishACRUpload(id, digest, combined, ct); err != nil {
		if err == sql.ErrNoRows {
			writeRegistryError(w, http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload uuid unknown")
			return
		}
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "could not finish upload")
		return
	}
	_ = h.Store.LinkACRBlobRepo(repoKey, digest)
	w.Header().Set("Location", "/v2/"+name+"/blobs/"+digest)
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) getBlob(w http.ResponseWriter, r *http.Request, name, digest string, head bool) {
	if !h.authorizeV2(w, r, name, capPull, false) {
		return
	}
	if !validDigest(digest) {
		writeRegistryError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
		return
	}
	repoKey := h.registryManifestKey(r, name)
	linked, err := h.blobAvailableInRepo(repoKey, digest)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "blob lookup failed")
		return
	}
	if !linked {
		writeRegistryError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
		return
	}
	content, ct, ok, err := h.Store.GetACRBlob(digest)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "blob lookup failed")
		return
	}
	if !ok {
		writeRegistryError(w, http.StatusNotFound, "BLOB_UNKNOWN", "blob unknown to registry")
		return
	}
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", strconv.Itoa(len(content)))
	w.WriteHeader(http.StatusOK)
	if !head {
		_, _ = w.Write(content)
	}
}

func (h *Handler) blobAvailableInRepo(repoKey, digest string) (bool, error) {
	linked, err := h.Store.ACRBlobLinkedToRepo(repoKey, digest)
	if err != nil {
		return false, err
	}
	if linked {
		return true, nil
	}
	// Legacy images seeded before repo-scoped links existed still resolve from
	// manifests stored in the same repository.
	rows, err := h.Store.ListACRManifestRows(repoKey)
	if err != nil {
		return false, err
	}
	seen := map[string]struct{}{}
	for _, row := range rows {
		if _, ok := seen[row.Digest]; ok {
			continue
		}
		seen[row.Digest] = struct{}{}
		for _, ref := range manifestReferencedDigests(row.Content) {
			if ref == digest {
				return true, nil
			}
		}
	}
	return false, nil
}

func (h *Handler) putManifest(w http.ResponseWriter, r *http.Request, name, reference string) {
	if !h.authorizeV2(w, r, name, capPush, false) {
		return
	}
	if !validRepoName(name) || strings.TrimSpace(reference) == "" {
		writeRegistryError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository or reference")
		return
	}
	reference = strings.TrimSpace(reference)
	isDigestRef := strings.HasPrefix(reference, "sha256:")
	if isDigestRef {
		if !validDigest(reference) {
			writeRegistryError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid digest reference")
			return
		}
	} else if !validTag(reference) {
		writeRegistryError(w, http.StatusBadRequest, "TAG_INVALID", "invalid tag reference")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxV2Body+1))
	if err != nil {
		writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "could not read manifest")
		return
	}
	if len(body) > maxV2Body {
		writeRegistryError(w, http.StatusRequestEntityTooLarge, "SIZE_INVALID", "manifest too large")
		return
	}
	var probe map[string]any
	if err := json.Unmarshal(body, &probe); err != nil || probe == nil {
		writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "manifest is not a JSON object")
		return
	}
	if schema, ok := probe["schemaVersion"]; !ok || !jsonNumberEquals(schema, 2) {
		writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "manifest schemaVersion must be 2")
		return
	}
	digest := sha256Digest(body)
	if isDigestRef && reference != digest {
		writeRegistryError(w, http.StatusBadRequest, "DIGEST_INVALID", "manifest digest does not match reference")
		return
	}
	media := strings.TrimSpace(r.Header.Get("Content-Type"))
	if media == "" {
		media = defaultManifestType
	}
	storeName := h.registryManifestKey(r, name)
	for _, refDigest := range manifestReferencedDigests(body) {
		exists, err := h.Store.ACRBlobExists(refDigest)
		if err != nil {
			writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "blob lookup failed")
			return
		}
		if exists {
			_ = h.Store.LinkACRBlobRepo(storeName, refDigest)
		}
	}
	if err := h.Store.PutACRManifest(storeName, reference, digest, body, media); err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "could not store manifest")
		return
	}
	if reference != digest {
		if err := h.Store.PutACRManifest(storeName, digest, digest, body, media); err != nil {
			writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "could not store manifest digest")
			return
		}
	}
	w.Header().Set("Location", "/v2/"+name+"/manifests/"+digest)
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) getManifest(w http.ResponseWriter, r *http.Request, name, reference string, head bool) {
	if !h.authorizeV2(w, r, name, capPull, false) {
		return
	}
	if !validRepoName(name) || strings.TrimSpace(reference) == "" {
		writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	content, digest, media, ok, err := h.Store.GetACRManifest(h.registryManifestKey(r, name), strings.TrimSpace(reference))
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "manifest lookup failed")
		return
	}
	if !ok {
		writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	if media == "" {
		media = defaultManifestType
	}
	w.Header().Set("Content-Type", media)
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", strconv.Itoa(len(content)))
	w.WriteHeader(http.StatusOK)
	if !head {
		_, _ = w.Write(content)
	}
}

func (h *Handler) deleteManifest(w http.ResponseWriter, r *http.Request, name, reference string) {
	if !h.authorizeV2(w, r, name, capPush, false) {
		return
	}
	if !validRepoName(name) || strings.TrimSpace(reference) == "" {
		writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	found, err := h.Store.DeleteACRManifest(h.registryManifestKey(r, name), strings.TrimSpace(reference))
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "manifest delete failed")
		return
	}
	if !found {
		writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) serveTagsList(w http.ResponseWriter, r *http.Request, name string) {
	if !validRepoName(name) {
		writeRegistryError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	repoKey := h.registryManifestKey(r, name)
	exists, err := h.Store.ACRRepoExists(repoKey)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "repository lookup failed")
		return
	}
	if !exists {
		writeRegistryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known")
		return
	}
	tags, err := h.Store.ListACRTags(repoKey)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "tag lookup failed")
		return
	}
	page, next := paginateStrings(tags, r.URL.Query().Get("n"), r.URL.Query().Get("last"))
	if next != "" {
		w.Header().Set("Link", "</v2/"+name+"/tags/list?"+next+">; rel=\"next\"")
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "tags": page})
}

func (h *Handler) serveV2Catalog(w http.ResponseWriter, r *http.Request) {
	repos, err := h.registryRepositories(r)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "catalog lookup failed")
		return
	}
	page, next := paginateStrings(repos, r.URL.Query().Get("n"), r.URL.Query().Get("last"))
	if next != "" {
		w.Header().Set("Link", "</v2/_catalog?"+next+">; rel=\"next\"")
	}
	writeJSON(w, http.StatusOK, map[string]any{"repositories": page})
}

func (h *Handler) serveReferrers(w http.ResponseWriter, r *http.Request, name, digest string) {
	if !validRepoName(name) {
		writeRegistryError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	if !validDigest(digest) {
		writeRegistryError(w, http.StatusBadRequest, "DIGEST_INVALID", "invalid subject digest")
		return
	}
	repoKey := h.registryManifestKey(r, name)
	rows, err := h.Store.ListACRManifestRows(repoKey)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "referrers lookup failed")
		return
	}
	artifactFilter := strings.TrimSpace(r.URL.Query().Get("artifactType"))
	type desc struct {
		MediaType    string         `json:"mediaType"`
		Digest       string         `json:"digest"`
		Size         int            `json:"size"`
		ArtifactType string         `json:"artifactType,omitempty"`
		Annotations  map[string]any `json:"annotations,omitempty"`
	}
	seen := map[string]struct{}{}
	manifests := make([]desc, 0)
	for _, row := range rows {
		if row.Reference != row.Digest {
			continue
		}
		if _, ok := seen[row.Digest]; ok {
			continue
		}
		seen[row.Digest] = struct{}{}
		var probe struct {
			Subject struct {
				Digest string `json:"digest"`
			} `json:"subject"`
			ArtifactType string         `json:"artifactType"`
			Annotations  map[string]any `json:"annotations"`
			Config       struct {
				MediaType string `json:"mediaType"`
			} `json:"config"`
		}
		if json.Unmarshal(row.Content, &probe) != nil || probe.Subject.Digest != digest {
			continue
		}
		artType := probe.ArtifactType
		if artType == "" {
			artType = probe.Config.MediaType
		}
		if artifactFilter != "" && artType != artifactFilter {
			continue
		}
		manifests = append(manifests, desc{
			MediaType:    row.MediaType,
			Digest:       row.Digest,
			Size:         len(row.Content),
			ArtifactType: artType,
			Annotations:  probe.Annotations,
		})
	}
	w.Header().Set("Content-Type", ociIndexType)
	writeJSON(w, http.StatusOK, map[string]any{
		"schemaVersion": 2,
		"mediaType":     ociIndexType,
		"manifests":     manifests,
	})
}

func (h *Handler) oauth2Token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(distributionAPIHeader, distributionAPIVersion)
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
	}
	service := canonicalRequestedService(firstNonEmpty(r.URL.Query().Get("service"), formValue(r, "service")), r)
	if !registryServiceAllowed(service, r) {
		writeRegistryError(w, http.StatusBadRequest, "DENIED", "service must match the container registry")
		return
	}
	scopeRaw := firstNonEmpty(r.URL.Query().Get("scope"), formValue(r, "scope"))
	scopes, scopesOK := parseRegistryScopes(scopeRaw)
	if !scopesOK {
		writeRegistryError(w, http.StatusBadRequest, "DENIED", "invalid scope requested")
		return
	}
	principal, refreshService, ok := h.principalForTokenRequest(r)
	if !ok {
		writeRegistryUnauthorized(w, r, scopeChallenge(scopeRaw))
		return
	}
	if !principal.AllowsRegistry() {
		writeRegistryError(w, http.StatusForbidden, "DENIED", "token audience is not allowed for registry")
		return
	}
	if refreshService != "" && !servicesCompatible(refreshService, service, r) {
		writeRegistryError(w, http.StatusBadRequest, "DENIED", "refresh token is not valid for this service")
		return
	}
	registryName := h.resolveRegistryName(r, "")
	grantedAccess, status, msg := h.authorizeTokenScopes(principal, scopes, registryName)
	if status != 0 {
		writeRegistryError(w, status, "DENIED", msg)
		return
	}
	token, expiresIn, err := h.mintRegistryAccessToken(principal, service, registryName, grantedAccess)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "could not issue access token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":        token,
		"access_token": token,
		"expires_in":   expiresIn,
		"issued_at":    time.Now().UTC().Format(time.RFC3339),
	})
}

func (h *Handler) oauth2Exchange(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(distributionAPIHeader, distributionAPIVersion)
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	if err := r.ParseForm(); err != nil {
		writeRegistryError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid form body")
		return
	}
	grant := strings.TrimSpace(r.Form.Get("grant_type"))
	if grant != "" && grant != "access_token" {
		writeRegistryError(w, http.StatusBadRequest, "DENIED", "grant_type must be access_token")
		return
	}
	accessToken := strings.TrimSpace(r.Form.Get("access_token"))
	if accessToken == "" {
		accessToken = bearerToken(r)
	}
	if accessToken == "" {
		writeRegistryError(w, http.StatusUnauthorized, "UNAUTHORIZED", "access_token is required")
		return
	}
	service := canonicalRequestedService(firstNonEmpty(r.Form.Get("service"), r.URL.Query().Get("service")), r)
	if !registryServiceAllowed(service, r) {
		writeRegistryError(w, http.StatusBadRequest, "DENIED", "service must match the container registry")
		return
	}
	if h.Auth == nil {
		writeRegistryError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
		return
	}
	p, err := h.Auth.AuthenticateToken(accessToken)
	if err != nil {
		writeRegistryError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid access token")
		return
	}
	if !p.AllowsRegistry() {
		writeRegistryError(w, http.StatusForbidden, "DENIED", "token audience is not allowed for registry")
		return
	}
	registryName := h.resolveRegistryName(r, "")
	refresh, expiresIn, err := h.mintRegistryRefreshToken(p, service, registryName)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "could not issue refresh token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"refresh_token": refresh,
		"expires_in":    expiresIn,
	})
}

func formValue(r *http.Request, key string) string {
	if r == nil {
		return ""
	}
	if r.Form == nil {
		_ = r.ParseForm()
	}
	return r.Form.Get(key)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func bearerToken(r *http.Request) string {
	raw := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if strings.HasPrefix(raw, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(raw, prefix))
	}
	return ""
}

func (h *Handler) principalForTokenRequest(r *http.Request) (authn.Principal, string, bool) {
	if strings.EqualFold(strings.TrimSpace(formValue(r, "grant_type")), "password") {
		if p, ok := h.principalForPasswordGrant(r); ok {
			return p, "", true
		}
		return authn.Principal{}, "", false
	}
	if refresh := strings.TrimSpace(formValue(r, "refresh_token")); refresh != "" {
		sub, svc, ok := h.verifyRefreshToken(refresh)
		if !ok {
			return authn.Principal{}, "", false
		}
		return authn.Principal{ID: sub}, svc, true
	}
	if access := strings.TrimSpace(formValue(r, "access_token")); access != "" {
		if sub, svc, ok := h.verifyRefreshToken(access); ok {
			return authn.Principal{ID: sub}, svc, true
		}
		if h.Auth == nil {
			return authn.Principal{}, "", false
		}
		if p, err := h.Auth.AuthenticateToken(access); err == nil {
			return p, "", true
		}
		return authn.Principal{}, "", false
	}
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(raw, "Bearer ") {
		if h.Auth == nil {
			return authn.Principal{}, "", false
		}
		p, err := h.Auth.AuthenticateToken(bearerToken(r))
		if err != nil {
			return authn.Principal{}, "", false
		}
		return p, "", true
	}
	if _, pass, basic := parseBasic(raw); basic && pass != "" {
		if sub, svc, ok := h.verifyRefreshToken(pass); ok {
			return authn.Principal{ID: sub}, svc, true
		}
		if h.Auth == nil {
			return authn.Principal{}, "", false
		}
		if p, err := h.Auth.AuthenticateToken(pass); err == nil {
			return p, "", true
		}
	}
	return authn.Principal{}, "", false
}

func (h *Handler) principalForPasswordGrant(r *http.Request) (authn.Principal, bool) {
	if h == nil || h.Store == nil || r == nil {
		return authn.Principal{}, false
	}
	username := strings.TrimSpace(formValue(r, "username"))
	password := formValue(r, "password")
	if username == "" || password == "" {
		return authn.Principal{}, false
	}
	row, ok, err := h.lookupRegistryForPasswordGrant(r)
	if err != nil || !ok {
		return authn.Principal{}, false
	}
	var props map[string]any
	_ = json.Unmarshal([]byte(row.PropertiesJSON), &props)
	if enabled, _ := props["adminUserEnabled"].(bool); !enabled {
		return authn.Principal{}, false
	}
	adminUser, p1, p2 := h.Store.ACRAdminPasswords(row.Name)
	userOK := subtle.ConstantTimeCompare([]byte(strings.ToLower(username)), []byte(adminUser)) == 1
	pass1 := subtle.ConstantTimeCompare([]byte(password), []byte(p1)) == 1
	pass2 := subtle.ConstantTimeCompare([]byte(password), []byte(p2)) == 1
	if !userOK || !(pass1 || pass2) {
		return authn.Principal{}, false
	}
	return authn.Principal{ID: acrAdminPrincipalPrefix + row.Name}, true
}

func (h *Handler) lookupRegistryForPasswordGrant(r *http.Request) (store.ProviderResource, bool, error) {
	names, err := h.Store.ListACRRegistryNames()
	if err != nil {
		return store.ProviderResource{}, false, err
	}
	candidates := make([]string, 0, 3)
	addHostCandidate := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if strings.Contains(raw, "://") {
			if u, err := url.Parse(raw); err == nil && u.Host != "" {
				raw = u.Host
			}
		}
		if hn, _, err := net.SplitHostPort(raw); err == nil {
			raw = hn
		}
		raw = strings.TrimSuffix(strings.ToLower(raw), ".")
		if raw == "" {
			return
		}
		if first := strings.SplitN(raw, ".", 2)[0]; first != "" {
			candidates = append(candidates, first)
		}
	}
	addHostCandidate(r.Host)
	addHostCandidate(formValue(r, "service"))
	for _, cand := range candidates {
		for _, name := range names {
			if strings.EqualFold(cand, name) {
				row, ok, err := h.Store.GetProviderResourceByName(providerKey, name)
				return row, ok, err
			}
		}
	}
	if name := h.resolveRegistryName(r, ""); name != "" {
		for _, n := range names {
			if strings.EqualFold(n, name) {
				row, ok, err := h.Store.GetProviderResourceByName(providerKey, n)
				return row, ok, err
			}
		}
	}
	return store.ProviderResource{}, false, nil
}

func isACRAdminPrincipal(p authn.Principal) bool {
	return strings.HasPrefix(p.ID, acrAdminPrincipalPrefix) && len(p.ID) > len(acrAdminPrincipalPrefix)
}

func recognizedRegistryServiceHost(raw string) bool {
	host := normalizeService(raw)
	if host == "" {
		return false
	}
	if strings.Contains(host, "://") {
		if parsed, err := url.Parse(host); err == nil {
			host = parsed.Host
		}
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = strings.Trim(h, "[]")
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.Trim(host, "[]")
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	for _, suffix := range []string{".azurecr.io", ".containerregistry.azure.net"} {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	for _, suffix := range []string{".nip.io", ".sslip.io", ".xip.io"} {
		if strings.HasSuffix(host, suffix) && registryNameFromHost(host) != "" {
			return true
		}
	}
	for _, suffix := range []string{".localtest.me", ".lvh.me"} {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return host == authn.AudienceACRService
}

func effectiveRequestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	if forwarded := firstHeaderValue(r.Header.Get("X-Forwarded-Host")); forwarded != "" {
		return forwarded
	}
	return strings.TrimSpace(r.Host)
}

func firstHeaderValue(raw string) string {
	if i := strings.IndexByte(raw, ','); i >= 0 {
		raw = raw[:i]
	}
	return strings.TrimSpace(raw)
}

func isInternalRegistryLoopback(raw string) bool {
	host := normalizeService(raw)
	if host == "" {
		return false
	}
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	if port != "4599" {
		return false
	}
	h = strings.Trim(h, "[]")
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// requestService returns the canonical service name for the request origin.
// Recognized registry hosts keep their host name; unknown dynamic hosts and
// the internal loopback listener fall back to the ACR service name instead of
// reflecting arbitrary Host headers into signed token claims.
func requestService(r *http.Request) string {
	host := effectiveRequestHost(r)
	if host == "" || isInternalRegistryLoopback(host) || !recognizedRegistryServiceHost(host) {
		return authn.AudienceACRService
	}
	return normalizeService(host)
}

func canonicalRequestedService(service string, r *http.Request) string {
	svc := normalizeService(service)
	if svc == "" {
		return requestService(r)
	}
	host := normalizeService(effectiveRequestHost(r))
	if host != "" && svc == host && (isInternalRegistryLoopback(host) || !recognizedRegistryServiceHost(host)) {
		return requestService(r)
	}
	return svc
}

func registryServiceAllowed(service string, r *http.Request) bool {
	svc := normalizeService(service)
	if svc == "" {
		return false
	}
	requestSvc := requestService(r)
	if svc == requestSvc {
		return true
	}
	if svc != authn.AudienceACRService && svc != normalizeService(authn.AudienceACR) && !recognizedRegistryServiceHost(svc) {
		return false
	}
	host := effectiveRequestHost(r)
	if host == "" || !recognizedRegistryServiceHost(host) || isInternalRegistryLoopback(host) {
		return svc == requestSvc
	}
	hostSvc := normalizeService(host)
	if svc == hostSvc {
		return true
	}
	if svcName, hostName := registryNameFromHost(svc), registryNameFromHost(hostSvc); svcName != "" && hostName != "" && strings.EqualFold(svcName, hostName) {
		return true
	}
	return svc == authn.AudienceACRService || svc == normalizeService(authn.AudienceACR)
}

func registryServiceAllowedFor(service string, r *http.Request) bool {
	return registryServiceAllowed(service, r)
}

func normalizeService(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			raw = u.Host
		}
	}
	raw = strings.TrimSuffix(raw, "/")
	raw = strings.TrimSpace(raw)
	return strings.ToLower(raw)
}

func servicesCompatible(tokenService, requestSvc string, r *http.Request) bool {
	a := normalizeService(tokenService)
	b := normalizeService(requestSvc)
	if a == "" || b == "" || a == b {
		return true
	}
	if a == authn.AudienceACRService || b == authn.AudienceACRService {
		return true
	}
	host := normalizeService(requestService(r))
	if a == host || b == host {
		return true
	}
	if aName, bName := registryNameFromHost(a), registryNameFromHost(b); aName != "" && bName != "" && strings.EqualFold(aName, bName) {
		return true
	}
	if hostName := registryNameFromHost(host); hostName != "" {
		if aName := registryNameFromHost(a); aName != "" && strings.EqualFold(aName, hostName) {
			return true
		}
		if bName := registryNameFromHost(b); bName != "" && strings.EqualFold(bName, hostName) {
			return true
		}
	}
	return false
}

func registryServiceHostMatches(service, host string) bool {
	a := normalizeService(service)
	b := normalizeService(host)
	if a == "" || b == "" || a == b || a == authn.AudienceACRService || b == authn.AudienceACRService {
		return true
	}
	if aName, bName := registryNameFromHost(a), registryNameFromHost(b); aName != "" && bName != "" && strings.EqualFold(aName, bName) {
		return true
	}
	return false
}

func scopeChallenge(scopeRaw string) string {
	if strings.TrimSpace(scopeRaw) == "" {
		return ""
	}
	scopes, ok := parseRegistryScopes(scopeRaw)
	if !ok || len(scopes) == 0 {
		return ""
	}
	parts := make([]string, 0, len(scopes))
	for _, sc := range scopes {
		parts = append(parts, sc.String())
	}
	return strings.Join(parts, " ")
}

type registryScope struct {
	kind    string
	name    string
	actions []string
}

func (s registryScope) String() string {
	return s.kind + ":" + s.name + ":" + strings.Join(s.actions, ",")
}

func parseRegistryScopes(raw string) ([]registryScope, bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return nil, true
	}
	out := make([]registryScope, 0, len(fields))
	for _, field := range fields {
		parts := strings.SplitN(field, ":", 3)
		if len(parts) != 3 {
			return nil, false
		}
		kind := strings.ToLower(strings.TrimSpace(parts[0]))
		name := strings.TrimSpace(parts[1])
		actionRaw := strings.TrimSpace(parts[2])
		if name == "" || actionRaw == "" {
			return nil, false
		}
		var actions []string
		for _, a := range strings.Split(actionRaw, ",") {
			a = strings.ToLower(strings.TrimSpace(a))
			if a == "" {
				return nil, false
			}
			actions = append(actions, a)
		}
		switch kind {
		case "repository":
			if !validRepoName(name) {
				return nil, false
			}
			for _, a := range actions {
				switch a {
				case "pull", "push", "metadata_read", "metadata_write", "delete", "deleted_read", "deleted_restore":
				default:
					return nil, false
				}
			}
		case "registry":
			if !strings.EqualFold(name, "catalog") {
				return nil, false
			}
			for _, a := range actions {
				switch a {
				case "*", "catalog", "deleted_catalog":
				default:
					return nil, false
				}
			}
		default:
			return nil, false
		}
		out = append(out, registryScope{kind: kind, name: name, actions: actions})
	}
	return out, true
}

func (h *Handler) authorizeTokenScopes(p authn.Principal, scopes []registryScope, registryName string) ([]map[string]any, int, string) {
	access := make([]map[string]any, 0, len(scopes))
	for _, sc := range scopes {
		switch sc.kind {
		case "repository":
			needPull, needPush := false, false
			for _, a := range sc.actions {
				switch a {
				case "pull", "metadata_read", "deleted_read":
					needPull = true
				case "push", "metadata_write", "delete", "deleted_restore":
					needPush = true
				}
			}
			if needPull && !h.principalCan(p, registryName, "Microsoft.ContainerRegistry/registries/pull/read") {
				return nil, http.StatusForbidden, "insufficient permissions for requested scope"
			}
			if needPush && !h.principalCan(p, registryName, "Microsoft.ContainerRegistry/registries/push/write") {
				return nil, http.StatusForbidden, "insufficient permissions for requested scope"
			}
			access = append(access, map[string]any{
				"type":    "repository",
				"name":    sc.name,
				"actions": sc.actions,
			})
		case "registry":
			if !h.principalCan(p, registryName, "Microsoft.ContainerRegistry/registries/catalog/read") {
				return nil, http.StatusForbidden, "insufficient permissions for requested scope"
			}
			access = append(access, map[string]any{
				"type":    "registry",
				"name":    "catalog",
				"actions": sc.actions,
			})
		}
	}
	return access, 0, ""
}

func (h *Handler) principalCan(p authn.Principal, registryName, action string) bool {
	if p.IsRoot || h.principalIsRoot(p) || isACRAdminPrincipal(p) {
		return true
	}
	if h.Authz == nil {
		return false
	}
	ok, err := h.Authz.Evaluate(p.ID, p.IsRoot, action, h.authzScopeForRegistry(registryName))
	return err == nil && ok
}

func (h *Handler) authzScopeForRegistry(registryName string) string {
	if registryName != "" && h.Store != nil {
		if row, ok, err := h.Store.GetProviderResourceByName(providerKey, registryName); err == nil && ok {
			return "/subscriptions/" + row.SubscriptionID + "/resourceGroups/" + row.ResourceGroup +
				"/providers/Microsoft.ContainerRegistry/registries/" + row.Name
		}
	}
	return "/subscriptions/" + h.defaultSubscription()
}

func (h *Handler) mintRegistryAccessToken(p authn.Principal, service, registryName string, access []map[string]any) (string, int, error) {
	const expiresIn = 3600
	exp := time.Now().UTC().Add(time.Duration(expiresIn) * time.Second)
	kid, priv, err := h.Store.EnsureEntraSigningKey()
	if err != nil {
		return "", 0, err
	}
	now := time.Now().UTC()
	claims := map[string]any{
		"aud":     authn.AudienceACR,
		"iss":     "https://" + normalizeService(service) + "/oauth2/token",
		"iat":     now.Unix(),
		"nbf":     now.Unix(),
		"exp":     exp.Unix(),
		"sub":     p.ID,
		"oid":     p.ID,
		"purpose": "acr_access",
		"service": normalizeService(service),
		"access":  access,
	}
	if registryName != "" {
		claims["registry"] = registryName
	}
	token, err := authn.EncodeRS256JWT(priv, kid, claims)
	if err != nil {
		return "", 0, err
	}
	if err := h.Store.PutAccessToken(authn.HashToken(token), p.ID, exp); err != nil {
		return "", 0, err
	}
	return token, expiresIn, nil
}

func (h *Handler) mintRegistryRefreshToken(p authn.Principal, service, registryName string) (string, int, error) {
	const expiresIn = 3600
	now := time.Now().UTC()
	exp := now.Add(time.Duration(expiresIn) * time.Second)
	kid, priv, err := h.Store.EnsureEntraSigningKey()
	if err != nil {
		return "", 0, err
	}
	claims := map[string]any{
		"aud":     authn.AudienceACR,
		"iss":     "https://" + normalizeService(service) + "/oauth2/token",
		"iat":     now.Unix(),
		"nbf":     now.Unix(),
		"exp":     exp.Unix(),
		"sub":     p.ID,
		"oid":     p.ID,
		"purpose": "acr_refresh",
		"service": normalizeService(service),
	}
	if registryName != "" {
		claims["registry"] = registryName
	}
	refresh, err := authn.EncodeRS256JWT(priv, kid, claims)
	if err != nil {
		return "", 0, err
	}
	return refresh, expiresIn, nil
}

func (h *Handler) verifyRefreshToken(raw string) (string, string, bool) {
	if h.Store == nil || strings.TrimSpace(raw) == "" {
		return "", "", false
	}
	_, priv, err := h.Store.EnsureEntraSigningKey()
	if err != nil {
		return "", "", false
	}
	claims, err := authn.VerifyRS256JWT(&priv.PublicKey, raw, time.Now())
	if err != nil {
		return "", "", false
	}
	if s, _ := claims["purpose"].(string); s != "acr_refresh" {
		return "", "", false
	}
	sub, _ := claims["sub"].(string)
	if strings.TrimSpace(sub) == "" {
		return "", "", false
	}
	svc, _ := claims["service"].(string)
	return sub, svc, true
}

func (h *Handler) authorizeV2(w http.ResponseWriter, r *http.Request, repo string, cap v2Capability, ping bool) bool {
	p, err := h.authenticateRegistry(r)
	if err != nil {
		writeRegistryUnauthorized(w, r, challengeScopeFor(repo, cap))
		return false
	}
	if !p.AllowsRegistry() {
		writeRegistryError(w, http.StatusForbidden, "DENIED", "token audience is not allowed for registry")
		return false
	}
	registryName := h.resolveRegistryName(r, repo)
	if claims, scoped := registryAccessClaims(r); scoped {
		if !claimsAllow(claims, repo, cap, registryName) {
			writeRegistryError(w, http.StatusForbidden, "DENIED", "access denied")
			return false
		}
	}
	if ping {
		if p.IsRoot || h.principalIsRoot(p) || isACRAdminPrincipal(p) {
			return true
		}
		// A scoped registry token was already authorized when issued. Direct
		// AAD bearer pings still require pull on the registry named by Host.
		if _, scoped := registryAccessClaims(r); scoped {
			return true
		}
		if h.Authz == nil {
			writeRegistryError(w, http.StatusForbidden, "DENIED", "access denied")
			return false
		}
		authzRegistry := registryNameFromHost(effectiveRequestHost(r))
		if authzRegistry == "" {
			writeRegistryError(w, http.StatusForbidden, "DENIED", "access denied")
			return false
		}
		ok, err := h.Authz.Evaluate(p.ID, p.IsRoot, "Microsoft.ContainerRegistry/registries/pull/read", h.authzScopeForRegistry(authzRegistry))
		if err != nil {
			writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "authorization failed")
			return false
		}
		if !ok {
			writeRegistryError(w, http.StatusForbidden, "DENIED", "access denied")
			return false
		}
		return true
	}
	if p.IsRoot || h.principalIsRoot(p) || isACRAdminPrincipal(p) {
		return true
	}
	if h.Authz == nil {
		writeRegistryError(w, http.StatusForbidden, "DENIED", "access denied")
		return false
	}
	action := "Microsoft.ContainerRegistry/registries/pull/read"
	switch cap {
	case capPush:
		action = "Microsoft.ContainerRegistry/registries/push/write"
	case capCatalog:
		action = "Microsoft.ContainerRegistry/registries/catalog/read"
	}
	ok, err := h.Authz.Evaluate(p.ID, p.IsRoot, action, h.authzScopeForRegistry(registryName))
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "authorization failed")
		return false
	}
	if !ok {
		writeRegistryError(w, http.StatusForbidden, "DENIED", "access denied")
		return false
	}
	return true
}

func challengeScopeFor(repo string, cap v2Capability) string {
	switch cap {
	case capCatalog:
		return "registry:catalog:*"
	case capPush:
		if repo != "" {
			return "repository:" + sanitizeScopeName(repo) + ":pull,push"
		}
	case capPull:
		if repo != "" {
			return "repository:" + sanitizeScopeName(repo) + ":pull"
		}
	}
	return ""
}

type accessClaims struct {
	Access   []accessEntry
	Registry string
}

type accessEntry struct {
	Type    string
	Name    string
	Actions []string
}

func registryAccessClaims(r *http.Request) (accessClaims, bool) {
	token := tokenForClaims(r)
	if token == "" {
		return accessClaims{}, false
	}
	_, rawClaims, err := authn.DecodeJWTUnverified(token)
	if err != nil {
		return accessClaims{}, false
	}
	if purpose, _ := rawClaims["purpose"].(string); purpose != "acr_access" {
		return accessClaims{}, false
	}
	out := accessClaims{}
	if reg, _ := rawClaims["registry"].(string); reg != "" {
		out.Registry = reg
	}
	if rawAccess, ok := rawClaims["access"].([]any); ok {
		for _, item := range rawAccess {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			entry := accessEntry{}
			entry.Type, _ = m["type"].(string)
			entry.Name, _ = m["name"].(string)
			if arr, ok := m["actions"].([]any); ok {
				for _, a := range arr {
					if s, ok := a.(string); ok {
						entry.Actions = append(entry.Actions, strings.ToLower(s))
					}
				}
			}
			out.Access = append(out.Access, entry)
		}
	}
	return out, true
}

func tokenForClaims(r *http.Request) string {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(raw, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(raw, "Bearer "))
	}
	if _, pass, ok := parseBasic(raw); ok {
		return pass
	}
	return ""
}

func claimsAllow(c accessClaims, repo string, cap v2Capability, registryName string) bool {
	if c.Registry != "" && registryName != "" && !strings.EqualFold(c.Registry, registryName) {
		return false
	}
	if cap == capCatalog {
		for _, e := range c.Access {
			if e.Type != "registry" || e.Name != "catalog" {
				continue
			}
			for _, a := range e.Actions {
				if a == "*" || a == "catalog" || a == "deleted_catalog" {
					return true
				}
			}
		}
		return false
	}
	if repo == "" {
		return true
	}
	var allowed []string
	switch cap {
	case capPull:
		allowed = []string{"pull", "metadata_read", "deleted_read", "*"}
	case capPush:
		allowed = []string{"push", "metadata_write", "delete", "deleted_restore", "*"}
	}
	for _, e := range c.Access {
		if e.Type != "repository" || e.Name != repo {
			continue
		}
		for _, a := range e.Actions {
			for _, want := range allowed {
				if a == want {
					return true
				}
			}
		}
	}
	return false
}

func (h *Handler) authenticateRegistry(r *http.Request) (authn.Principal, error) {
	if h.Auth == nil {
		return authn.Principal{}, authn.ErrUnauthenticated
	}
	p, err := h.Auth.AuthenticateRequest(r)
	if err == nil {
		return p, nil
	}
	_, pass, ok := parseBasic(r.Header.Get("Authorization"))
	if !ok || pass == "" {
		return authn.Principal{}, authn.ErrUnauthenticated
	}
	return h.Auth.AuthenticateToken(pass)
}

func (h *Handler) principalIsRoot(p authn.Principal) bool {
	if h == nil || h.Auth == nil || p.ID == "" {
		return false
	}
	rootID := h.Auth.RootClientID
	if rootID == "" {
		rootID = "root"
	}
	return p.ID == rootID
}

func (h *Handler) registryManifestKey(r *http.Request, name string) string {
	registry := h.resolveRegistryName(r, name)
	if registry == "" {
		return name
	}
	return registry + "\x00" + name
}

func (h *Handler) resolveRegistryName(r *http.Request, repo string) string {
	if host := effectiveRequestHost(r); host != "" {
		if name := registryNameFromHost(host); name != "" {
			return name
		}
	}
	if h != nil && h.Store != nil {
		names, err := h.Store.ListACRRegistryNames()
		if err == nil && len(names) > 0 {
			if len(names) == 1 {
				return names[0]
			}
			if repo != "" {
				first := firstPathSegment(repo)
				for _, n := range names {
					if n == first {
						return n
					}
				}
				return first
			}
			return names[0]
		}
	}
	if repo != "" {
		return firstPathSegment(repo)
	}
	return ""
}

func firstPathSegment(name string) string {
	if i := strings.IndexByte(name, '/'); i > 0 {
		return name[:i]
	}
	return name
}

func registryNameFromHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = strings.Trim(h, "[]")
	}
	host = strings.TrimSuffix(host, ".")
	for _, suffix := range []string{".azurecr.io", ".containerregistry.azure.net"} {
		if strings.HasSuffix(host, suffix) {
			prefix := strings.TrimSuffix(host, suffix)
			if prefix != "" && !strings.ContainsAny(prefix, "/.") {
				return prefix
			}
		}
	}
	// Azure CLI cloud registration can point the ACR login-server suffix at a
	// challenge wildcard DNS name such as ironvale.127.0.0.1.nip.io:32804.
	// Resolve the first label only when the remainder is a real embedded IP.
	for _, suffix := range []string{".nip.io", ".sslip.io", ".xip.io"} {
		if !strings.HasSuffix(host, suffix) {
			continue
		}
		prefix := strings.TrimSuffix(host, suffix)
		parts := strings.Split(prefix, ".")
		if len(parts) < 2 {
			return ""
		}
		name := parts[0]
		if !validRegistryHostLabel(name) {
			return ""
		}
		if embeddedHostIP(strings.Join(parts[1:], ".")) {
			return name
		}
		return ""
	}
	return ""
}

func validRegistryHostLabel(label string) bool {
	if label == "" || len(label) > 50 {
		return false
	}
	for _, r := range label {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			continue
		}
		return false
	}
	return true
}

func embeddedHostIP(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if ip := net.ParseIP(raw); ip != nil && ip.To4() != nil {
		return true
	}
	// nip.io/sslip.io also accept dashed IPv4 labels such as 127-0-0-1.
	if strings.Contains(raw, "-") && !strings.Contains(raw, ".") {
		candidate := strings.ReplaceAll(raw, "-", ".")
		if ip := net.ParseIP(candidate); ip != nil && ip.To4() != nil {
			return true
		}
	}
	return false
}

func (h *Handler) registryRepositories(r *http.Request) ([]string, error) {
	keys, err := h.Store.ListACRRepositoryKeys()
	if err != nil {
		return nil, err
	}
	registry := h.resolveRegistryName(r, "")
	prefix := ""
	if registry != "" {
		prefix = registry + "\x00"
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		name := key
		if prefix != "" {
			if !strings.HasPrefix(key, prefix) {
				continue
			}
			name = strings.TrimPrefix(key, prefix)
		} else if i := strings.IndexByte(name, 0); i >= 0 {
			name = name[i+1:]
		}
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out, nil
}

func paginateStrings(items []string, rawN, last string) ([]string, string) {
	sorted := append([]string(nil), items...)
	sort.Strings(sorted)
	if last != "" {
		filtered := make([]string, 0, len(sorted))
		for _, item := range sorted {
			if item > last {
				filtered = append(filtered, item)
			}
		}
		sorted = filtered
	}
	n := 0
	if parsed, err := strconv.Atoi(strings.TrimSpace(rawN)); err == nil && parsed > 0 {
		n = parsed
	}
	if n <= 0 || n >= len(sorted) {
		if len(sorted) == 0 {
			return []string{}, ""
		}
		return sorted, ""
	}
	page := sorted[:n]
	next := "n=" + strconv.Itoa(n) + "&last=" + url.QueryEscape(page[len(page)-1])
	return page, next
}

func (h *Handler) serveACRV1(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(distributionAPIHeader, distributionAPIVersion)
	rest := strings.TrimPrefix(r.URL.Path, "/acr/v1/")
	if rest == "_catalog" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
			return
		}
		if !h.authorizeV2(w, r, "", capCatalog, false) {
			return
		}
		repos, err := h.registryRepositories(r)
		if err != nil {
			writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "catalog lookup failed")
			return
		}
		page, next := paginateStrings(repos, r.URL.Query().Get("n"), r.URL.Query().Get("last"))
		if next != "" {
			w.Header().Set("Link", "</acr/v1/_catalog?"+next+">; rel=\"next\"")
		}
		writeJSON(w, http.StatusOK, map[string]any{"repositories": page})
		return
	}
	tagIdx := strings.LastIndex(rest, "/_tags")
	manIdx := strings.LastIndex(rest, "/_manifests")
	switch {
	case tagIdx > 0 && (manIdx < 0 || tagIdx > manIdx):
		repo := rest[:tagIdx]
		ref := strings.TrimPrefix(rest[tagIdx+len("/_tags"):], "/")
		h.serveACRV1Tags(w, r, repo, ref)
	case manIdx > 0:
		repo := rest[:manIdx]
		ref := strings.TrimPrefix(rest[manIdx+len("/_manifests"):], "/")
		h.serveACRV1Manifests(w, r, repo, ref)
	default:
		writeRegistryError(w, http.StatusNotFound, "NAME_UNKNOWN", "repository name not known")
	}
}

func (h *Handler) serveACRV1Tags(w http.ResponseWriter, r *http.Request, repo, tag string) {
	if !validRepoName(repo) {
		writeRegistryError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	if !h.authorizeV2(w, r, repo, capPull, false) {
		return
	}
	repoKey := h.registryManifestKey(r, repo)
	rows, err := h.Store.ListACRManifestRows(repoKey)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "tag lookup failed")
		return
	}
	tagMap := map[string]store.ACRManifestRow{}
	for _, row := range rows {
		if strings.HasPrefix(row.Reference, "sha256:") {
			continue
		}
		tagMap[row.Reference] = row
	}
	if tag != "" {
		row, ok := tagMap[tag]
		if !ok {
			writeRegistryError(w, http.StatusNotFound, "TAG_UNKNOWN", "tag unknown")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"registry":  h.resolveRegistryName(r, repo) + ".azurecr.io",
			"imageName": repo,
			"tag":       h.acrTagMetadata(r, repo, repoKey, row),
		})
		return
	}
	names := make([]string, 0, len(tagMap))
	for name := range tagMap {
		names = append(names, name)
	}
	sort.Strings(names)
	tags := make([]map[string]any, 0, len(names))
	for _, name := range names {
		tags = append(tags, h.acrTagMetadata(r, repo, repoKey, tagMap[name]))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"registry":  h.resolveRegistryName(r, repo) + ".azurecr.io",
		"imageName": repo,
		"tags":      tags,
	})
}

func (h *Handler) acrTagMetadata(r *http.Request, repo, repoKey string, row store.ACRManifestRow) map[string]any {
	info := h.acrManifestConfigInfo(row)
	created, updated := acrRowTimes(row, info.created)
	return map[string]any{
		"name":                 row.Reference,
		"digest":               row.Digest,
		"createdTime":          created,
		"lastUpdateTime":       updated,
		"signed":               h.acrManifestSigned(repoKey, row.Digest),
		"changeableAttributes": h.acrChangeableAttributes(r, repo),
	}
}

func (h *Handler) serveACRV1Manifests(w http.ResponseWriter, r *http.Request, repo, ref string) {
	if !validRepoName(repo) {
		writeRegistryError(w, http.StatusBadRequest, "NAME_INVALID", "invalid repository name")
		return
	}
	if r.Method == http.MethodDelete {
		if !h.authorizeV2(w, r, repo, capPush, false) {
			return
		}
		if ref == "" {
			writeRegistryError(w, http.StatusBadRequest, "MANIFEST_INVALID", "manifest reference is required")
			return
		}
		found, err := h.Store.DeleteACRManifest(h.registryManifestKey(r, repo), ref)
		if err != nil {
			writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "manifest delete failed")
			return
		}
		if !found {
			writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, DELETE")
		writeRegistryError(w, http.StatusMethodNotAllowed, "UNSUPPORTED", "method not allowed")
		return
	}
	if !h.authorizeV2(w, r, repo, capPull, false) {
		return
	}
	repoKey := h.registryManifestKey(r, repo)
	rows, err := h.Store.ListACRManifestRows(repoKey)
	if err != nil {
		writeRegistryError(w, http.StatusInternalServerError, "UNKNOWN", "manifest lookup failed")
		return
	}
	byDigest := map[string]map[string]any{}
	order := make([]string, 0)
	for _, row := range rows {
		if row.Reference == row.Digest {
			if _, ok := byDigest[row.Digest]; !ok {
				byDigest[row.Digest] = h.acrManifestMetadata(r, repo, repoKey, row)
				order = append(order, row.Digest)
			}
		} else if !strings.HasPrefix(row.Reference, "sha256:") {
			if m, ok := byDigest[row.Digest]; ok {
				if tags, ok := m["tags"].([]string); ok {
					m["tags"] = append(tags, row.Reference)
				}
			}
		}
	}
	// Tags may appear before their digest row depending on sorting; rebuild tags.
	for _, row := range rows {
		if row.Reference == row.Digest || strings.HasPrefix(row.Reference, "sha256:") {
			continue
		}
		m, ok := byDigest[row.Digest]
		if !ok {
			m = h.acrManifestMetadata(r, repo, repoKey, row)
			byDigest[row.Digest] = m
			order = append(order, row.Digest)
		}
		if tags, _ := m["tags"].([]string); tags == nil {
			m["tags"] = []string{row.Reference}
		} else if !containsString(tags, row.Reference) {
			m["tags"] = append(tags, row.Reference)
		}
	}
	sort.Strings(order)
	if ref != "" {
		row, digest, ok := findManifestRowForACR(rows, ref)
		if !ok {
			writeRegistryError(w, http.StatusNotFound, "MANIFEST_UNKNOWN", "manifest unknown")
			return
		}
		meta := h.acrManifestMetadata(r, repo, repoKey, row)
		meta["digest"] = digest
		tags := []string{}
		for _, r2 := range rows {
			if r2.Digest == digest && r2.Reference != r2.Digest && !strings.HasPrefix(r2.Reference, "sha256:") {
				tags = append(tags, r2.Reference)
			}
		}
		sort.Strings(tags)
		meta["tags"] = tags
		writeJSON(w, http.StatusOK, map[string]any{
			"registry":  h.resolveRegistryName(r, repo) + ".azurecr.io",
			"imageName": repo,
			"manifest":  meta,
		})
		return
	}
	manifests := make([]map[string]any, 0, len(order))
	for _, digest := range order {
		m := byDigest[digest]
		if _, ok := m["tags"].([]string); !ok {
			m["tags"] = []string{}
		}
		manifests = append(manifests, m)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"registry":  h.resolveRegistryName(r, repo) + ".azurecr.io",
		"imageName": repo,
		"manifests": manifests,
	})
}

type acrManifestConfigInfo struct {
	mediaType    string
	digest       string
	architecture string
	osName       string
	created      string
}

func (h *Handler) acrManifestConfigInfo(row store.ACRManifestRow) acrManifestConfigInfo {
	info := acrManifestConfigInfo{architecture: "amd64", osName: "linux"}
	if len(row.Content) == 0 {
		return info
	}
	var probe struct {
		Config struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
		} `json:"config"`
		Annotations map[string]string `json:"annotations"`
	}
	if json.Unmarshal(row.Content, &probe) != nil {
		return info
	}
	info.mediaType = probe.Config.MediaType
	info.digest = probe.Config.Digest
	if probe.Annotations != nil {
		info.created = strings.TrimSpace(probe.Annotations["org.opencontainers.image.created"])
	}
	if h != nil && h.Store != nil && strings.TrimSpace(info.digest) != "" {
		if content, _, ok, err := h.Store.GetACRBlob(info.digest); err == nil && ok && len(content) > 0 {
			var cfg struct {
				Architecture string `json:"architecture"`
				OS           string `json:"os"`
				Created      string `json:"created"`
			}
			if json.Unmarshal(content, &cfg) == nil {
				if strings.TrimSpace(cfg.Architecture) != "" {
					info.architecture = cfg.Architecture
				}
				if strings.TrimSpace(cfg.OS) != "" {
					info.osName = cfg.OS
				}
				if strings.TrimSpace(cfg.Created) != "" {
					info.created = strings.TrimSpace(cfg.Created)
				}
			}
		}
	}
	return info
}

func (h *Handler) acrManifestMetadata(r *http.Request, repo, repoKey string, row store.ACRManifestRow) map[string]any {
	info := h.acrManifestConfigInfo(row)
	created, updated := acrRowTimes(row, info.created)
	return map[string]any{
		"digest":               row.Digest,
		"imageSize":            len(row.Content),
		"createdTime":          created,
		"lastUpdateTime":       updated,
		"architecture":         info.architecture,
		"os":                   info.osName,
		"mediaType":            row.MediaType,
		"configMediaType":      info.mediaType,
		"tags":                 []string{},
		"signed":               h.acrManifestSigned(repoKey, row.Digest),
		"changeableAttributes": h.acrChangeableAttributes(r, repo),
	}
}

func parseACRTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func acrRowTimes(row store.ACRManifestRow, fallback string) (string, string) {
	created, cok := parseACRTime(row.CreatedAt)
	updated, uok := parseACRTime(row.UpdatedAt)
	if !cok && !uok {
		if t, ok := parseACRTime(fallback); ok {
			created, updated, cok, uok = t, t, true, true
		}
	}
	if !cok && uok {
		created, cok = updated, true
	}
	if !uok && cok {
		updated, uok = created, true
	}
	if !cok {
		now := time.Now().UTC()
		created, updated = now, now
	}
	return created.UTC().Format(time.RFC3339), updated.UTC().Format(time.RFC3339)
}

func (h *Handler) acrChangeableAttributes(r *http.Request, repo string) map[string]any {
	canWrite := h.callerCanPush(r, repo)
	return map[string]any{
		"deleteEnabled": canWrite,
		"writeEnabled":  canWrite,
		"listEnabled":   true,
		"readEnabled":   true,
	}
}

func (h *Handler) callerCanPush(r *http.Request, repo string) bool {
	if h == nil {
		return false
	}
	p, err := h.authenticateRegistry(r)
	if err != nil {
		return false
	}
	registryName := h.resolveRegistryName(r, repo)
	if claims, scoped := registryAccessClaims(r); scoped {
		return claimsAllow(claims, repo, capPush, registryName)
	}
	return h.principalCan(p, registryName, "Microsoft.ContainerRegistry/registries/push/write")
}

func (h *Handler) acrManifestSigned(repoKey, digest string) bool {
	if h == nil || h.Store == nil || strings.TrimSpace(repoKey) == "" || strings.TrimSpace(digest) == "" {
		return false
	}
	target := strings.ToLower(strings.TrimSpace(digest))
	targetHex := strings.TrimPrefix(target, "sha256:")
	if targetHex == "" {
		return false
	}
	rows, err := h.Store.ListACRManifestRows(repoKey)
	if err != nil {
		return false
	}
	for _, row := range rows {
		if len(row.Content) == 0 {
			continue
		}
		var probe struct {
			ArtifactType string `json:"artifactType"`
			Subject      struct {
				Digest string `json:"digest"`
			} `json:"subject"`
			Config struct {
				MediaType string `json:"mediaType"`
			} `json:"config"`
		}
		if json.Unmarshal(row.Content, &probe) != nil {
			continue
		}
		ref := strings.ToLower(strings.TrimSpace(row.Reference))
		sigRef := targetHex != "" && (ref == targetHex+".sig" || ref == "sha256-"+targetHex+".sig" || ref == "sha256:"+targetHex+".sig")
		if sigRef {
			return true
		}
		artifact := strings.ToLower(strings.TrimSpace(probe.ArtifactType))
		cfgType := strings.ToLower(strings.TrimSpace(probe.Config.MediaType))
		signatureArtifact := strings.Contains(artifact, "signature") ||
			strings.Contains(artifact, "notary") ||
			strings.Contains(artifact, "cosign") ||
			strings.HasSuffix(artifact, ".sig") ||
			strings.Contains(cfgType, "signature") ||
			strings.HasSuffix(cfgType, ".sig")
		if !signatureArtifact {
			continue
		}
		subject := strings.ToLower(strings.TrimSpace(probe.Subject.Digest))
		subjectHex := strings.TrimPrefix(subject, "sha256:")
		if subjectHex == targetHex || subject == target {
			return true
		}
	}
	return false
}

func findManifestRowForACR(rows []store.ACRManifestRow, ref string) (store.ACRManifestRow, string, bool) {
	for _, row := range rows {
		if row.Reference == ref || row.Digest == ref {
			return row, row.Digest, true
		}
	}
	return store.ACRManifestRow{}, "", false
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func manifestReferencedDigests(raw []byte) []string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	out := make([]string, 0, 8)
	add := func(v string) {
		if validDigest(strings.TrimSpace(v)) {
			out = append(out, strings.TrimSpace(v))
		}
	}
	if rawConfig, ok := m["config"]; ok {
		var c struct {
			Digest string `json:"digest"`
		}
		if json.Unmarshal(rawConfig, &c) == nil {
			add(c.Digest)
		}
	}
	for _, key := range []string{"layers", "blobs", "manifests"} {
		rawList, ok := m[key]
		if !ok {
			continue
		}
		var list []struct {
			Digest string `json:"digest"`
		}
		if json.Unmarshal(rawList, &list) == nil {
			for _, item := range list {
				add(item.Digest)
			}
		}
	}
	return out
}

func jsonNumberEquals(v any, want float64) bool {
	switch n := v.(type) {
	case float64:
		return n == want
	case json.Number:
		f, err := n.Float64()
		return err == nil && f == want
	case int:
		return float64(n) == want
	case int64:
		return float64(n) == want
	default:
		return false
	}
}

func validTag(tag string) bool {
	if tag == "" || len(tag) > 128 {
		return false
	}
	for i, r := range tag {
		if i == 0 {
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_') {
				return false
			}
			continue
		}
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

func writeRegistryUnauthorized(w http.ResponseWriter, r *http.Request, scope string) {
	service := requestService(r)
	realmHost := effectiveRequestHost(r)
	if realmHost == "" || isInternalRegistryLoopback(realmHost) {
		realmHost = authn.AudienceACRService
	}
	scheme := "https"
	if r != nil && r.TLS == nil {
		if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			scheme = strings.TrimSpace(strings.Split(proto, ",")[0])
		} else {
			scheme = "http"
		}
	}
	realm := scheme + "://" + normalizeService(realmHost) + "/oauth2/token"
	wa := `Bearer realm="` + realm + `",service="` + service + `"`
	if scope != "" {
		wa += `,scope="` + scope + `"`
	}
	w.Header().Set(distributionAPIHeader, distributionAPIVersion)
	w.Header().Set("WWW-Authenticate", wa)
	writeRegistryError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
}

func writeRegistryError(w http.ResponseWriter, code int, errCode, message string) {
	if w.Header().Get(distributionAPIHeader) == "" {
		w.Header().Set(distributionAPIHeader, distributionAPIVersion)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"errors": []map[string]any{{"code": errCode, "message": message}},
	})
}

func parseBasic(header string) (user, pass string, ok bool) {
	const prefix = "Basic "
	if !strings.HasPrefix(header, prefix) {
		return "", "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(strings.TrimPrefix(header, prefix)))
	if err != nil {
		return "", "", false
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func sha256Digest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validDigest(d string) bool {
	d = strings.TrimSpace(d)
	const prefix = "sha256:"
	if !strings.HasPrefix(d, prefix) {
		return false
	}
	hexPart := d[len(prefix):]
	if len(hexPart) != 64 {
		return false
	}
	for _, c := range hexPart {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validRepoName(name string) bool {
	if name == "" || len(name) > 256 {
		return false
	}
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '/' || r == '_' || r == '-' || r == '.' {
			continue
		}
		return false
	}
	if strings.Contains(name, "..") || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return false
	}
	return true
}

func sanitizeScopeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '/' || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
