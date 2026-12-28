package keyvault

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
	"golang.org/x/crypto/chacha20poly1305"
)

// Handler serves Key Vault ARM and data-plane routes.
type Handler struct {
	Store            *store.Store
	Auth             *authn.Authenticator
	Authz            *authz.Evaluator
	AuthorizationURL string
	Resource         string
}

// Register mounts Key Vault routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/{name}", h.putVault)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/{name}", h.getVault)

	routes := []struct {
		method  string
		path    string
		handler http.HandlerFunc
	}{
		{"PUT", "/secrets/{name}", h.putSecret},
		{"GET", "/secrets/{name}", h.getSecret},
		{"DELETE", "/secrets/{name}", h.deleteSecret},
		{"PATCH", "/secrets/{name}", h.updateSecret},
		{"GET", "/secrets", h.listSecrets},
		{"GET", "/secrets/{name}/versions", h.listSecretVersions},
		{"GET", "/secrets/{name}/{version}", h.getSecretVersion},
		{"POST", "/secrets/{name}/backup", h.backupSecret},
		{"POST", "/secrets/restore", h.restoreSecret},
		{"GET", "/deletedsecrets", h.listDeletedSecrets},
		{"GET", "/deletedsecrets/{name}", h.getDeletedSecret},
		{"POST", "/deletedsecrets/{name}/recover", h.recoverSecret},
		{"DELETE", "/deletedsecrets/{name}", h.purgeDeletedSecret},
		{"PUT", "/keys/{name}", h.putKey},
		{"GET", "/keys/{name}", h.getKey},
		{"GET", "/keys", h.listKeys},
		{"GET", "/keys/{name}/versions", h.listKeyVersions},
		{"GET", "/keys/{name}/{version}", h.getKey},
		{"POST", "/keys/{name}/encrypt", h.encrypt},
		{"POST", "/keys/{name}/decrypt", h.decrypt},
		{"PUT", "/certificates/{name}", h.putCertificate},
		{"GET", "/certificates/{name}", h.getCertificate},
		{"GET", "/certificates", h.listCertificates},
		{"GET", "/certificates/{name}/{version}", h.getCertificate},
	}
	for _, route := range routes {
		mux.HandleFunc(route.method+" /keyvault/{vault}"+route.path, route.handler)
		// Host/path-style clients (az keyvault --id https://host/secrets/name,
		// official SDK vault_url with a custom host, or a cloud suffix host)
		// omit the lab /keyvault/{vault} prefix. Resolve the vault from the
		// host label or the single seeded vault.
		mux.HandleFunc(route.method+" "+route.path, h.withHostVault(route.handler))
	}
}

func (h *Handler) withHostVault(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("vault") == "" {
			vault, ok := h.resolveHostVault(r)
			if !ok {
				kvError(w, http.StatusNotFound, "VaultNotFound", "The specified vault does not exist.")
				return
			}
			r.SetPathValue("vault", vault)
		}
		next(w, r)
	}
}

func (h *Handler) resolveHostVault(r *http.Request) (string, bool) {
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if hName, _, err := net.SplitHostPort(host); err == nil {
		host = hName
	}
	host = strings.TrimSuffix(host, ".")
	if i := strings.IndexByte(host, '.'); i > 0 {
		label := host[:i]
		if label != "" && h.Store != nil {
			if ok, err := h.Store.KeyVaultExists(label); err == nil && ok {
				return label, true
			}
		}
	}
	if h.Store == nil {
		return "", false
	}
	rows, err := h.Store.DB().Query(`SELECT name FROM keyvaults ORDER BY name`)
	if err != nil {
		return "", false
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return "", false
		}
		names = append(names, name)
	}
	if len(names) == 1 {
		return names[0], true
	}
	// A host-root ID (the Azure and SDK-compatible shape) has no vault
	// segment. When a deployment holds several vaults, resolve the vault from
	// the named object when its name is unique across vaults.
	if name, table := hostRootObjectName(r); name != "" {
		candidates := h.vaultsContainingObject(table, name)
		if len(candidates) == 1 {
			return candidates[0], true
		}
	}
	return "", false
}

func hostRootObjectName(r *http.Request) (string, string) {
	if r == nil || r.URL == nil {
		return "", ""
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 {
		return "", ""
	}
	name := strings.TrimSpace(parts[1])
	if name == "" {
		return "", ""
	}
	switch parts[0] {
	case "secrets":
		return name, "keyvault_secrets"
	case "deletedsecrets":
		return name, "keyvault_deleted_secrets"
	case "keys":
		return name, "keyvault_keys"
	case "certificates":
		return name, "keyvault_certificates"
	default:
		return "", ""
	}
}

func (h *Handler) vaultsContainingObject(table, name string) []string {
	if h == nil || h.Store == nil {
		return nil
	}
	query := ""
	switch table {
	case "keyvault_secrets", "keyvault_deleted_secrets", "keyvault_keys", "keyvault_certificates":
		query = `SELECT DISTINCT vault FROM ` + table + ` WHERE name = ? ORDER BY vault`
	default:
		return nil
	}
	rows, err := h.Store.DB().Query(query, name)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var vault string
		if err := rows.Scan(&vault); err == nil && strings.TrimSpace(vault) != "" {
			out = append(out, vault)
		}
	}
	return out
}

func dataPlaneAPIVersionValues(r *http.Request) ([]string, bool) {
	if r == nil || r.URL == nil {
		return nil, false
	}
	versions, present := r.URL.Query()["api-version"]
	if !present || len(versions) == 0 {
		return nil, false
	}
	return versions, true
}

func validDataPlaneAPIVersion(r *http.Request) bool {
	versions, present := dataPlaneAPIVersionValues(r)
	if !present {
		return false
	}
	v := strings.TrimSpace(versions[0])
	switch v {
	case "7.0", "7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "2026-04-01", "2016-10-01":
		return true
	default:
		return false
	}
}

func (h *Handler) checkDataPlaneVersion(w http.ResponseWriter, r *http.Request) bool {
	versions, present := dataPlaneAPIVersionValues(r)
	if !present {
		kvError(w, http.StatusBadRequest, "BadParameter", "The parameter 'api-version' is required.")
		return false
	}
	if validDataPlaneAPIVersionWithValues(versions) {
		return true
	}
	kvError(w, http.StatusBadRequest, "BadParameter",
		"The parameter 'api-version' is invalid. Valid values are 7.0, 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 2016-10-01 and 2026-04-01.")
	return false
}

func validDataPlaneAPIVersionWithValues(versions []string) bool {
	v := ""
	if len(versions) > 0 {
		v = strings.TrimSpace(versions[0])
	}
	switch v {
	case "7.0", "7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "2026-04-01", "2016-10-01":
		return true
	default:
		return false
	}
}

func (h *Handler) putVault(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.KeyVault/vaults/write", armScope(r)) {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	location := "eastus"
	var body struct {
		Location   string         `json:"location"`
		Properties map[string]any `json:"properties"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if body.Location != "" {
		location = body.Location
	}
	taken, err := h.Store.KeyVaultNameTaken(sub, rg, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if taken {
		kvError(w, http.StatusConflict, "Conflict", "key vault name already exists")
		return
	}
	if err := h.Store.UpsertKeyVault(sub, rg, name, location); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.KeyVault/vaults/" + name
	props := map[string]any{
		"tenantId":                  "",
		"sku":                       map[string]any{"family": "A", "name": "standard"},
		"accessPolicies":            []any{},
		"enableSoftDelete":          true,
		"enableRbacAuthorization":   true,
		"softDeleteRetentionInDays": 90,
		"provisioningState":         "Succeeded",
		"vaultUri":                  h.vaultURI(r, name),
	}
	for k, v := range body.Properties {
		props[k] = v
	}
	props["provisioningState"] = "Succeeded"
	props["vaultUri"] = h.vaultURI(r, name)
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         id,
		"name":       name,
		"type":       "Microsoft.KeyVault/vaults",
		"location":   location,
		"tags":       map[string]string{},
		"properties": props,
	})
}

func (h *Handler) getVault(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.KeyVault/vaults/read", armScope(r)) {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	location, ok, err := h.Store.GetKeyVault(sub, rg, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "vault not found")
		return
	}
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.KeyVault/vaults/" + name
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"name":     name,
		"type":     "Microsoft.KeyVault/vaults",
		"location": location,
		"tags":     map[string]string{},
		"properties": map[string]any{
			"tenantId":                  "",
			"sku":                       map[string]any{"family": "A", "name": "standard"},
			"accessPolicies":            []any{},
			"enableSoftDelete":          true,
			"enableRbacAuthorization":   true,
			"softDeleteRetentionInDays": 90,
			"provisioningState":         "Succeeded",
			"vaultUri":                  h.vaultURI(r, name),
		},
	})
}

func (h *Handler) putSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/setSecret/action") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	if ok, err := h.Store.KeyVaultExists(vault); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		kvError(w, http.StatusNotFound, "VaultNotFound", "The specified vault does not exist.")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		kvError(w, http.StatusBadRequest, "BadParameter", "unable to read request body")
		return
	}
	var body struct {
		Value       *string           `json:"value"`
		ContentType string            `json:"contentType"`
		Tags        map[string]string `json:"tags"`
		Attributes  map[string]any    `json:"attributes"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Value == nil {
		kvError(w, http.StatusBadRequest, "BadParameter", "value is required")
		return
	}
	tagsJSON := "{}"
	if len(body.Tags) > 0 {
		b, _ := json.Marshal(body.Tags)
		tagsJSON = string(b)
	}
	version, meta, err := h.Store.PutSecretWithMeta(vault, name, *body.Value, body.ContentType, tagsJSON)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, secretBundle(r, meta, *body.Value, true))
	_ = version
}

func (h *Handler) getSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/getSecret/action") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	blocked, err := h.certificateSecretBlocked(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if blocked {
		kvError(w, http.StatusForbidden, "Forbidden", "Certificate private key is not exportable.")
		return
	}
	value, meta, ok, err := h.Store.GetSecretDetailed(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvSecretNotFound(w, r, vault, name, "")
		return
	}
	writeJSON(w, http.StatusOK, secretBundle(r, meta, value, true))
}

func (h *Handler) getSecretVersion(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/getSecret/action") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	version := r.PathValue("version")
	blocked, err := h.certificateSecretBlocked(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if blocked {
		kvError(w, http.StatusForbidden, "Forbidden", "Certificate private key is not exportable.")
		return
	}
	value, meta, ok, err := h.Store.GetSecretVersionDetailed(vault, name, version)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvSecretNotFound(w, r, vault, name, version)
		return
	}
	writeJSON(w, http.StatusOK, secretBundle(r, meta, value, true))
}

func (h *Handler) updateSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/update/action") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	value, meta, ok, err := h.Store.GetSecretDetailed(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvSecretNotFound(w, r, vault, name, "")
		return
	}
	var body struct {
		ContentType string            `json:"contentType"`
		Tags        map[string]string `json:"tags"`
		Attributes  map[string]any    `json:"attributes"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		kvError(w, http.StatusBadRequest, "BadParameter", "invalid request body")
		return
	}
	// Store the update as new metadata attached to the same value/version.  A
	// real Key Vault PATCH updates attributes/tags on the current version.
	if body.ContentType != "" {
		meta.ContentType = body.ContentType
	}
	if len(body.Tags) > 0 {
		b, _ := json.Marshal(body.Tags)
		meta.TagsJSON = string(b)
	}
	if h.Store != nil {
		_, _ = h.Store.DB().Exec(`UPDATE keyvault_secret_meta SET content_type = ?, tags_json = ?, updated_at = ? WHERE vault = ? AND name = ? AND version = ?`,
			meta.ContentType, meta.TagsJSON, time.Now().UTC().Format(time.RFC3339), vault, name, meta.Version)
	}
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, secretBundle(r, meta, value, true))
}

func (h *Handler) deleteSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/delete") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	_, meta, found, err := h.Store.GetSecretDetailed(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		kvSecretNotFound(w, r, vault, name, "")
		return
	}
	ok, err := h.Store.SoftDeleteSecret(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvSecretNotFound(w, r, vault, name, "")
		return
	}
	now := time.Now().UTC()
	recoveryID := requestBasePath(r, vault) + "/deletedsecrets/" + name
	writeJSON(w, http.StatusOK, map[string]any{
		"id":                 h.secretID(r, meta),
		"recoveryId":         recoveryID,
		"deletedDate":        now.Unix(),
		"scheduledPurgeDate": now.Add(90 * 24 * time.Hour).Unix(),
		"attributes": map[string]any{
			"enabled":       true,
			"created":       metaUnix(meta.CreatedAt),
			"updated":       metaUnix(meta.UpdatedAt),
			"recoveryLevel": "Purgeable",
		},
	})
}

func (h *Handler) recoverSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/recover/action") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	blocked, err := h.certificateSecretBlocked(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if blocked {
		kvError(w, http.StatusForbidden, "Forbidden", "Certificate private key is not exportable.")
		return
	}
	deletedMeta, foundDeleted, err := h.Store.GetDeletedSecretMetadata(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	version, ok, err := h.Store.RecoverSecret(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		if foundDeleted {
			_ = deletedMeta
		}
		kvError(w, http.StatusNotFound, "SecretNotFound", "A deleted secret with (name/id) "+name+" was not found in this key vault.")
		return
	}
	value, meta, found, err := h.Store.GetSecretVersionDetailed(vault, name, version)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		value, meta, found, err = h.Store.GetSecretDetailed(vault, name)
		if err != nil {
			kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
	}
	if !found {
		kvError(w, http.StatusNotFound, "SecretNotFound", "A secret with (name/id) "+name+" was not found in this key vault.")
		return
	}
	writeJSON(w, http.StatusOK, secretBundle(r, meta, value, true))
}

func (h *Handler) listSecrets(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/read") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	if ok, err := h.Store.KeyVaultExists(vault); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		kvError(w, http.StatusNotFound, "VaultNotFound", "The specified vault does not exist.")
		return
	}
	all, err := h.Store.ListLatestSecretMetadata(vault)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	page, next := paginateMetadata(all, r, h.dataPlanePagingBase(r, vault)+"/secrets")
	value := make([]map[string]any, 0, len(page))
	for _, meta := range page {
		value = append(value, secretMetadataJSON(r, meta))
	}
	body := map[string]any{"value": value}
	if next != "" {
		body["nextLink"] = next
	} else {
		body["nextLink"] = nil
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) listSecretVersions(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/read") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	if ok, err := h.Store.KeyVaultExists(vault); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		kvError(w, http.StatusNotFound, "VaultNotFound", "The specified vault does not exist.")
		return
	}
	if _, _, found, err := h.Store.GetSecretDetailed(vault, name); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !found {
		kvSecretNotFound(w, r, vault, name, "")
		return
	}
	all, err := h.Store.ListSecretVersions(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	page, next := paginateMetadata(all, r, h.dataPlanePagingBase(r, vault)+"/secrets/"+name+"/versions")
	value := make([]map[string]any, 0, len(page))
	for _, meta := range page {
		value = append(value, secretMetadataJSON(r, meta))
	}
	body := map[string]any{"value": value}
	if next != "" {
		body["nextLink"] = next
	} else {
		body["nextLink"] = nil
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) listDeletedSecrets(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/read") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	if ok, err := h.Store.KeyVaultExists(vault); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		kvError(w, http.StatusNotFound, "VaultNotFound", "The specified vault does not exist.")
		return
	}
	all, err := h.Store.ListDeletedSecretMetadata(vault)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	page, next := paginateMetadata(all, r, h.dataPlanePagingBase(r, vault)+"/deletedsecrets")
	value := make([]map[string]any, 0, len(page))
	for _, meta := range page {
		value = append(value, deletedSecretJSON(r, meta))
	}
	body := map[string]any{"value": value}
	if next != "" {
		body["nextLink"] = next
	} else {
		body["nextLink"] = nil
	}
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) getDeletedSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/read") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault, name := r.PathValue("vault"), r.PathValue("name")
	meta, ok, err := h.Store.GetDeletedSecretMetadata(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvError(w, http.StatusNotFound, "SecretNotFound", "A deleted secret with (name/id) "+name+" was not found in this key vault.")
		return
	}
	writeJSON(w, http.StatusOK, deletedSecretJSON(r, meta))
}

func (h *Handler) purgeDeletedSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/purge") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault, name := r.PathValue("vault"), r.PathValue("name")
	purged, err := h.Store.PurgeDeletedSecret(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !purged {
		kvError(w, http.StatusNotFound, "SecretNotFound", "A deleted secret with (name/id) "+name+" was not found in this key vault.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) backupSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/backup") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault, name := r.PathValue("vault"), r.PathValue("name")
	token, ok, err := h.Store.BackupSecret(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvSecretNotFound(w, r, vault, name, "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": token})
}

func (h *Handler) restoreSecret(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/secrets/restore") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	if ok, err := h.Store.KeyVaultExists(vault); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		kvError(w, http.StatusNotFound, "VaultNotFound", "The specified vault does not exist.")
		return
	}
	var body struct {
		Value string `json:"value"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&body); err != nil || strings.TrimSpace(body.Value) == "" {
		kvError(w, http.StatusBadRequest, "BadParameter", "backup blob value is required")
		return
	}
	name, version, ok, err := h.Store.RestoreSecret(vault, body.Value)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvError(w, http.StatusBadRequest, "BadParameter", "The backup blob is invalid or belongs to another vault.")
		return
	}
	value, meta, found, err := h.Store.GetSecretVersionDetailed(vault, name, version)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		kvSecretNotFound(w, r, vault, name, version)
		return
	}
	writeJSON(w, http.StatusOK, secretBundle(r, meta, value, true))
}

func (h *Handler) putKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/keys/write") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	if ok, err := h.Store.KeyVaultExists(vault); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		kvError(w, http.StatusNotFound, "VaultNotFound", "The specified vault does not exist.")
		return
	}
	material := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, material); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	version, err := h.Store.PutKey(vault, name, material)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	now := time.Now().UTC().Unix()
	writeJSON(w, http.StatusOK, map[string]any{
		"key": map[string]any{
			"kid": h.dataPlaneBase(r, vault) + "/keys/" + name + "/" + version,
			"kty": "oct",
		},
		"attributes": map[string]any{"enabled": true, "created": now, "updated": now},
	})
}

func (h *Handler) getKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/keys/read") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	version := r.PathValue("version")
	_, latestVersion, ok, err := h.Store.GetKey(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvError(w, http.StatusNotFound, "KeyNotFound", "A key with (name/id) "+name+" was not found in this key vault.")
		return
	}
	if version == "" {
		version = latestVersion
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"key": map[string]any{
			"kid": h.dataPlaneBase(r, vault) + "/keys/" + name + "/" + version,
			"kty": "oct",
		},
		"attributes": map[string]any{"enabled": true},
	})
}

func (h *Handler) listKeys(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/keys/read") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	rows, err := h.Store.DB().Query(`SELECT name, MAX(rowid) FROM keyvault_keys WHERE vault = ? GROUP BY name ORDER BY name`, vault)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		var rowid int64
		if err := rows.Scan(&name, &rowid); err != nil {
			kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_ = rows.Close()
	value := make([]map[string]any, 0, len(names))
	for _, name := range names {
		var version string
		_ = h.Store.DB().QueryRow(`SELECT version FROM keyvault_keys WHERE vault = ? AND name = ? ORDER BY rowid DESC LIMIT 1`, vault, name).Scan(&version)
		value = append(value, map[string]any{
			"kid":        h.dataPlaneBase(r, vault) + "/keys/" + name + "/" + version,
			"attributes": map[string]any{"enabled": true},
		})
	}
	body := map[string]any{"value": value}
	body["nextLink"] = nil
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) listKeyVersions(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/keys/read") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault, name := r.PathValue("vault"), r.PathValue("name")
	rows, err := h.Store.DB().Query(`SELECT version FROM keyvault_keys WHERE vault = ? AND name = ? ORDER BY rowid DESC`, vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	defer rows.Close()
	value := make([]map[string]any, 0)
	for rows.Next() {
		var version string
		if err := rows.Scan(&version); err != nil {
			kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		value = append(value, map[string]any{
			"kid":        h.dataPlaneBase(r, vault) + "/keys/" + name + "/" + version,
			"attributes": map[string]any{"enabled": true},
		})
	}
	if len(value) == 0 {
		kvError(w, http.StatusNotFound, "KeyNotFound", "A key with (name/id) "+name+" was not found in this key vault.")
		return
	}
	body := map[string]any{"value": value}
	body["nextLink"] = nil
	writeJSON(w, http.StatusOK, body)
}

func (h *Handler) encrypt(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/keys/encrypt/action") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	key, version, ok, err := h.Store.GetKey(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvError(w, http.StatusNotFound, "KeyNotFound", "A key with (name/id) "+name+" was not found in this key vault.")
		return
	}
	var body struct {
		Value string `json:"value"`
		Alg   string `json:"alg"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || body.Value == "" {
		kvError(w, http.StatusBadRequest, "BadParameter", "value is required")
		return
	}
	plain, err := base64.StdEncoding.DecodeString(body.Value)
	if err != nil {
		plain = []byte(body.Value)
	}
	aead, err := chacha20poly1305.New(normalizeKey(key))
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	ct := aead.Seal(nonce, nonce, plain, nil)
	writeJSON(w, http.StatusOK, map[string]string{
		"kid":   h.dataPlaneBase(r, vault) + "/keys/" + name + "/" + version,
		"value": base64.StdEncoding.EncodeToString(ct),
	})
}

func (h *Handler) decrypt(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/keys/decrypt/action") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	name := r.PathValue("name")
	key, version, ok, err := h.Store.GetKey(vault, name)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		kvError(w, http.StatusNotFound, "KeyNotFound", "A key with (name/id) "+name+" was not found in this key vault.")
		return
	}
	var body struct {
		Value string `json:"value"`
		Alg   string `json:"alg"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || body.Value == "" {
		kvError(w, http.StatusBadRequest, "BadParameter", "value is required")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(body.Value)
	if err != nil {
		kvError(w, http.StatusBadRequest, "BadParameter", "value must be base64")
		return
	}
	aead, err := chacha20poly1305.New(normalizeKey(key))
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if len(raw) < aead.NonceSize() {
		kvError(w, http.StatusBadRequest, "BadParameter", "ciphertext too short")
		return
	}
	nonce, ct := raw[:aead.NonceSize()], raw[aead.NonceSize():]
	plain, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		kvError(w, http.StatusBadRequest, "BadParameter", "decrypt failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"kid":   h.dataPlaneBase(r, vault) + "/keys/" + name + "/" + version,
		"value": base64.StdEncoding.EncodeToString(plain),
	})
}

func (h *Handler) listCertificates(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlaneBearer(w, r, "Microsoft.KeyVault/vaults/certificates/read") {
		return
	}
	if !h.checkDataPlaneVersion(w, r) {
		return
	}
	vault := r.PathValue("vault")
	rows, err := h.Store.DB().Query(`SELECT name, version FROM keyvault_certificates WHERE vault = ?
AND rowid IN (SELECT MAX(rowid) FROM keyvault_certificates WHERE vault = ? GROUP BY name) ORDER BY name`, vault, vault)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	defer rows.Close()
	value := make([]map[string]any, 0)
	for rows.Next() {
		var name, version string
		if err := rows.Scan(&name, &version); err != nil {
			kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		value = append(value, map[string]any{
			"id":         h.dataPlaneBase(r, vault) + "/certificates/" + name + "/" + version,
			"x5t":        nil,
			"attributes": map[string]any{"enabled": true},
		})
	}
	body := map[string]any{"value": value}
	body["nextLink"] = nil
	writeJSON(w, http.StatusOK, body)
}

func normalizeKey(key []byte) []byte {
	out := make([]byte, 32)
	copy(out, key)
	return out
}

func (h *Handler) vaultURI(r *http.Request, vault string) string {
	if isLocalHostRequest(r) {
		if host := requestHost(r); host != "" {
			return requestScheme(r) + "://" + host + "/keyvault/" + vault
		}
	}
	return "https://" + vault + ".vault.azure.net/"
}

func (h *Handler) dataPlaneBase(r *http.Request, vault string) string {
	return requestBasePath(r, vault)
}

func requestScheme(r *http.Request) string {
	if r == nil {
		return "http"
	}
	if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
		if i := strings.IndexByte(proto, ','); i >= 0 {
			proto = proto[:i]
		}
		p := strings.ToLower(strings.TrimSpace(proto))
		if p == "http" || p == "https" {
			return p
		}
	}
	if r.TLS != nil {
		return "https"
	}
	return "http"
}

func requestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	if fwd := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fwd != "" {
		if i := strings.IndexByte(fwd, ','); i >= 0 {
			fwd = fwd[:i]
		}
		if host := strings.TrimSpace(fwd); host != "" {
			return host
		}
	}
	return strings.TrimSpace(r.Host)
}

func requestOrigin(r *http.Request) string {
	host := requestHost(r)
	if host == "" {
		return ""
	}
	return requestScheme(r) + "://" + host
}

func isLocalHostRequest(r *http.Request) bool {
	if r == nil {
		return true
	}
	host := strings.ToLower(requestHost(r))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || host == "localhost" || host == "::1" || host == "[::1]" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	return false
}

func metaUnix(ts string) int64 {
	if ts == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return 0
	}
	return t.Unix()
}

func (h *Handler) secretID(r *http.Request, meta store.KeyVaultSecretMeta) string {
	return h.dataPlaneBase(r, meta.Vault) + "/secrets/" + meta.Name + "/" + meta.Version
}

func secretAttributes(meta store.KeyVaultSecretMeta) map[string]any {
	attrs := map[string]any{
		"enabled":         meta.Enabled,
		"created":         metaUnix(meta.CreatedAt),
		"updated":         metaUnix(meta.UpdatedAt),
		"recoveryLevel":   "Purgeable",
		"recoverableDays": 90,
	}
	return attrs
}

func secretTags(meta store.KeyVaultSecretMeta) map[string]string {
	if meta.TagsJSON == "" || meta.TagsJSON == "{}" {
		return nil
	}
	var tags map[string]string
	if json.Unmarshal([]byte(meta.TagsJSON), &tags) != nil || len(tags) == 0 {
		return nil
	}
	return tags
}

func secretBundle(r *http.Request, meta store.KeyVaultSecretMeta, value string, includeValue bool) map[string]any {
	id := ""
	if r != nil {
		id = requestBasePath(r, meta.Vault) + "/secrets/" + meta.Name + "/" + meta.Version
	}
	if id == "" {
		id = "/secrets/" + meta.Name + "/" + meta.Version
	}
	out := map[string]any{
		"id":         id,
		"attributes": secretAttributes(meta),
	}
	if includeValue {
		out["value"] = value
	}
	if meta.ContentType != "" {
		out["contentType"] = meta.ContentType
	}
	if tags := secretTags(meta); tags != nil {
		out["tags"] = tags
	}
	return out
}

func requestBasePath(r *http.Request, vault string) string {
	if r == nil {
		return ""
	}
	if origin := requestOrigin(r); origin != "" {
		return origin
	}
	return ""
}

// dataPlanePagingBase returns the host-root data-plane base expected by Azure
// SDK ID parsers. Root routes resolve the vault from the named object.
func (h *Handler) dataPlanePagingBase(r *http.Request, vault string) string {
	return requestBasePath(r, vault)
}

func secretMetadataJSON(r *http.Request, meta store.KeyVaultSecretMeta) map[string]any {
	out := map[string]any{
		"id":         requestBasePath(r, meta.Vault) + "/secrets/" + meta.Name + "/" + meta.Version,
		"attributes": secretAttributes(meta),
	}
	if meta.ContentType != "" {
		out["contentType"] = meta.ContentType
	}
	if tags := secretTags(meta); tags != nil {
		out["tags"] = tags
	}
	return out
}

func deletedSecretJSON(r *http.Request, meta store.KeyVaultSecretMeta) map[string]any {
	deletedAt := meta.DeletedAt
	parsed, err := time.Parse(time.RFC3339, deletedAt)
	if err != nil {
		parsed = time.Now().UTC()
	}
	out := map[string]any{
		"id":                 requestBasePath(r, meta.Vault) + "/secrets/" + meta.Name + "/" + meta.Version,
		"recoveryId":         requestBasePath(r, meta.Vault) + "/deletedsecrets/" + meta.Name,
		"deletedDate":        parsed.Unix(),
		"scheduledPurgeDate": parsed.Add(90 * 24 * time.Hour).Unix(),
		"attributes":         secretAttributes(meta),
	}
	return out
}

func paginateMetadata(all []store.KeyVaultSecretMeta, r *http.Request, nextBase string) ([]store.KeyVaultSecretMeta, string) {
	maxResults := 25
	if raw := strings.TrimSpace(r.URL.Query().Get("maxresults")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			maxResults = n
			if maxResults > 25 {
				maxResults = 25
			}
		}
	}
	offset := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("$skiptoken")); raw != "" {
		if decoded, err := base64.RawURLEncoding.DecodeString(raw); err == nil {
			if n, err := strconv.Atoi(string(decoded)); err == nil && n >= 0 {
				offset = n
			}
		} else if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil {
			if n, err := strconv.Atoi(string(decoded)); err == nil && n >= 0 {
				offset = n
			}
		}
	}
	if offset > len(all) {
		offset = len(all)
	}
	end := offset + maxResults
	next := ""
	if end < len(all) {
		token := base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
		apiVersion := strings.TrimSpace(r.URL.Query().Get("api-version"))
		if apiVersion == "" {
			apiVersion = "7.4"
		}
		next = nextBase + "?api-version=" + apiVersion + "&maxresults=" + strconv.Itoa(maxResults) + "&$skiptoken=" + token
	} else {
		end = len(all)
	}
	return all[offset:end], next
}

func (h *Handler) requireDataPlaneBearer(w http.ResponseWriter, r *http.Request, action string) bool {
	authzURL := strings.TrimSpace(h.AuthorizationURL)
	if authzURL == "" {
		authzURL = requestOrigin(r)
	}
	if authzURL == "" {
		authzURL = "https://login.microsoftonline.com/common"
	}
	resource := h.Resource
	if resource == "" {
		resource = authn.AudienceVault
	}
	raw := r.Header.Get("Authorization")
	if !strings.HasPrefix(raw, "Bearer ") {
		azerrors.KeyVaultUnauthenticated(w, authzURL, resource)
		return false
	}
	if h.Auth == nil {
		azerrors.KeyVaultUnauthenticated(w, authzURL, resource)
		return false
	}
	p, err := h.Auth.AuthenticateRequest(r)
	if err != nil {
		azerrors.KeyVaultUnauthenticated(w, authzURL, resource)
		return false
	}
	if !p.AllowsVault() {
		azerrors.KeyVaultInvalidAudience(w, authzURL, resource)
		return false
	}
	if p.IsRoot {
		return true
	}
	vault := r.PathValue("vault")
	scope, ok, err := h.Store.LookupKeyVaultScope(vault)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !ok {
		kvError(w, http.StatusNotFound, "VaultNotFound", "The specified vault does not exist.")
		return false
	}
	if h.Authz == nil {
		kvError(w, http.StatusForbidden, "Forbidden", "The client does not have permission to perform this operation.")
		return false
	}
	allowed, err := h.Authz.Evaluate(p.ID, p.IsRoot, action, scope)
	if err != nil {
		kvError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !allowed {
		kvError(w, http.StatusForbidden, "Forbidden", "The user, group or application does not have the required data-plane permission on key vault '"+vault+"'.")
		return false
	}
	return true
}

func (h *Handler) requireBearerARM(w http.ResponseWriter, r *http.Request, action, scope string) bool {
	if h.Auth == nil {
		azerrors.Unauthenticated(w, "")
		return false
	}
	p, err := h.Auth.AuthenticateRequest(r)
	if err != nil {
		azerrors.Unauthenticated(w, "")
		return false
	}
	if !p.AllowsARM() {
		azerrors.InvalidAuthenticationTokenAudience(w, "")
		return false
	}
	if h.Authz == nil {
		if p.IsRoot {
			return true
		}
		azerrors.Forbidden(w, "")
		return false
	}
	ok, err := h.Authz.Evaluate(p.ID, p.IsRoot, action, scope)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !ok {
		azerrors.Forbidden(w, "")
		return false
	}
	return true
}

func armScope(r *http.Request) string {
	return "/subscriptions/" + r.PathValue("sub") + "/resourceGroups/" + r.PathValue("rg")
}

func kvError(w http.ResponseWriter, code int, errCode, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    errCode,
			"message": message,
			"innererror": map[string]any{
				"code": errCode,
			},
		},
	})
}

func kvSecretNotFound(w http.ResponseWriter, r *http.Request, vault, name, version string) {
	id := name
	if version != "" {
		id = name + "/" + version
	}
	kvError(w, http.StatusNotFound, "SecretNotFound",
		"A secret with (name/id) "+id+" was not found in this key vault. If this was recently deleted, the secret will still be in recoverable state for 30 days. See https://aka.ms/akvsoftdelete.")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
