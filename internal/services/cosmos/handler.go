package cosmos

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

const (
	actionItemsRead  = "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read"
	actionItemsWrite = "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/write"
	actionListKeys   = "Microsoft.DocumentDB/databaseAccounts/listKeys/action"
)

// Handler serves Cosmos DB NoSQL lab.
type Handler struct {
	Store *store.Store
	Auth  *authn.Authenticator
	Authz *authz.Evaluator
}

// Register mounts routes.
func (h *Handler) Register(mux *http.ServeMux) {
	base := "/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.DocumentDB/databaseAccounts"
	mux.HandleFunc("PUT "+base+"/{name}", h.putAccount)
	mux.HandleFunc("GET "+base+"/{name}", h.getAccount)
	mux.HandleFunc("GET "+base, h.listAccountsAtResourceGroup)
	mux.HandleFunc("GET /subscriptions/{sub}/providers/Microsoft.DocumentDB/databaseAccounts", h.listAccountsAtSubscription)
	mux.HandleFunc("POST "+base+"/{name}/listKeys", h.listKeys)
	mux.HandleFunc("GET "+base+"/{name}/readonlykeys", h.listReadOnlyKeys)
	mux.HandleFunc("POST "+base+"/{name}/readonlykeys", h.listReadOnlyKeys)
	mux.HandleFunc("GET "+base+"/{name}/readonlyKeys", h.listReadOnlyKeys)
	mux.HandleFunc("POST "+base+"/{name}/readonlyKeys", h.listReadOnlyKeys)
	mux.HandleFunc("GET "+base+"/{name}/readOnlyKeys", h.listReadOnlyKeys)
	mux.HandleFunc("POST "+base+"/{name}/readOnlyKeys", h.listReadOnlyKeys)
	mux.HandleFunc("GET "+base+"/{name}/listReadOnlyKeys", h.listReadOnlyKeys)
	mux.HandleFunc("POST "+base+"/{name}/listReadOnlyKeys", h.listReadOnlyKeys)
	mux.HandleFunc("GET "+base+"/{name}/listReadonlyKeys", h.listReadOnlyKeys)
	mux.HandleFunc("POST "+base+"/{name}/listReadonlyKeys", h.listReadOnlyKeys)
	mux.HandleFunc("GET "+base+"/{name}/listConnectionStrings", h.listConnectionStrings)
	mux.HandleFunc("POST "+base+"/{name}/listConnectionStrings", h.listConnectionStrings)
	mux.HandleFunc("GET "+base+"/{name}/connectionStrings", h.listConnectionStrings)
	mux.HandleFunc("POST "+base+"/{name}/connectionStrings", h.listConnectionStrings)
	mux.HandleFunc("GET "+base+"/{name}/connectionString", h.listConnectionStrings)
	mux.HandleFunc("POST "+base+"/{name}/connectionString", h.listConnectionStrings)
	mux.HandleFunc("GET "+base+"/{name}/sqlDatabases/{db}", h.armGetSQLDatabase)
	mux.HandleFunc("GET "+base+"/{name}/sqlDatabases/{db}/containers/{coll}", h.armGetSQLContainer)
	mux.HandleFunc("PUT "+base+"/{name}/sqlRoleAssignments/{roleAssignmentId}", h.putSQLRoleAssignment)

	wrap := h.withCosmosHeaders
	mux.HandleFunc("GET /cosmos/{account}", wrap(h.getDatabaseAccount))
	mux.HandleFunc("GET /cosmos/{account}/{$}", wrap(h.getDatabaseAccount))
	mux.HandleFunc("POST /cosmos/{account}/dbs", wrap(h.createDatabase))
	mux.HandleFunc("POST /cosmos/{account}/dbs/{$}", wrap(h.createDatabase))
	mux.HandleFunc("GET /cosmos/{account}/dbs", wrap(h.listDatabases))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{$}", wrap(h.listDatabases))
	mux.HandleFunc("PUT /cosmos/{account}/dbs/{db}", wrap(h.putDB))
	mux.HandleFunc("PUT /cosmos/{account}/dbs/{db}/{$}", wrap(h.putDB))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}", wrap(h.getDB))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/{$}", wrap(h.getDB))
	mux.HandleFunc("POST /cosmos/{account}/dbs/{db}/colls", wrap(h.createContainer))
	mux.HandleFunc("POST /cosmos/{account}/dbs/{db}/colls/{$}", wrap(h.createContainer))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls", wrap(h.listContainers))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{$}", wrap(h.listContainers))
	mux.HandleFunc("PUT /cosmos/{account}/dbs/{db}/colls/{coll}", wrap(h.putColl))
	mux.HandleFunc("PUT /cosmos/{account}/dbs/{db}/colls/{coll}/{$}", wrap(h.putColl))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{coll}", wrap(h.getColl))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{coll}/{$}", wrap(h.getColl))
	mux.HandleFunc("POST /cosmos/{account}/dbs/{db}/colls/{coll}/docs", wrap(h.createOrUpsertDoc))
	mux.HandleFunc("POST /cosmos/{account}/dbs/{db}/colls/{coll}/docs/{$}", wrap(h.createOrUpsertDoc))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{coll}/docs", wrap(h.queryDocs))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{coll}/docs/{$}", wrap(h.queryDocs))
	mux.HandleFunc("PUT /cosmos/{account}/dbs/{db}/colls/{coll}/docs/{id}", wrap(h.putDoc))
	mux.HandleFunc("PUT /cosmos/{account}/dbs/{db}/colls/{coll}/docs/{id}/{$}", wrap(h.putDoc))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{coll}/docs/{id}", wrap(h.getDoc))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{coll}/docs/{id}/{$}", wrap(h.getDoc))
	mux.HandleFunc("DELETE /cosmos/{account}/dbs/{db}/colls/{coll}/docs/{id}", wrap(h.deleteDoc))
	mux.HandleFunc("DELETE /cosmos/{account}/dbs/{db}/colls/{coll}/docs/{id}/{$}", wrap(h.deleteDoc))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{coll}/changefeed", wrap(h.changeFeed))
	mux.HandleFunc("GET /cosmos/{account}/dbs/{db}/colls/{coll}/changefeed/{$}", wrap(h.changeFeed))
}

func (h *Handler) putAccount(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.DocumentDB/databaseAccounts/write") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	location := "eastus"
	var body struct {
		Location string `json:"location"`
		Kind     string `json:"kind"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if body.Location != "" {
		location = body.Location
	}
	if _, err := h.Store.UpsertCosmosAccount(sub, rg, name, location); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	// Master keys stay in store and are returned only from listKeys.
	writeJSON(w, http.StatusOK, cosmosAccountARM(r, sub, rg, name, location))
}

func (h *Handler) getAccount(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.DocumentDB/databaseAccounts/read") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	location, _, ok, err := h.Store.GetCosmosAccount(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, cosmosAccountARM(r, sub, rg, name, location))
}

func (h *Handler) listAccountsAtResourceGroup(w http.ResponseWriter, r *http.Request) {
	sub, rg := r.PathValue("sub"), r.PathValue("rg")
	if !h.require(w, r, "Microsoft.DocumentDB/databaseAccounts/read") {
		return
	}
	rows, err := h.Store.ListCosmosAccounts(sub, rg)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		value = append(value, cosmosAccountARM(r, row.SubscriptionID, row.ResourceGroup, row.Name, row.Location))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) listAccountsAtSubscription(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	scope := "/subscriptions/" + sub
	if _, ok := azauth.RequireARMBearer(w, r, h.Auth, h.Authz,
		"Microsoft.DocumentDB/databaseAccounts/read", scope); !ok {
		return
	}
	rows, err := h.Store.ListCosmosAccounts(sub, "")
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		value = append(value, cosmosAccountARM(r, row.SubscriptionID, row.ResourceGroup, row.Name, row.Location))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func cosmosRequestOrigin(r *http.Request) (scheme, host string) {
	scheme = "http"
	if r != nil {
		if r.TLS != nil {
			scheme = "https"
		}
		if r.Header != nil {
			if proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); proto == "http" || proto == "https" {
				scheme = strings.ToLower(proto)
			}
			if fh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); fh != "" {
				host = strings.TrimSuffix(fh, "/")
			}
		}
		if host == "" {
			host = strings.TrimSpace(r.Host)
		}
	}
	return scheme, host
}

func cosmosDocumentEndpoint(r *http.Request, name string) string {
	scheme, host := cosmosRequestOrigin(r)
	if host == "" {
		return "https://" + name + ".documents.azure.com"
	}
	return scheme + "://" + host + "/cosmos/" + name
}

func cosmosAccountARM(r *http.Request, sub, rg, name, location string) map[string]any {
	docEndpoint := cosmosDocumentEndpoint(r, name)
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.DocumentDB/databaseAccounts/" + name
	locations := []map[string]any{
		{
			"id":                id + "/locations/" + location,
			"locationName":      location,
			"documentEndpoint":  docEndpoint,
			"provisioningState": "Succeeded",
			"failoverPriority":  0,
			"isZoneRedundant":   false,
		},
	}
	failoverPolicies := []map[string]any{
		{"locationName": location, "failoverPriority": 0},
	}
	return map[string]any{
		"id":       id,
		"name":     name,
		"type":     "Microsoft.DocumentDB/databaseAccounts",
		"location": location,
		"tags":     map[string]string{},
		"kind":     "GlobalDocumentDB",
		"properties": map[string]any{
			"provisioningState":                  "Succeeded",
			"documentEndpoint":                   docEndpoint,
			"databaseAccountOfferType":           "Standard",
			"instanceId":                         name,
			"createMode":                         "Default",
			"publicNetworkAccess":                "Enabled",
			"minimalTlsVersion":                  "Tls12",
			"disableKeyBasedMetadataWriteAccess": false,
			"disableLocalAuth":                   false,
			"enableAutomaticFailover":            false,
			"enableMultipleWriteLocations":       false,
			"enableFreeTier":                     false,
			"enableAnalyticalStorage":            false,
			"isVirtualNetworkFilterEnabled":      false,
			"consistencyPolicy": map[string]any{
				"defaultConsistencyLevel": "Session",
				"maxIntervalInSeconds":    5,
				"maxStalenessPrefix":      100,
			},
			"locations":           locations,
			"writeLocations":      locations,
			"readLocations":       locations,
			"failoverPolicies":    failoverPolicies,
			"capabilities":        []any{},
			"ipRules":             []any{},
			"virtualNetworkRules": []any{},
			"restoreParameters":   nil,
			"backupPolicy": map[string]any{
				"type": "Periodic",
				"periodicModeProperties": map[string]any{
					"backupIntervalInMinutes":        240,
					"backupRetentionIntervalInHours": 8,
					"backupStorageRedundancy":        "Geo",
				},
			},
		},
	}
}

func (h *Handler) listKeys(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, actionListKeys) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	_, keys, ok, err := h.Store.GetCosmosAccountKeys(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"primaryMasterKey":           keys.Primary,
		"secondaryMasterKey":         keys.Secondary,
		"primaryReadonlyMasterKey":   keys.PrimaryReadOnly,
		"secondaryReadonlyMasterKey": keys.SecondaryReadOnly,
	})
}

func (h *Handler) listReadOnlyKeys(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, actionListKeys) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	_, keys, ok, err := h.Store.GetCosmosAccountKeys(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"primaryReadonlyMasterKey":   keys.PrimaryReadOnly,
		"secondaryReadonlyMasterKey": keys.SecondaryReadOnly,
	})
}

func (h *Handler) listConnectionStrings(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, actionListKeys) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	_, keys, ok, err := h.Store.GetCosmosAccountKeys(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "account not found")
		return
	}
	endpoint := cosmosDocumentEndpoint(r, name)
	entry := func(key, description, keyKind string) map[string]any {
		return map[string]any{
			"connectionString": "AccountEndpoint=" + endpoint + "/;AccountKey=" + key + ";",
			"description":      description,
			"keyKind":          keyKind,
			"type":             "Sql",
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connectionStrings": []map[string]any{
			entry(keys.Primary, "Primary SQL Connection String", "Primary"),
			entry(keys.Secondary, "Secondary SQL Connection String", "Secondary"),
			entry(keys.PrimaryReadOnly, "Primary Read-Only SQL Connection String", "PrimaryReadonly"),
			entry(keys.SecondaryReadOnly, "Secondary Read-Only SQL Connection String", "SecondaryReadonly"),
		},
	})
}

func (h *Handler) armGetSQLDatabase(w http.ResponseWriter, r *http.Request) {
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg +
		"/providers/Microsoft.DocumentDB/databaseAccounts/" + name
	if _, ok := azauth.RequireARMBearer(w, r, h.Auth, h.Authz,
		"Microsoft.DocumentDB/databaseAccounts/sqlDatabases/read", scope); !ok {
		return
	}
	if _, _, ok, err := h.Store.GetCosmosAccount(sub, rg, name); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		azerrors.NotFound(w, "account not found")
		return
	}
	db := r.PathValue("db")
	found, err := h.Store.HasCosmosDatabase(name, db)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.NotFound(w, "database not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":   scope + "/sqlDatabases/" + db,
		"name": db,
		"type": "Microsoft.DocumentDB/databaseAccounts/sqlDatabases",
		"properties": map[string]any{
			"resource": map[string]any{
				"id":    db,
				"_rid":  cosmosRID(name, "dbs", db),
				"_etag": storageETagString(name, "dbs", db),
				"_ts":   time.Now().Unix(),
				"colls": "colls/",
				"users": "users/",
				"_self": "dbs/" + db + "/",
			},
			"options": map[string]any{},
		},
	})
}

func (h *Handler) armGetSQLContainer(w http.ResponseWriter, r *http.Request) {
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg +
		"/providers/Microsoft.DocumentDB/databaseAccounts/" + name
	if _, ok := azauth.RequireARMBearer(w, r, h.Auth, h.Authz,
		"Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/read", scope); !ok {
		return
	}
	if _, _, ok, err := h.Store.GetCosmosAccount(sub, rg, name); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		azerrors.NotFound(w, "account not found")
		return
	}
	db, coll := r.PathValue("db"), r.PathValue("coll")
	foundDB, err := h.Store.HasCosmosDatabase(name, db)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !foundDB {
		azerrors.NotFound(w, "database not found")
		return
	}
	pk, found, err := h.Store.GetCosmosContainer(name, db, coll)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.NotFound(w, "container not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":   scope + "/sqlDatabases/" + db + "/containers/" + coll,
		"name": coll,
		"type": "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers",
		"properties": map[string]any{
			"resource": map[string]any{
				"id":    coll,
				"_rid":  cosmosRID(name, "colls", db, coll),
				"_etag": storageETagString(name, "colls", db, coll),
				"_ts":   time.Now().Unix(),
				"partitionKey": map[string]any{
					"paths":   []string{normalizeCosmosPartitionKey(pk)},
					"kind":    "Hash",
					"version": 2,
				},
				"indexingPolicy": map[string]any{
					"indexingMode": "consistent",
					"automatic":    true,
					"includedPaths": []map[string]any{
						{"path": "/*"},
					},
					"excludedPaths": []map[string]any{
						{"path": "/\"_etag\"/?"},
					},
				},
				"conflictResolutionPolicy": map[string]any{
					"mode":                        "LastWriterWins",
					"conflictResolutionPath":      "/_ts",
					"conflictResolutionProcedure": "",
				},
				"geospatialConfig": map[string]any{"type": "Geography"},
				"docs":             "docs/",
				"sprocs":           "sprocs/",
				"triggers":         "triggers/",
				"udfs":             "udfs/",
				"conflicts":        "conflicts/",
				"_self":            "dbs/" + db + "/colls/" + coll + "/",
			},
			"options": map[string]any{},
		},
	})
}

func (h *Handler) putSQLRoleAssignment(w http.ResponseWriter, r *http.Request) {
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg +
		"/providers/Microsoft.DocumentDB/databaseAccounts/" + name
	if _, ok := azauth.RequireARMBearer(w, r, h.Auth, h.Authz,
		"Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments/write", scope); !ok {
		return
	}
	var req struct {
		Properties map[string]any `json:"properties"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	id := scope + "/sqlRoleAssignments/" + r.PathValue("roleAssignmentId")
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         id,
		"name":       r.PathValue("roleAssignmentId"),
		"type":       "Microsoft.DocumentDB/databaseAccounts/sqlRoleAssignments",
		"properties": req.Properties,
	})
}

func (h *Handler) getDatabaseAccount(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsRead) {
		return
	}
	account := r.PathValue("account")
	endpoint := cosmosDocumentEndpoint(r, account)
	w.Header().Set("x-ms-max-media-storage-usage-mb", "1024")
	w.Header().Set("x-ms-media-storage-usage-mb", "0")
	cosmosJSON(w, http.StatusOK, map[string]any{
		"_self":                        "",
		"id":                           account,
		"media":                        "media/",
		"addresses":                    endpoint + "/",
		"_dbs":                         "//dbs/",
		"writableLocations":            []map[string]any{{"name": "East US", "databaseAccountEndpoint": endpoint}},
		"readableLocations":            []map[string]any{{"name": "East US", "databaseAccountEndpoint": endpoint}},
		"enableMultipleWriteLocations": false,
		"userConsistencyPolicy": map[string]any{
			"defaultConsistencyLevel": "Session",
			"maxStalenessPrefix":      100,
			"maxIntervalInSeconds":    5,
		},
		"systemReplicationPolicy": map[string]any{
			"maxIntervalInSeconds": 5,
			"maxLagCount":          10,
			"usingRegion":          "East US",
		},
		"readPolicy": map[string]any{
			"primaryReadCoefficient":   1,
			"secondaryReadCoefficient": 1,
		},
	})
}

func (h *Handler) listDatabases(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsRead) {
		return
	}
	account := r.PathValue("account")
	names, err := h.Store.ListCosmosDatabases(account)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	databases := make([]map[string]any, 0, len(names))
	for _, name := range names {
		databases = append(databases, cosmosDatabaseResource(account, name))
	}
	cosmosJSON(w, http.StatusOK, map[string]any{
		"_rid":      cosmosRID(account, "dbs"),
		"Databases": databases,
		"_count":    len(databases),
	})
}

func (h *Handler) listContainers(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsRead) {
		return
	}
	account, db := r.PathValue("account"), r.PathValue("db")
	found, err := h.Store.HasCosmosDatabase(account, db)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		cosmosError(w, http.StatusNotFound, "NotFound", "Database not found")
		return
	}
	records, err := h.Store.ListCosmosContainers(account, db)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	colls := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		colls = append(colls, cosmosContainerResource(account, db, rec.Name, rec.PartitionKey))
	}
	cosmosJSON(w, http.StatusOK, map[string]any{
		"_rid":                cosmosRID(account, "dbs", db),
		"DocumentCollections": colls,
		"_count":              len(colls),
	})
}

func (h *Handler) createDatabase(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsWrite) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	id, _ := body["id"].(string)
	if strings.TrimSpace(id) == "" {
		cosmosError(w, http.StatusBadRequest, "BadRequest", "database id is required")
		return
	}
	if err := h.Store.CreateCosmosDatabase(r.PathValue("account"), id); err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	db := cosmosDatabaseResource(r.PathValue("account"), id)
	w.Header().Set("etag", db["_etag"].(string))
	cosmosJSON(w, http.StatusCreated, db)
}

func (h *Handler) putDB(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsWrite) {
		return
	}
	account, dbName := r.PathValue("account"), r.PathValue("db")
	if err := h.Store.CreateCosmosDatabase(account, dbName); err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	db := cosmosDatabaseResource(account, dbName)
	w.Header().Set("etag", db["_etag"].(string))
	cosmosJSON(w, http.StatusOK, db)
}

func (h *Handler) getDB(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsRead) {
		return
	}
	account, dbName := r.PathValue("account"), r.PathValue("db")
	found, err := h.Store.HasCosmosDatabase(account, dbName)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		cosmosError(w, http.StatusNotFound, "NotFound", "Database not found")
		return
	}
	db := cosmosDatabaseResource(account, dbName)
	w.Header().Set("etag", db["_etag"].(string))
	cosmosJSON(w, http.StatusOK, db)
}

func (h *Handler) createContainer(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsWrite) {
		return
	}
	account, db := r.PathValue("account"), r.PathValue("db")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	id, _ := body["id"].(string)
	if strings.TrimSpace(id) == "" {
		cosmosError(w, http.StatusBadRequest, "BadRequest", "container id is required")
		return
	}
	foundDB, err := h.Store.HasCosmosDatabase(account, db)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !foundDB {
		cosmosError(w, http.StatusNotFound, "NotFound", "Database not found")
		return
	}
	pk := parseContainerPartitionKey(raw)
	if err := h.Store.CreateCosmosContainer(account, db, id, pk); err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	coll := cosmosContainerResource(account, db, id, pk)
	w.Header().Set("etag", coll["_etag"].(string))
	cosmosJSON(w, http.StatusCreated, coll)
}

func (h *Handler) putColl(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsWrite) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	pk := parseContainerPartitionKey(raw)
	account, db, collName := r.PathValue("account"), r.PathValue("db"), r.PathValue("coll")
	if err := h.Store.CreateCosmosContainer(account, db, collName, pk); err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	coll := cosmosContainerResource(account, db, collName, pk)
	w.Header().Set("etag", coll["_etag"].(string))
	cosmosJSON(w, http.StatusOK, coll)
}

func (h *Handler) getColl(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsRead) {
		return
	}
	pk, ok, err := h.Store.GetCosmosContainer(r.PathValue("account"), r.PathValue("db"), r.PathValue("coll"))
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok {
		cosmosError(w, http.StatusNotFound, "NotFound", "Container not found")
		return
	}
	coll := cosmosContainerResource(r.PathValue("account"), r.PathValue("db"), r.PathValue("coll"), pk)
	w.Header().Set("etag", coll["_etag"].(string))
	cosmosJSON(w, http.StatusOK, coll)
}

func cosmosDatabaseResource(account, id string) map[string]any {
	return map[string]any{
		"id":    id,
		"_rid":  cosmosRID(account, "dbs", id),
		"_self": "dbs/" + id + "/",
		"_etag": storageETagString(account, "dbs", id),
		"_ts":   time.Now().Unix(),
		"colls": "colls/",
		"users": "users/",
	}
}

func cosmosContainerResource(account, db, coll, pk string) map[string]any {
	return map[string]any{
		"id": coll,
		"partitionKey": map[string]any{
			"paths":   []string{normalizeCosmosPartitionKey(pk)},
			"kind":    "Hash",
			"version": 2,
		},
		"_rid":  cosmosRID(account, "colls", db, coll),
		"_self": "dbs/" + db + "/colls/" + coll + "/",
		"_etag": storageETagString(account, "colls", db, coll),
		"_ts":   time.Now().Unix(),
		"indexingPolicy": map[string]any{
			"indexingMode": "consistent",
			"automatic":    true,
			"includedPaths": []map[string]any{
				{"path": "/*"},
			},
			"excludedPaths": []map[string]any{
				{"path": "/\"_etag\"/?"},
			},
		},
		"conflictResolutionPolicy": map[string]any{
			"mode":                        "LastWriterWins",
			"conflictResolutionPath":      "/_ts",
			"conflictResolutionProcedure": "",
		},
		"geospatialConfig": map[string]any{"type": "Geography"},
		"docs":             "docs/",
		"sprocs":           "sprocs/",
		"triggers":         "triggers/",
		"udfs":             "udfs/",
		"conflicts":        "conflicts/",
	}
}

func cosmosRID(parts ...string) string {
	h := strings.ToLower(strings.Join(parts, "/"))
	if len(h) > 16 {
		h = h[:16]
	}
	return h
}

func storageETagString(parts ...string) string {
	return "\"" + cosmosRID(parts...) + "\""
}

func parseContainerPartitionKey(raw []byte) string {
	if len(raw) == 0 {
		return "/id"
	}
	var body struct {
		PartitionKey json.RawMessage `json:"partitionKey"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return "/id"
	}
	pkRaw := strings.TrimSpace(string(body.PartitionKey))
	if pkRaw == "" || pkRaw == "null" {
		return "/id"
	}
	var pkString string
	if err := json.Unmarshal(body.PartitionKey, &pkString); err == nil {
		return normalizeCosmosPartitionKey(pkString)
	}
	var pkObject struct {
		Paths []string `json:"paths"`
	}
	if err := json.Unmarshal(body.PartitionKey, &pkObject); err == nil {
		for _, p := range pkObject.Paths {
			if strings.TrimSpace(p) != "" {
				return normalizeCosmosPartitionKey(p)
			}
		}
	}
	return "/id"
}

func normalizeCosmosPartitionKey(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/id"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func requestPartitionKey(r *http.Request, id string) string {
	if pk := strings.TrimSpace(r.URL.Query().Get("pk")); pk != "" {
		return pk
	}
	if raw := strings.TrimSpace(r.Header.Get("x-ms-documentdb-partitionkey")); raw != "" {
		if pk, ok := parsePartitionKeyHeader(raw); ok {
			return pk
		}
	}
	return id
}

func parsePartitionKeyHeader(raw string) (string, bool) {
	var parsed any
	if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
		switch v := parsed.(type) {
		case []any:
			if len(v) == 0 {
				return "", false
			}
			return partitionKeyValueString(v[0])
		case string:
			return v, v != ""
		default:
			return partitionKeyValueString(v)
		}
	}
	raw = strings.Trim(strings.TrimSpace(raw), `"`)
	if raw != "" {
		return raw, true
	}
	return "", false
}

func partitionKeyValueString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, t != ""
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(t), true
	default:
		return "", false
	}
}

func (h *Handler) createOrUpsertDoc(w http.ResponseWriter, r *http.Request) {
	ctype := strings.ToLower(r.Header.Get("Content-Type"))
	isQueryPlan := strings.EqualFold(r.Header.Get("x-ms-cosmos-is-query-plan-request"), "true") ||
		strings.EqualFold(r.Header.Get("x-ms-documentdb-isquery-plan-request"), "true")
	isQuery := strings.Contains(ctype, "application/query+json") ||
		strings.EqualFold(r.Header.Get("x-ms-documentdb-isquery"), "true")
	action := actionItemsWrite
	if isQueryPlan || isQuery {
		action = actionItemsRead
	}
	if !h.authData(w, r, action) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	if isQueryPlan {
		h.handleQueryPlan(w, r, raw)
		return
	}
	if isQuery {
		h.handleQuery(w, r, raw)
		return
	}
	account, db, coll := r.PathValue("account"), r.PathValue("db"), r.PathValue("coll")
	pkPath, found, err := h.Store.GetCosmosContainer(account, db, coll)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		cosmosError(w, http.StatusNotFound, "NotFound", "Container not found")
		return
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", "invalid document JSON")
		return
	}
	id, _ := doc["id"].(string)
	if strings.TrimSpace(id) == "" {
		id = newRequestID()
		doc["id"] = id
		raw, _ = json.Marshal(doc)
	}
	pk := id
	if normalizeCosmosPartitionKey(pkPath) != "/id" {
		val, ok := extractPathValue(doc, pkPath)
		if !ok {
			cosmosError(w, http.StatusBadRequest, "BadRequest", "Partition key "+normalizeCosmosPartitionKey(pkPath)+" is missing")
			return
		}
		pk = val
	}
	isUpsert := strings.EqualFold(strings.TrimSpace(r.Header.Get("x-ms-documentdb-is-upsert")), "true")
	if !isUpsert {
		if _, exists, err := h.Store.GetCosmosItem(account, db, coll, id, pk); err != nil {
			cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		} else if exists {
			cosmosError(w, http.StatusConflict, "Conflict", "Entity with the specified id already exists in the system.")
			return
		}
	}
	if err := h.Store.UpsertCosmosItem(account, db, coll, id, pk, string(raw)); err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	w.Header().Set("etag", cosmosETag(raw))
	w.Header().Set("x-ms-documentdb-partitionkey", `["`+strings.ReplaceAll(pk, `"`, `\"`)+`"]`)
	status := http.StatusCreated
	if isUpsert {
		status = http.StatusOK
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func (h *Handler) handleQueryPlan(w http.ResponseWriter, r *http.Request, raw []byte) {
	// Minimal query plan accepted by the Python SDK: a single-partition
	// collection scan query plan with no aggregates/order-by clauses.
	var req map[string]any
	_ = json.Unmarshal(raw, &req)
	queryText, _ := req["query"].(string)
	if queryText == "" {
		queryText = "SELECT * FROM c"
	}
	cosmosJSON(w, http.StatusOK, map[string]any{
		"partitionedQueryExecutionInfoVersion": 2,
		"queryInfo": map[string]any{
			"distinctType":                "None",
			"top":                         nil,
			"orderBy":                     []any{},
			"orderByExpressions":          []any{},
			"groupByExpressions":          []any{},
			"groupByAliases":              []any{},
			"aggregates":                  []any{},
			"groupByAliasToAggregateType": map[string]any{},
			"rewrittenQuery":              "",
			"hasSelectValue":              false,
			"hasNonStreamingOrderBy":      false,
			"queryText":                   queryText,
		},
		"queryPlan": []map[string]any{
			{"queryPlanNode": map[string]any{
				"type": "Root",
				"children": []map[string]any{
					{"type": "CollectionScan"},
				},
			}},
		},
		"partitionedQueryExecutionInfo": map[string]any{},
	})
}

func (h *Handler) putDoc(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsWrite) {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", "invalid document JSON")
		return
	}
	id := r.PathValue("id")
	pk := requestPartitionKey(r, id)
	if err := h.Store.UpsertCosmosItem(r.PathValue("account"), r.PathValue("db"), r.PathValue("coll"), id, pk, string(raw)); err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	w.Header().Set("etag", cosmosETag(raw))
	cosmosJSON(w, http.StatusOK, doc)
}

func (h *Handler) getDoc(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsRead) {
		return
	}
	id := r.PathValue("id")
	pk := requestPartitionKey(r, id)
	body, ok, err := h.Store.GetCosmosItem(r.PathValue("account"), r.PathValue("db"), r.PathValue("coll"), id, pk)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok {
		cosmosError(w, http.StatusNotFound, "NotFound", "Entity with the specified id does not exist in the collection.")
		return
	}
	w.Header().Set("etag", cosmosETag([]byte(body)))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func (h *Handler) deleteDoc(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsWrite) {
		return
	}
	id := r.PathValue("id")
	pk := requestPartitionKey(r, id)
	ok, err := h.Store.DeleteCosmosItem(r.PathValue("account"), r.PathValue("db"), r.PathValue("coll"), id, pk)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok {
		cosmosError(w, http.StatusNotFound, "NotFound", "Entity with the specified id does not exist in the collection.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) queryDocs(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsRead) {
		return
	}
	q := r.URL.Query().Get("query")
	id := r.URL.Query().Get("id")
	if strings.TrimSpace(q) == "" && id != "" {
		docs, err := h.Store.QueryCosmosItemsByID(r.PathValue("account"), r.PathValue("db"), r.PathValue("coll"), id)
		if err != nil {
			cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		writeCosmosDocuments(w, docs)
		return
	}
	rawDocs, err := h.Store.ListCosmosItems(r.PathValue("account"), r.PathValue("db"), r.PathValue("coll"))
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if strings.TrimSpace(q) == "" {
		writeCosmosDocuments(w, rawDocs)
		return
	}
	results, err := EvaluateCosmosQuery(rawDocs, q, nil)
	if err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	writeCosmosDocumentRaw(w, results)
}

func queryPartitionKey(r *http.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	raw := strings.TrimSpace(r.Header.Get("x-ms-documentdb-partitionkey"))
	if raw == "" {
		return "", false
	}
	return parsePartitionKeyHeader(raw)
}

func filterCosmosDocsByPartitionKey(rawDocs []string, pkPath, pk string) []string {
	out := make([]string, 0, len(rawDocs))
	for _, raw := range rawDocs {
		var doc map[string]any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			continue
		}
		val, ok := extractPathValue(doc, pkPath)
		if ok && val == pk {
			out = append(out, raw)
		}
	}
	return out
}

func (h *Handler) handleQuery(w http.ResponseWriter, r *http.Request, raw []byte) {
	var body struct {
		Query      string `json:"query"`
		Parameters []any  `json:"parameters"`
	}
	_ = json.Unmarshal(raw, &body)
	account, db, coll := r.PathValue("account"), r.PathValue("db"), r.PathValue("coll")
	rawDocs, err := h.Store.ListCosmosItems(account, db, coll)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if pk, ok := queryPartitionKey(r); ok {
		pkPath, found, err := h.Store.GetCosmosContainer(account, db, coll)
		if err != nil {
			cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		if found {
			rawDocs = filterCosmosDocsByPartitionKey(rawDocs, pkPath, pk)
		}
	}
	if strings.TrimSpace(body.Query) == "" {
		writeCosmosDocuments(w, rawDocs)
		return
	}
	results, err := EvaluateCosmosQuery(rawDocs, body.Query, body.Parameters)
	if err != nil {
		cosmosError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	writeCosmosDocumentRaw(w, results)
}

func writeCosmosDocuments(w http.ResponseWriter, docs []string) {
	items := make([]json.RawMessage, 0, len(docs))
	for _, d := range docs {
		if json.Valid([]byte(d)) {
			items = append(items, json.RawMessage(d))
			continue
		}
		b, _ := json.Marshal(map[string]any{"raw": d})
		items = append(items, b)
	}
	writeCosmosDocumentRaw(w, items)
}

func writeCosmosDocumentRaw(w http.ResponseWriter, items []json.RawMessage) {
	if items == nil {
		items = []json.RawMessage{}
	}
	cosmosJSON(w, http.StatusOK, map[string]any{"Documents": items, "_count": len(items)})
}

func (h *Handler) changeFeed(w http.ResponseWriter, r *http.Request) {
	if !h.authData(w, r, actionItemsRead) {
		return
	}
	docs, err := h.Store.ListCosmosItems(r.PathValue("account"), r.PathValue("db"), r.PathValue("coll"))
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	writeCosmosDocuments(w, docs)
}

func newRequestID() string {
	return "00000000-0000-4000-8000-" + strconv.FormatInt(time.Now().UnixNano()%1e12, 10)
}

func (h *Handler) authData(w http.ResponseWriter, r *http.Request, action string) bool {
	account := r.PathValue("account")
	sub, rg, _, keys, exists, err := h.Store.GetCosmosAccountKeysByName(account)
	if err != nil {
		cosmosError(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return false
	}
	allKeys := []string{keys.Primary, keys.Secondary, keys.PrimaryReadOnly, keys.SecondaryReadOnly}
	matchesAnyKey := func(candidate string) bool {
		for _, k := range allKeys {
			if k != "" && candidate == k {
				return true
			}
		}
		return false
	}
	if hdr := strings.TrimSpace(r.Header.Get("x-ms-cosmos-account-key")); hdr != "" {
		// Legacy lab header path: never reveal whether the account name exists.
		if !exists || !matchesAnyKey(hdr) {
			cosmosError(w, http.StatusUnauthorized, "Unauthorized", "Invalid API key")
			return false
		}
		if action == actionItemsWrite &&
			((keys.PrimaryReadOnly != "" && hdr == keys.PrimaryReadOnly) ||
				(keys.SecondaryReadOnly != "" && hdr == keys.SecondaryReadOnly)) {
			cosmosError(w, http.StatusForbidden, "Forbidden", "Read-only keys cannot perform write operations.")
			return false
		}
		return true
	}
	if sig, ok := masterAuthorization(r); ok {
		// Standard Cosmos master-key HMAC path (accepts primary, secondary, and read-only keys).
		type keyCandidate struct {
			value    string
			readOnly bool
		}
		candidates := []keyCandidate{
			{keys.Primary, false},
			{keys.Secondary, false},
			{keys.PrimaryReadOnly, true},
			{keys.SecondaryReadOnly, true},
		}
		valid := false
		matchedReadOnly := false
		if exists {
			for _, k := range candidates {
				if k.value != "" && verifyCosmosMasterAuth(account, k.value, sig, r) {
					valid = true
					matchedReadOnly = k.readOnly
					break
				}
			}
		}
		if !valid {
			cosmosError(w, http.StatusUnauthorized, "Unauthorized", "Invalid API key")
			return false
		}
		if action == actionItemsWrite && matchedReadOnly {
			cosmosError(w, http.StatusForbidden, "Forbidden", "Read-only keys cannot perform write operations.")
			return false
		}
		return true
	}
	if authn.LooksLikeCosmosMasterAuthorization(r.Header.Get("Authorization")) {
		cosmosError(w, http.StatusUnauthorized, "Unauthorized", "Invalid API key")
		return false
	}
	scope := "/subscriptions/" + config.DefaultSubscriptionID
	if exists {
		scope = "/subscriptions/" + sub + "/resourceGroups/" + rg +
			"/providers/Microsoft.DocumentDB/databaseAccounts/" + account
	}
	// Official Cosmos SDK AAD authorization: type=aad&ver=1.0&sig=<token>.
	// Normalize it to a Bearer header for the shared data-plane authorizer.
	if typ, token, ok := authn.ParseCosmosAuthorization(r.Header.Get("Authorization")); ok && typ == "aad" {
		bearerReq := r.Clone(r.Context())
		bearerReq.Header = r.Header.Clone()
		bearerReq.Header.Set("Authorization", "Bearer "+token)
		if _, ok := azauth.RequireDataPlaneBearer(w, bearerReq, h.Auth, h.Authz, authn.Principal.AllowsCosmos, action, scope); !ok {
			return false
		}
		if !exists {
			cosmosError(w, http.StatusNotFound, "NotFound", "Account not found")
			return false
		}
		return true
	}
	if _, ok := azauth.RequireDataPlaneBearer(w, r, h.Auth, h.Authz, authn.Principal.AllowsCosmos, action, scope); !ok {
		return false
	}
	if !exists {
		cosmosError(w, http.StatusNotFound, "NotFound", "Account not found")
		return false
	}
	return true
}

func (h *Handler) require(w http.ResponseWriter, r *http.Request, action string) bool {
	scope := "/subscriptions/" + r.PathValue("sub") + "/resourceGroups/" + r.PathValue("rg")
	_, ok := azauth.RequireARMBearer(w, r, h.Auth, h.Authz, action, scope)
	return ok
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
