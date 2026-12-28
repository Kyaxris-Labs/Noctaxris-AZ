package table

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

const (
	odataKindTables   = "tables"
	odataKindTable    = "table"
	odataKindEntities = "entities"
	odataKindEntity   = "entity"
)

type odataTarget struct {
	Kind  string
	Table string
	PK    string
	RK    string
}

var (
	odataTableItemPattern = regexp.MustCompile(`(?i)^Tables\('((?:''|[^'])*)'\)$`)
	odataKeyPattern       = regexp.MustCompile(`(?i)(PartitionKey|RowKey)\s*=\s*'((?:''|[^'])*)'`)
)

func parseODataSegment(seg string) (odataTarget, bool) {
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return odataTarget{}, false
	}
	if strings.EqualFold(seg, "Tables") {
		return odataTarget{Kind: odataKindTables}, true
	}
	if m := odataTableItemPattern.FindStringSubmatch(seg); len(m) == 2 {
		return odataTarget{Kind: odataKindTable, Table: strings.ReplaceAll(m[1], "''", "'")}, true
	}
	i := strings.IndexByte(seg, '(')
	if i <= 0 || !strings.HasSuffix(seg, ")") {
		return odataTarget{}, false
	}
	table := strings.TrimSpace(seg[:i])
	if table == "" || strings.EqualFold(table, "Tables") {
		return odataTarget{}, false
	}
	inner := strings.TrimSpace(seg[i+1 : len(seg)-1])
	if inner == "" {
		return odataTarget{Kind: odataKindEntities, Table: table}, true
	}
	matches := odataKeyPattern.FindAllStringSubmatch(inner, -1)
	pk, rk := "", ""
	havePK, haveRK := false, false
	for _, m := range matches {
		val := strings.ReplaceAll(m[2], "''", "'")
		switch strings.ToLower(m[1]) {
		case "partitionkey":
			pk, havePK = val, true
		case "rowkey":
			rk, haveRK = val, true
		}
	}
	if havePK && haveRK {
		return odataTarget{Kind: odataKindEntity, Table: table, PK: pk, RK: rk}, true
	}
	return odataTarget{}, false
}

func isStandardTableRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if strings.TrimSpace(r.Header.Get("x-ms-version")) != "" ||
		strings.TrimSpace(r.Header.Get("DataServiceVersion")) != "" ||
		strings.TrimSpace(r.Header.Get("Prefer")) != "" {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "odata") || strings.Contains(accept, "application/xml") ||
		strings.Contains(accept, "text/xml") || strings.Contains(accept, "application/atom+xml") {
		return true
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	return strings.Contains(ct, "odata")
}

func odataFormat(r *http.Request) string {
	raw := ""
	if r != nil {
		raw = r.URL.Query().Get("$format")
		if raw == "" {
			raw = r.Header.Get("Accept")
		}
	}
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "nometadata"):
		return "nometadata"
	case strings.Contains(lower, "fullmetadata"):
		return "fullmetadata"
	default:
		return "minimalmetadata"
	}
}

func standardRequestScheme(r *http.Request) string {
	if r != nil && r.TLS != nil {
		return "https"
	}
	if r != nil {
		if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			return strings.ToLower(strings.TrimSpace(strings.Split(proto, ",")[0]))
		}
	}
	return "http"
}

func odataServiceBase(r *http.Request, account string) string {
	if origin := config.OriginFromRequest(r); origin != "" {
		return origin + "/table/" + account
	}
	return "https://" + account + ".table.core.windows.net"
}

func newTableRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-0000-0000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func prepareODataHeaders(w http.ResponseWriter, r *http.Request) {
	if w.Header().Get("x-ms-request-id") == "" {
		id := ""
		if r != nil {
			id = strings.TrimSpace(r.Header.Get("X-Request-Id"))
		}
		if id == "" {
			id = newTableRequestID()
		}
		w.Header().Set("x-ms-request-id", id)
	}
	version := "2019-02-02"
	if r != nil {
		if v := strings.TrimSpace(r.Header.Get("x-ms-version")); v != "" {
			version = v
		}
		if cid := strings.TrimSpace(r.Header.Get("x-ms-client-request-id")); cid != "" {
			w.Header().Set("x-ms-client-request-id", cid)
		}
	}
	w.Header().Set("x-ms-version", version)
	w.Header().Set("DataServiceVersion", "3.0")
	w.Header().Set("Date", time.Now().UTC().Format(http.TimeFormat))
}

func writeODataJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	prepareODataHeaders(w, r)
	ct := "application/json;odata=minimalmetadata;streaming=true;charset=utf-8"
	if odataFormat(r) == "nometadata" {
		ct = "application/json;odata=nometadata;streaming=true;charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeODataError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	prepareODataHeaders(w, r)
	w.Header().Set("x-ms-error-code", code)
	w.Header().Set("Content-Type", "application/json;odata=minimalmetadata;streaming=true;charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"odata.error": map[string]any{
			"code": code,
			"message": map[string]any{
				"lang":  "en-US",
				"value": message,
			},
		},
	})
}

// tableStorageError returns the legacy ARM-lite JSON for lab clients and an
// odata.error body for standard Table SDK/CLI requests.
func tableStorageError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	if isStandardTableRequest(r) {
		writeODataError(w, r, status, code, message)
		return
	}
	// Preserve the previous handler error envelope for non-standard lab paths.
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("x-ms-error-code", code)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"code": code, "message": message},
	})
}

func (h *Handler) odataTableExists(w http.ResponseWriter, r *http.Request, account, table string) bool {
	ok, err := h.Store.TableExists(account, table)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !ok {
		writeODataError(w, r, http.StatusNotFound, "TableNotFound", "The table specified does not exist.")
		return false
	}
	return true
}

func (h *Handler) serveODataListTables(w http.ResponseWriter, r *http.Request, account string) {
	names, err := h.Store.ListTables(account)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	body := map[string]any{}
	if odataFormat(r) != "nometadata" {
		body["odata.metadata"] = odataServiceBase(r, account) + "/$metadata#Tables"
	}
	value := make([]map[string]any, 0, len(names))
	for _, name := range names {
		value = append(value, map[string]any{"TableName": name})
	}
	body["value"] = value
	writeODataJSON(w, r, http.StatusOK, body)
}

func (h *Handler) serveODataCreateTable(w http.ResponseWriter, r *http.Request, account string) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeODataError(w, r, http.StatusBadRequest, "InvalidInput", "unable to read request body")
		return
	}
	name := ""
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		var doc struct {
			TableName string `xml:"TableName"`
		}
		if err := xml.Unmarshal(trimmed, &doc); err != nil {
			writeODataError(w, r, http.StatusBadRequest, "InvalidInput", "invalid table body")
			return
		}
		name = strings.TrimSpace(doc.TableName)
	} else if len(trimmed) > 0 {
		var doc struct {
			TableName string `json:"TableName"`
		}
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			writeODataError(w, r, http.StatusBadRequest, "InvalidInput", "invalid table body")
			return
		}
		name = strings.TrimSpace(doc.TableName)
	}
	if name == "" {
		writeODataError(w, r, http.StatusBadRequest, "PropertiesNeedValue", "The table name is required.")
		return
	}
	exists, err := h.Store.TableExists(account, name)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if exists {
		writeODataError(w, r, http.StatusConflict, "TableAlreadyExists", "The table specified already exists.")
		return
	}
	if err := h.Store.CreateTable(account, name); err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Prefer")), "return-no-content") {
		prepareODataHeaders(w, r)
		w.Header().Set("Preference-Applied", "return-no-content")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	body := map[string]any{"TableName": name}
	if odataFormat(r) != "nometadata" {
		body["odata.metadata"] = odataServiceBase(r, account) + "/$metadata#Tables/@Element"
		body["odata.type"] = "account.tables"
		body["odata.id"] = odataServiceBase(r, account) + "/Tables('" + strings.ReplaceAll(name, "'", "''") + "')"
		body["odata.editLink"] = odataServiceBase(r, account) + "/Tables('" + strings.ReplaceAll(name, "'", "''") + "')"
	}
	writeODataJSON(w, r, http.StatusCreated, body)
}

func (h *Handler) serveODataGetTable(w http.ResponseWriter, r *http.Request, account, table string) {
	if !h.odataTableExists(w, r, account, table) {
		return
	}
	body := map[string]any{"TableName": table}
	if odataFormat(r) != "nometadata" {
		body["odata.metadata"] = odataServiceBase(r, account) + "/$metadata#Tables/@Element"
		body["odata.type"] = "account.tables"
		body["odata.id"] = odataServiceBase(r, account) + "/Tables('" + strings.ReplaceAll(table, "'", "''") + "')"
		body["odata.editLink"] = odataServiceBase(r, account) + "/Tables('" + strings.ReplaceAll(table, "'", "''") + "')"
	}
	writeODataJSON(w, r, http.StatusOK, body)
}

func (h *Handler) serveODataDeleteTable(w http.ResponseWriter, r *http.Request, account, table string) {
	if !h.odataTableExists(w, r, account, table) {
		return
	}
	if err := h.Store.DeleteTable(account, table); err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	prepareODataHeaders(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func odataTimestamp() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.0000000Z")
}

func standardEntityRow(e store.TableEntity, format string, selected map[string]bool) map[string]any {
	row := map[string]any{
		"PartitionKey": e.PartitionKey,
		"RowKey":       e.RowKey,
	}
	if format != "nometadata" {
		row["odata.etag"] = e.ETag
		row["Timestamp"] = odataTimestamp()
	}
	for k, v := range e.Properties {
		if k == "PartitionKey" || k == "RowKey" || k == "Timestamp" || strings.HasPrefix(k, "odata.") {
			continue
		}
		if selected != nil && !selected[strings.TrimSuffix(k, "@odata.type")] {
			continue
		}
		row[k] = v
	}
	return row
}

func parseSelectedProperties(r *http.Request) map[string]bool {
	raw := strings.TrimSpace(r.URL.Query().Get("$select"))
	if raw == "" {
		return nil
	}
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out[p] = true
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseStandardTop(r *http.Request) (int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("$top"))
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("$top must be a non-negative integer")
	}
	return n, nil
}

func (h *Handler) serveODataQueryEntities(w http.ResponseWriter, r *http.Request, account, table string) {
	if !h.odataTableExists(w, r, account, table) {
		return
	}
	top, err := parseStandardTop(r)
	if err != nil {
		writeODataError(w, r, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	pk, rk, propEq := parseFilterLite(r.URL.Query().Get("$filter"))
	ents, err := h.Store.QueryEntities(account, table, pk, rk, propEq, top)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	format := odataFormat(r)
	selected := parseSelectedProperties(r)
	value := make([]map[string]any, 0, len(ents))
	for _, e := range ents {
		value = append(value, standardEntityRow(e, format, selected))
	}
	body := map[string]any{"value": value}
	if format != "nometadata" {
		body["odata.metadata"] = odataServiceBase(r, account) + "/$metadata#" + table
	}
	writeODataJSON(w, r, http.StatusOK, body)
}

func readODataEntityBody(r *http.Request) (props map[string]any, pk, rk string, err error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return nil, "", "", err
	}
	props = map[string]any{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, "", "", fmt.Errorf("request body is required")
	}
	if trimmed[0] == '<' {
		if err := parseXMLEntity(trimmed, props); err != nil {
			return nil, "", "", err
		}
	} else {
		if err := json.Unmarshal(trimmed, &props); err != nil {
			return nil, "", "", err
		}
	}
	if p, ok := props["PartitionKey"].(string); ok {
		pk = p
	}
	if rkVal, ok := props["RowKey"].(string); ok {
		rk = rkVal
	}
	for _, key := range []string{"PartitionKey", "RowKey", "Timestamp"} {
		delete(props, key)
	}
	for key := range props {
		if strings.HasPrefix(key, "odata.") {
			delete(props, key)
		}
	}
	return props, pk, rk, nil
}

func parseXMLEntity(raw []byte, props map[string]any) error {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var stack []string
	var text strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			text.Reset()
		case xml.CharData:
			text.Write([]byte(t))
		case xml.EndElement:
			if len(stack) > 0 {
				name := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				val := strings.TrimSpace(text.String())
				if len(stack) > 0 && name != "properties" && name != "entity" && name != "content" {
					props[name] = val
				}
				text.Reset()
			}
		}
	}
	return nil
}

func (h *Handler) serveODataInsertEntity(w http.ResponseWriter, r *http.Request, account, table string) {
	if !h.odataTableExists(w, r, account, table) {
		return
	}
	props, pk, rk, err := readODataEntityBody(r)
	if err != nil {
		writeODataError(w, r, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	if pk == "" || rk == "" {
		writeODataError(w, r, http.StatusBadRequest, "PropertiesNeedValue", "PartitionKey and RowKey are required.")
		return
	}
	etag, created, err := h.Store.InsertEntity(account, table, pk, rk, props)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !created {
		writeODataError(w, r, http.StatusConflict, "EntityAlreadyExists", "The specified entity already exists.")
		return
	}
	prepareODataHeaders(w, r)
	w.Header().Set("ETag", etag)
	if strings.Contains(strings.ToLower(r.Header.Get("Prefer")), "return-no-content") {
		w.Header().Set("Preference-Applied", "return-no-content")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	row := standardEntityRow(store.TableEntity{PartitionKey: pk, RowKey: rk, ETag: etag, Properties: props}, odataFormat(r), nil)
	if odataFormat(r) != "nometadata" {
		row["odata.metadata"] = odataServiceBase(r, account) + "/$metadata#" + table + "/@Element"
	}
	writeODataJSON(w, r, http.StatusCreated, row)
}

func (h *Handler) serveODataGetEntity(w http.ResponseWriter, r *http.Request, account, table, pk, rk string) {
	if !h.odataTableExists(w, r, account, table) {
		return
	}
	ent, ok, err := h.Store.GetEntity(account, table, pk, rk)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		writeODataError(w, r, http.StatusNotFound, "ResourceNotFound", "The specified resource does not exist.")
		return
	}
	format := odataFormat(r)
	row := standardEntityRow(ent, format, parseSelectedProperties(r))
	if format != "nometadata" {
		row["odata.metadata"] = odataServiceBase(r, account) + "/$metadata#" + table + "/@Element"
	}
	prepareODataHeaders(w, r)
	w.Header().Set("ETag", ent.ETag)
	writeODataJSON(w, r, http.StatusOK, row)
}

func (h *Handler) serveODataWriteEntity(w http.ResponseWriter, r *http.Request, account, table, pk, rk string, merge bool) {
	if !h.odataTableExists(w, r, account, table) {
		return
	}
	props, bodyPK, bodyRK, err := readODataEntityBody(r)
	if err != nil {
		writeODataError(w, r, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	if pk == "" {
		pk = bodyPK
	}
	if rk == "" {
		rk = bodyRK
	}
	if pk == "" || rk == "" {
		writeODataError(w, r, http.StatusBadRequest, "PropertiesNeedValue", "PartitionKey and RowKey are required.")
		return
	}
	existing, found, err := h.Store.GetEntity(account, table, pk, rk)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	ifMatch := strings.TrimSpace(r.Header.Get("If-Match"))
	if ifMatch != "" {
		if !found {
			writeODataError(w, r, http.StatusNotFound, "ResourceNotFound", "The specified resource does not exist.")
			return
		}
		if ifMatch != "*" && ifMatch != existing.ETag {
			writeODataError(w, r, http.StatusPreconditionFailed, "UpdateConditionNotSatisfied", "The update condition specified in the request was not satisfied.")
			return
		}
	}
	etag, err := h.Store.UpsertEntity(account, table, pk, rk, props, merge)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	prepareODataHeaders(w, r)
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) serveODataDeleteEntity(w http.ResponseWriter, r *http.Request, account, table, pk, rk string) {
	if !h.odataTableExists(w, r, account, table) {
		return
	}
	existing, found, err := h.Store.GetEntity(account, table, pk, rk)
	if err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		writeODataError(w, r, http.StatusNotFound, "ResourceNotFound", "The specified resource does not exist.")
		return
	}
	if ifMatch := strings.TrimSpace(r.Header.Get("If-Match")); ifMatch != "" && ifMatch != "*" && ifMatch != existing.ETag {
		writeODataError(w, r, http.StatusPreconditionFailed, "UpdateConditionNotSatisfied", "The update condition specified in the request was not satisfied.")
		return
	}
	if _, err := h.Store.DeleteEntity(account, table, pk, rk); err != nil {
		writeODataError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	prepareODataHeaders(w, r)
	w.WriteHeader(http.StatusNoContent)
}
