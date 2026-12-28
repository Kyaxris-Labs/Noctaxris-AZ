package storage

import (
	"encoding/xml"
	"net/http"
	"strconv"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// wantsAzureListXML reports Azure CLI / SDK list shapes.
// Bare path/list without Azure markers stays JSON.
func wantsAzureListXML(r *http.Request) bool {
	if r == nil {
		return false
	}
	q := r.URL.Query()
	restype := strings.ToLower(strings.TrimSpace(q.Get("restype")))
	comp := strings.ToLower(strings.TrimSpace(q.Get("comp")))
	if comp == "list" && (restype == "container" || restype == "service") {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "application/xml") || strings.Contains(accept, "text/xml") {
		return true
	}
	// Stock az storage / SDKs always send x-ms-version; lab curl SAS lists usually do not.
	if strings.TrimSpace(r.Header.Get("x-ms-version")) != "" && (comp == "list" || restype == "container" || restype == "service") {
		return true
	}
	return false
}

func serviceEndpoint(r *http.Request) string {
	if r == nil {
		return "http://127.0.0.1:4599/"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		host = "127.0.0.1:4599"
	}
	return scheme + "://" + host + "/"
}

type xmlBlobProperties struct {
	CreationTime    string `xml:"Creation-Time,omitempty"`
	LastModified    string `xml:"Last-Modified"`
	Etag            string `xml:"Etag"`
	ContentLength   int64  `xml:"Content-Length"`
	ContentType     string `xml:"Content-Type"`
	ContentEncoding string `xml:"Content-Encoding,omitempty"`
	ContentLanguage string `xml:"Content-Language,omitempty"`
	ContentMD5      string `xml:"Content-MD5,omitempty"`
	CacheControl    string `xml:"Cache-Control,omitempty"`
	BlobType        string `xml:"BlobType"`
	LeaseStatus     string `xml:"LeaseStatus"`
	LeaseState      string `xml:"LeaseState"`
	ServerEncrypted bool   `xml:"ServerEncrypted"`
}

type xmlBlob struct {
	Name       string            `xml:"Name"`
	Properties xmlBlobProperties `xml:"Properties"`
}

type xmlBlobs struct {
	Blob []xmlBlob `xml:"Blob"`
}

type xmlBlobResults struct {
	XMLName       xml.Name `xml:"EnumerationResults"`
	ServiceEP     string   `xml:"ServiceEndpoint,attr"`
	ContainerName string   `xml:"ContainerName,attr"`
	Prefix        string   `xml:"Prefix,omitempty"`
	Marker        string   `xml:"Marker,omitempty"`
	MaxResults    int      `xml:"MaxResults,omitempty"`
	Blobs         xmlBlobs `xml:"Blobs"`
	NextMarker    string   `xml:"NextMarker"`
}

func writeBlobEnumerationXMLRecords(w http.ResponseWriter, endpoint, container, prefix string, maxResults int, records []store.BlobRecord) {
	out := xmlBlobResults{
		ServiceEP:     endpoint,
		ContainerName: container,
		Prefix:        prefix,
		MaxResults:    maxResults,
		NextMarker:    "",
	}
	now := storageTimeNow()
	for _, rec := range records {
		if prefix != "" && !strings.HasPrefix(rec.Name, prefix) {
			continue
		}
		ct := rec.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		out.Blobs.Blob = append(out.Blobs.Blob, xmlBlob{
			Name: rec.Name,
			Properties: xmlBlobProperties{
				CreationTime:    now,
				LastModified:    now,
				Etag:            storageETagFor(rec.Content),
				ContentLength:   int64(len(rec.Content)),
				ContentType:     ct,
				BlobType:        "BlockBlob",
				LeaseStatus:     "unlocked",
				LeaseState:      "available",
				ServerEncrypted: false,
			},
		})
	}
	writeStorageXML(w, http.StatusOK, out)
}

type xmlContainerProperties struct {
	LastModified                string `xml:"Last-Modified"`
	Etag                        string `xml:"Etag"`
	LeaseStatus                 string `xml:"LeaseStatus"`
	LeaseState                  string `xml:"LeaseState"`
	HasImmutabilityPolicy       bool   `xml:"HasImmutabilityPolicy"`
	HasLegalHold                bool   `xml:"HasLegalHold"`
	ImmutableStorageWithVersing bool   `xml:"ImmutableStorageWithVersioningEnabled"`
}

type xmlContainer struct {
	Name       string                 `xml:"Name"`
	Properties xmlContainerProperties `xml:"Properties"`
}

type xmlContainers struct {
	Container []xmlContainer `xml:"Container"`
}

type xmlContainerResults struct {
	XMLName    xml.Name      `xml:"EnumerationResults"`
	ServiceEP  string        `xml:"ServiceEndpoint,attr"`
	Prefix     string        `xml:"Prefix,omitempty"`
	Marker     string        `xml:"Marker,omitempty"`
	Containers xmlContainers `xml:"Containers"`
	NextMarker string        `xml:"NextMarker"`
}

func writeContainerEnumerationXML(w http.ResponseWriter, endpoint, account, prefix string, names []string) {
	out := xmlContainerResults{ServiceEP: endpoint, Prefix: prefix, NextMarker: ""}
	now := storageTimeNow()
	for _, name := range names {
		if prefix != "" && !strings.HasPrefix(name, prefix) {
			continue
		}
		out.Containers.Container = append(out.Containers.Container, xmlContainer{
			Name: name,
			Properties: xmlContainerProperties{
				LastModified: now,
				Etag:         storageETagForString(account, name),
				LeaseStatus:  "unlocked",
				LeaseState:   "available",
			},
		})
	}
	writeStorageXML(w, http.StatusOK, out)
}

type xmlQueue struct {
	Name string `xml:"Name"`
}

type xmlQueues struct {
	Queue []xmlQueue `xml:"Queue"`
}

type xmlQueueResults struct {
	XMLName    xml.Name  `xml:"EnumerationResults"`
	ServiceEP  string    `xml:"ServiceEndpoint,attr"`
	Prefix     string    `xml:"Prefix,omitempty"`
	Marker     string    `xml:"Marker,omitempty"`
	Queues     xmlQueues `xml:"Queues"`
	NextMarker string    `xml:"NextMarker"`
}

func writeQueueEnumerationXML(w http.ResponseWriter, endpoint, prefix string, names []string) {
	out := xmlQueueResults{ServiceEP: endpoint, Prefix: prefix, NextMarker: ""}
	for _, name := range names {
		if prefix != "" && !strings.HasPrefix(name, prefix) {
			continue
		}
		out.Queues.Queue = append(out.Queues.Queue, xmlQueue{Name: name})
	}
	writeStorageXML(w, http.StatusOK, out)
}

type xmlQueueMessage struct {
	MessageId       string `xml:"MessageId"`
	InsertionTime   string `xml:"InsertionTime"`
	ExpirationTime  string `xml:"ExpirationTime"`
	PopReceipt      string `xml:"PopReceipt,omitempty"`
	TimeNextVisible string `xml:"TimeNextVisible,omitempty"`
	DequeueCount    int    `xml:"DequeueCount"`
	MessageText     string `xml:"MessageText,omitempty"`
}

type xmlQueuePutMessage struct {
	MessageId       string `xml:"MessageId"`
	InsertionTime   string `xml:"InsertionTime"`
	ExpirationTime  string `xml:"ExpirationTime"`
	PopReceipt      string `xml:"PopReceipt"`
	TimeNextVisible string `xml:"TimeNextVisible"`
}

type xmlQueueMessagesList struct {
	XMLName xml.Name          `xml:"QueueMessagesList"`
	Message []xmlQueueMessage `xml:"QueueMessage"`
}

type xmlQueuePutList struct {
	XMLName xml.Name             `xml:"QueueMessagesList"`
	Message []xmlQueuePutMessage `xml:"QueueMessage"`
}

func queueMessageXML(m store.QueueMessage, includeReceipt bool) xmlQueueMessage {
	inserted, expires, visible := queueTimes(m.InsertedAt)
	out := xmlQueueMessage{
		MessageId:      strconv.FormatInt(m.ID, 10),
		InsertionTime:  inserted.Format(http.TimeFormat),
		ExpirationTime: expires.Format(http.TimeFormat),
		DequeueCount:   0,
		MessageText:    m.Body,
	}
	if includeReceipt {
		out.PopReceipt = queuePopReceipt(m)
		out.TimeNextVisible = visible.Format(http.TimeFormat)
	}
	return out
}

func writeQueueMessagesXML(w http.ResponseWriter, code int, msgs []store.QueueMessage, includeReceipt bool) {
	out := xmlQueueMessagesList{}
	for _, m := range msgs {
		out.Message = append(out.Message, queueMessageXML(m, includeReceipt))
	}
	writeStorageXML(w, code, out)
}

func writeQueuePutXML(w http.ResponseWriter, m store.QueueMessage) {
	inserted, expires, visible := queueTimes(m.InsertedAt)
	out := xmlQueuePutList{
		Message: []xmlQueuePutMessage{{
			MessageId:       strconv.FormatInt(m.ID, 10),
			InsertionTime:   inserted.Format(http.TimeFormat),
			ExpirationTime:  expires.Format(http.TimeFormat),
			PopReceipt:      queuePopReceipt(m),
			TimeNextVisible: visible.Format(http.TimeFormat),
		}},
	}
	writeStorageXML(w, http.StatusCreated, out)
}
