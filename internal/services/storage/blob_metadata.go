package storage

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"sort"
	"strings"
)

// metadataFromRequestHeaders collects x-ms-meta-* request headers into a
// lowercase metadata map for storage.
func metadataFromRequestHeaders(h http.Header) map[string]string {
	out := map[string]string{}
	for k, vals := range h {
		lower := strings.ToLower(strings.TrimSpace(k))
		if !strings.HasPrefix(lower, "x-ms-meta-") {
			continue
		}
		name := strings.TrimPrefix(lower, "x-ms-meta-")
		if name == "" {
			continue
		}
		out[name] = strings.Join(vals, ",")
	}
	return out
}

func applyBlobMetadataHeaders(h http.Header, metadataJSON string) {
	if strings.TrimSpace(metadataJSON) == "" {
		return
	}
	var meta map[string]string
	if err := json.Unmarshal([]byte(metadataJSON), &meta); err != nil {
		return
	}
	for k, v := range meta {
		name := strings.ToLower(strings.TrimSpace(k))
		if name == "" {
			continue
		}
		// Assign the lowercase header name directly so SDKs that derive metadata
		// keys from the wire header casing see the stored lowercase key.
		h["x-ms-meta-"+name] = []string{v}
	}
}

func blobTagsMap(tagsJSON string) map[string]string {
	out := map[string]string{}
	if strings.TrimSpace(tagsJSON) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(tagsJSON), &out)
	return out
}

type xmlBlobTag struct {
	Key   string `xml:"Key"`
	Value string `xml:"Value"`
}

type xmlBlobTagSet struct {
	Tag []xmlBlobTag `xml:"Tag"`
}

type xmlBlobTags struct {
	XMLName xml.Name      `xml:"Tags"`
	TagSet  xmlBlobTagSet `xml:"TagSet"`
}

func encodeBlobTagsXML(tags map[string]string) []byte {
	keys := make([]string, 0, len(tags))
	for k := range tags {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	doc := xmlBlobTags{}
	for _, k := range keys {
		doc.TagSet.Tag = append(doc.TagSet.Tag, xmlBlobTag{Key: k, Value: tags[k]})
	}
	var buf bytes.Buffer
	_, _ = buf.WriteString(xml.Header)
	_ = xml.NewEncoder(&buf).Encode(doc)
	return buf.Bytes()
}

func decodeBlobTags(raw []byte) (map[string]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return map[string]string{}, nil
	}
	out := map[string]string{}
	if trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	var doc struct {
		TagSet struct {
			Tags []xmlBlobTag `xml:"Tag"`
		} `xml:"TagSet"`
	}
	if err := xml.Unmarshal(trimmed, &doc); err != nil {
		return nil, err
	}
	if doc.TagSet.Tags == nil {
		// Accept any root name with TagSet text, but reject unrelated XML.
		if !strings.Contains(string(trimmed), "TagSet") && !strings.Contains(string(trimmed), "Tags") {
			return nil, errors.New("missing tag set")
		}
	}
	for _, t := range doc.TagSet.Tags {
		if strings.TrimSpace(t.Key) == "" {
			return nil, errors.New("tag key is required")
		}
		out[t.Key] = t.Value
	}
	return out, nil
}
