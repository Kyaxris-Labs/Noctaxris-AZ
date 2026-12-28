package cosmos

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
)

// verifyCosmosMasterAuth verifies the official Cosmos DB master-key
// Authorization header (type=master&ver=1.0&sig=...) against the account key.
func verifyCosmosMasterAuth(account, accountKey, sig string, r *http.Request) bool {
	if accountKey == "" || sig == "" || r == nil || r.URL == nil {
		return false
	}
	key, err := base64.StdEncoding.DecodeString(accountKey)
	if err != nil {
		key = []byte(accountKey)
	}
	verb := strings.ToLower(r.Method)
	xDate := strings.TrimSpace(r.Header.Get("x-ms-date"))
	httpDate := strings.TrimSpace(r.Header.Get("Date"))
	resourceType, links := cosmosAuthResource(r.URL.Path, account)
	if resourceType == "" {
		return false
	}
	resourceTypes := []string{resourceType}
	if resourceType == "databaseaccount" {
		// The Python SDK signs the database-account read with an empty
		// resource type; raw REST docs use databaseaccount. Accept both.
		resourceTypes = append(resourceTypes, "")
	}
	datePairs := [][2]string{{strings.ToLower(xDate), strings.ToLower(httpDate)}}
	if xDate != strings.ToLower(xDate) || httpDate != strings.ToLower(httpDate) {
		datePairs = append(datePairs, [2]string{xDate, httpDate})
	}
	linkVariants := make([]string, 0, len(links)*2)
	for _, link := range links {
		linkVariants = append(linkVariants, link)
		if low := strings.ToLower(link); low != link {
			linkVariants = append(linkVariants, low)
		}
	}
	for _, rt := range resourceTypes {
		for _, link := range linkVariants {
			for _, dates := range datePairs {
				text := verb + "\n" + rt + "\n" + link + "\n" + dates[0] + "\n" + dates[1] + "\n"
				mac := hmac.New(sha256.New, key)
				_, _ = mac.Write([]byte(text))
				want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
				if hmac.Equal([]byte(want), []byte(sig)) {
					return true
				}
			}
		}
	}
	return false
}

// cosmosAuthResource derives the Cosmos auth resource type and candidate
// resource links for the emulator data-plane path /cosmos/{account}/...
func cosmosAuthResource(path, account string) (resourceType string, links []string) {
	prefix := "/cosmos/" + account
	rest := strings.TrimPrefix(path, prefix)
	if rest == path {
		return "", nil
	}
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return "databaseaccount", []string{""}
	}
	raw := strings.Split(rest, "/")
	segments := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			segments = append(segments, s)
		}
	}
	if len(segments) == 0 {
		return "databaseaccount", []string{""}
	}
	if len(segments)%2 == 1 {
		// Path ends with a resource type segment: SDK create/feed operations
		// sign the parent resource link (for /dbs, the empty root link).
		resourceType = strings.ToLower(segments[len(segments)-1])
		parent := strings.Join(segments[:len(segments)-1], "/")
		full := strings.Join(segments, "/")
		if parent == full {
			return resourceType, []string{parent}
		}
		return resourceType, []string{parent, full}
	}
	resourceType = strings.ToLower(segments[len(segments)-2])
	return resourceType, []string{strings.Join(segments, "/")}
}

func masterAuthorization(r *http.Request) (string, bool) {
	return authn.ParseCosmosMasterAuthorization(r.Header.Get("Authorization"))
}
