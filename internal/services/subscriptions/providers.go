package subscriptions

import (
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
)

var builtinProviderNamespaces = []string{
	"Microsoft.Storage",
	"Microsoft.KeyVault",
	"Microsoft.Authorization",
	"Microsoft.ManagedIdentity",
	"Microsoft.ServiceBus",
	"Microsoft.Web",
	"Microsoft.AppConfiguration",
	"Microsoft.Insights",
	"Microsoft.Compute",
	"Microsoft.ContainerRegistry",
	"Microsoft.ContainerService",
	"Microsoft.Logic",
	"Microsoft.Automation",
	"Microsoft.Management",
	"Microsoft.ResourceGraph",
	"Microsoft.Security",
	"Microsoft.App",
	"Microsoft.DocumentDB",
	"Microsoft.EventHub",
	"Microsoft.EventGrid",
	"Microsoft.Resources",
	"Microsoft.CognitiveServices",
	"Microsoft.Communication",
}

func providerNamespaces() []string {
	return append([]string(nil), builtinProviderNamespaces...)
}

func providerJSON(subID, namespace, state string) map[string]any {
	if strings.TrimSpace(state) == "" {
		state = "Registered"
	}
	return map[string]any{
		"id":                                "/subscriptions/" + subID + "/providers/" + namespace,
		"namespace":                         namespace,
		"registrationState":                 state,
		"registrationPolicy":                nil,
		"providerAuthorizationConsentState": nil,
		"resourceTypes":                     []any{},
	}
}

func (s *Service) getProvider(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	namespace := strings.TrimSpace(r.PathValue("namespace"))
	if _, ok := s.requireExistingSubscription(w, r, "Microsoft.Resources/providers/read", subID); !ok {
		return
	}
	for _, known := range builtinProviderNamespaces {
		if strings.EqualFold(known, namespace) {
			writeJSON(w, http.StatusOK, providerJSON(subID, known, "Registered"))
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{
		"error": map[string]any{
			"code":    "NoRegisteredProviderFound",
			"message": "No registered resource provider found for location and api-version for namespace '" + namespace + "'.",
		},
	})
}

func (s *Service) registerProvider(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	namespace := strings.TrimSpace(r.PathValue("namespace"))
	if _, ok := s.requireExistingSubscription(w, r, "Microsoft.Resources/providers/register/action", subID); !ok {
		return
	}
	for _, known := range builtinProviderNamespaces {
		if strings.EqualFold(known, namespace) {
			state := "Registered"
			if strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/unregister") {
				state = "NotRegistered"
			}
			writeJSON(w, http.StatusOK, providerJSON(subID, known, state))
			return
		}
	}
	azerrors.WriteARM(w, http.StatusNotFound, "NoRegisteredProviderFound",
		"No registered resource provider found for namespace '"+namespace+"'.")
}
