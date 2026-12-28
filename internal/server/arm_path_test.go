package server

import "testing"

func TestCanonicalizeARMPath(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in, want string
	}{
		{"/subscriptions/s/resourcegroups/rg", "/subscriptions/s/resourceGroups/rg"},
		{"/subscriptions/s/resourcegroups/rg/providers/Microsoft.Storage/storageAccounts/stci",
			"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/stci"},
		{"/subscriptions/s/resourceGroups/rg", "/subscriptions/s/resourceGroups/rg"},
		{"/subscriptions/s/RESOURCEGROUPS/rg", "/subscriptions/s/resourceGroups/rg"},
		{"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns/eventhubs/h/consumerGroups/cg",
			"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns/eventhubs/h/consumergroups/cg"},
		{"/subscriptions/s/resourceGroups/rg/providers/microsoft.eventhub/namespaces/ns/eventHubs/h/authorizationrules/r",
			"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns/eventhubs/h/authorizationRules/r"},
		{"/subscriptions/s/resourcegroups/rg/providers/microsoft.authorization/roledefinitions",
			"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Authorization/roleDefinitions"},
		{"/subscriptions/s/providers/Microsoft.Authorization/roleassignments/ra1",
			"/subscriptions/s/providers/Microsoft.Authorization/roleAssignments/ra1"},
		{"/keyvault/kv-ci/secrets/demo", "/keyvault/kv-ci/secrets/demo"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := canonicalizeARMPath(tc.in); got != tc.want {
			t.Fatalf("canonicalizeARMPath(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}
