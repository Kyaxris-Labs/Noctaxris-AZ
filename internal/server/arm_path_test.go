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
		{"/subscriptions/s/resourcegroups/rg/providers/microsoft.eventgrid/topics/eg1/providers/microsoft.eventgrid/eventsubscriptions/es1",
			"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventGrid/topics/eg1/providers/Microsoft.EventGrid/eventSubscriptions/es1"},
		{"/subscriptions/s/resourceGroups/rg/providers/MICROSOFT.EVENTGRID/topics/eg1/listkeys",
			"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventGrid/topics/eg1/listKeys"},
		{"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventGrid/topictypes/Microsoft.Resources.ResourceGroups/eventsubscriptions",
			"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventGrid/topicTypes/Microsoft.Resources.ResourceGroups/eventSubscriptions"},
		{"/keyvault/kv-ci/secrets/demo", "/keyvault/kv-ci/secrets/demo"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := canonicalizeARMPath(tc.in); got != tc.want {
			t.Fatalf("canonicalizeARMPath(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}
