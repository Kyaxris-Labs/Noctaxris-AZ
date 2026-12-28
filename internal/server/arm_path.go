package server

import "strings"

// canonicalizeARMPath maps the Resource Groups REST segment `resourcegroups`
// (see https://learn.microsoft.com/en-us/rest/api/resources/resource-groups/create-or-update)
// to `resourceGroups`, which is the casing used in Azure resource IDs and in
// nested provider routes. Go's ServeMux is case-sensitive; ARM is not.
func canonicalizeARMPath(path string) string {
	lower := strings.ToLower(path)
	if path == "" || (!strings.Contains(lower, "resourcegroups") &&
		!strings.Contains(lower, "authorizationrules") &&
		!strings.Contains(lower, "consumergroups") &&
		!strings.Contains(lower, "eventhubs") &&
		!strings.Contains(lower, "microsoft.eventhub") &&
		!strings.Contains(lower, "microsoft.eventgrid") &&
		!strings.Contains(lower, "eventsubscriptions") &&
		!strings.Contains(lower, "topictypes") &&
		!strings.Contains(lower, "listkeys") &&
		!strings.Contains(lower, "microsoft.authorization") &&
		!strings.Contains(lower, "roledefinitions") &&
		!strings.Contains(lower, "roleassignments")) {
		return path
	}
	parts := strings.Split(path, "/")
	changed := false
	for i, p := range parts {
		pl := strings.ToLower(p)
		switch {
		case pl == "resourcegroups" && p != "resourceGroups":
			parts[i] = "resourceGroups"
			changed = true
		case pl == "authorizationrules" && p != "authorizationRules":
			parts[i] = "authorizationRules"
			changed = true
		case pl == "consumergroups" && p != "consumergroups":
			parts[i] = "consumergroups"
			changed = true
		case pl == "eventhubs" && p != "eventhubs":
			parts[i] = "eventhubs"
			changed = true
		case pl == "microsoft.eventhub" && p != "Microsoft.EventHub":
			parts[i] = "Microsoft.EventHub"
			changed = true
		case pl == "microsoft.eventgrid" && p != "Microsoft.EventGrid":
			parts[i] = "Microsoft.EventGrid"
			changed = true
		case pl == "eventsubscriptions" && p != "eventSubscriptions":
			parts[i] = "eventSubscriptions"
			changed = true
		case pl == "topictypes" && p != "topicTypes":
			parts[i] = "topicTypes"
			changed = true
		case pl == "listkeys" && p != "listKeys":
			parts[i] = "listKeys"
			changed = true
		case pl == "microsoft.authorization" && p != "Microsoft.Authorization":
			parts[i] = "Microsoft.Authorization"
			changed = true
		case pl == "roledefinitions" && p != "roleDefinitions":
			parts[i] = "roleDefinitions"
			changed = true
		case pl == "roleassignments" && p != "roleAssignments":
			parts[i] = "roleAssignments"
			changed = true
		}
	}
	if !changed {
		return path
	}
	return strings.Join(parts, "/")
}
