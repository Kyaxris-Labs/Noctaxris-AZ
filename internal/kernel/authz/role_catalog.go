package authz

// BuiltInRole is a marketed built-in role definition for ARM list/get.
type BuiltInRole struct {
	Name        string
	RoleName    string
	Description string
	Permissions []Permission
}

func builtInRole(name, roleName, description string, actions, notActions, dataActions, notDataActions []string) BuiltInRole {
	copyStrings := func(in []string) []string {
		out := make([]string, len(in))
		copy(out, in)
		return out
	}
	return BuiltInRole{
		Name:        name,
		RoleName:    roleName,
		Description: description,
		Permissions: []Permission{{
			Actions:        copyStrings(actions),
			NotActions:     copyStrings(notActions),
			DataActions:    copyStrings(dataActions),
			NotDataActions: copyStrings(notDataActions),
		}},
	}
}

// BuiltInRoles returns the lab catalogue of built-in role definitions.
func BuiltInRoles() []BuiltInRole {
	return []BuiltInRole{
		builtInRole(guidOwner, "Owner", "Grants full access to manage all resources, including the ability to assign roles",
			[]string{"*"}, nil, nil, nil),
		builtInRole(guidContributor, "Contributor", "Grants full access to manage all resources, but does not allow you to assign roles",
			[]string{"*"}, []string{
				"Microsoft.Authorization/*/Delete",
				"Microsoft.Authorization/*/Write",
				"Microsoft.Authorization/elevateAccess/Action",
				"Microsoft.Blueprint/blueprintAssignments/write",
				"Microsoft.Blueprint/blueprintAssignments/delete",
			}, nil, nil),
		builtInRole(guidReader, "Reader", "View all resources, but does not allow you to make any changes",
			[]string{"*/read"}, nil, nil, nil),
		builtInRole(guidLogAnalyticsReader, "Log Analytics Reader", "View Log Analytics data and settings",
			[]string{
				"*/read",
				"Microsoft.OperationalInsights/workspaces/search/action",
				"Microsoft.OperationalInsights/workspaces/query/read",
				"Microsoft.OperationalInsights/workspaces/query/action",
			}, nil, nil, nil),
		builtInRole(guidMonitoringReader, "Monitoring Reader", "Read monitoring data",
			[]string{
				"*/read",
				"Microsoft.Insights/Metrics/Read",
				"Microsoft.Insights/MetricDefinitions/Read",
				"Microsoft.Insights/AlertRules/Read",
				"Microsoft.Insights/ActivityLogAlerts/Read",
			}, nil, nil, nil),
		builtInRole(guidLogAnalyticsDataReader, "Log Analytics Data Reader", "Read Log Analytics workspace data",
			[]string{"Microsoft.OperationalInsights/workspaces/read"}, nil,
			[]string{"Microsoft.OperationalInsights/workspaces/query/*/read"}, nil),
		builtInRole(guidAcrPull, "AcrPull", "Pull artifacts from Azure Container Registry",
			[]string{
				"Microsoft.ContainerRegistry/registries/pull/read",
				"Microsoft.ContainerRegistry/registries/read",
			}, nil, nil, nil),
		builtInRole(guidRoleBasedAccessControlAdministrator, "Role Based Access Control Administrator", "Manage user access to Azure resources.",
			[]string{
				"*/read",
				"Microsoft.Authorization/roleAssignments/write",
				"Microsoft.Authorization/roleAssignments/delete",
			}, nil, nil, nil),
		builtInRole(guidStorageAccountKeyOperator, "Storage Account Key Operator Service Role", "List and regenerate storage account keys",
			[]string{
				"Microsoft.Storage/storageAccounts/listKeys/action",
				"Microsoft.Storage/storageAccounts/regenerateKey/action",
			}, nil, nil, nil),
		builtInRole(guidAcrRepositoryReader, "Container Registry Repository Reader", "Pull artifacts from Azure Container Registry repositories",
			[]string{
				"Microsoft.ContainerRegistry/registries/pull/read",
				"Microsoft.ContainerRegistry/registries/read",
			}, nil, nil, nil),
		builtInRole(guidAcrRepositoryCatalogLister, "Container Registry Repository Catalog Lister", "List container registry repositories",
			[]string{"Microsoft.ContainerRegistry/registries/catalog/read"}, nil, nil, nil),
		builtInRole(guidStorageBlobDataOwner, "Storage Blob Data Owner", "Full access to Azure Storage blob containers and data",
			[]string{
				"Microsoft.Storage/storageAccounts/blobServices/containers/read",
				"Microsoft.Storage/storageAccounts/blobServices/containers/write",
				"Microsoft.Storage/storageAccounts/blobServices/containers/delete",
				"Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action",
			}, nil,
			[]string{
				"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*",
				"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/runAsSuperUser/action",
			}, nil),
		builtInRole(guidStorageBlobDataContributor, "Storage Blob Data Contributor", "Read, write, and delete Azure Storage containers and blobs",
			[]string{"Microsoft.Storage/storageAccounts/blobServices/containers/read"}, nil,
			[]string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"}, nil),
		builtInRole(guidStorageBlobDataReader, "Storage Blob Data Reader", "Read and list Azure Storage containers and blobs",
			nil, nil,
			[]string{"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"}, nil),
		builtInRole(guidStorageQueueDataContributor, "Storage Queue Data Contributor", "Read, write, and delete Azure Storage queues and queue messages",
			[]string{"Microsoft.Storage/storageAccounts/queueServices/queues/read"}, nil,
			[]string{"Microsoft.Storage/storageAccounts/queueServices/queues/messages/*"}, nil),
		builtInRole(guidStorageQueueDataReader, "Storage Queue Data Reader", "Read and list Azure Storage queues and queue messages",
			nil, nil,
			[]string{"Microsoft.Storage/storageAccounts/queueServices/queues/messages/read"}, nil),
		builtInRole(guidStorageTableDataContributor, "Storage Table Data Contributor", "Read, write, and delete Azure Storage tables and entities",
			[]string{"Microsoft.Storage/storageAccounts/tableServices/tables/read"}, nil,
			[]string{"Microsoft.Storage/storageAccounts/tableServices/tables/entities/*"}, nil),
		builtInRole(guidStorageTableDataReader, "Storage Table Data Reader", "Read and list Azure Storage tables and entities",
			nil, nil,
			[]string{"Microsoft.Storage/storageAccounts/tableServices/tables/entities/read"}, nil),
		builtInRole(guidEventHubsDataOwner, "Azure Event Hubs Data Owner", "Allows for full access to Azure Event Hubs data",
			nil, nil, []string{
				"Microsoft.EventHub/namespaces/eventhubs/send/action",
				"Microsoft.EventHub/namespaces/eventhubs/receive/action",
				"Microsoft.EventHub/namespaces/eventhubs/read",
			}, nil),
		builtInRole(guidEventHubsDataSender, "Azure Event Hubs Data Sender", "Allows send access to Azure Event Hubs data",
			nil, nil, []string{
				"Microsoft.EventHub/namespaces/eventhubs/send/action",
				"Microsoft.EventHub/namespaces/eventhubs/messages/send/action",
			}, nil),
		builtInRole(guidEventHubsDataReceiver, "Azure Event Hubs Data Receiver", "Allows receive access to Azure Event Hubs data",
			nil, nil, []string{
				"Microsoft.EventHub/namespaces/eventhubs/receive/action",
				"Microsoft.EventHub/namespaces/eventhubs/messages/receive/action",
			}, nil),
		builtInRole(guidKeyVaultAdministrator, "Key Vault Administrator", "Perform all data plane operations on a key vault",
			[]string{"Microsoft.KeyVault/vaults/read"}, nil, []string{
				"Microsoft.KeyVault/vaults/secrets/*",
				"Microsoft.KeyVault/vaults/keys/*",
				"Microsoft.KeyVault/vaults/certificates/*",
			}, nil),
		builtInRole(guidKeyVaultSecretsOfficer, "Key Vault Secrets Officer", "Perform any action on Key Vault secrets except manage permissions",
			nil, nil, []string{"Microsoft.KeyVault/vaults/secrets/*"}, nil),
		builtInRole(guidKeyVaultSecretsUser, "Key Vault Secrets User", "Read secret contents",
			nil, nil, []string{
				"Microsoft.KeyVault/vaults/secrets/getSecret/action",
				"Microsoft.KeyVault/vaults/secrets/readMetadata/action",
			}, nil),
		builtInRole(guidAppConfigDataReader, "App Configuration Data Reader", "Read App Configuration data",
			nil, nil, []string{"Microsoft.AppConfiguration/configurationStores/*/read"}, nil),
		builtInRole(guidAppConfigDataOwner, "App Configuration Data Owner", "Full access to App Configuration data",
			nil, nil, []string{
				"Microsoft.AppConfiguration/configurationStores/*/read",
				"Microsoft.AppConfiguration/configurationStores/*/write",
				"Microsoft.AppConfiguration/configurationStores/*/delete",
				"Microsoft.AppConfiguration/configurationStores/keyValues/*",
				"Microsoft.AppConfiguration/configurationStores/snapshots/*",
				"Microsoft.AppConfiguration/configurationStores/featureFlags/*",
			}, nil),
		builtInRole(guidServiceBusDataOwner, "Azure Service Bus Data Owner", "Allows for full access to Azure Service Bus resources",
			nil, nil, []string{"Microsoft.ServiceBus/*"}, nil),
		builtInRole(guidServiceBusDataSender, "Azure Service Bus Data Sender", "Allows for send access to Azure Service Bus resources",
			nil, nil, []string{"Microsoft.ServiceBus/*/send/action"}, nil),
		builtInRole(guidServiceBusDataReceiver, "Azure Service Bus Data Receiver", "Allows for receive access to Azure Service Bus resources",
			nil, nil, []string{"Microsoft.ServiceBus/*/receive/action"}, nil),
		builtInRole(guidEventGridDataSender, "EventGrid Data Sender", "Allows send access to Event Grid topic events",
			nil, nil, []string{
				"Microsoft.EventGrid/topics/events/send/action",
				"Microsoft.EventGrid/domains/topics/events/send/action",
			}, nil),
		builtInRole(guidCognitiveOpenAIUser, "Cognitive Services OpenAI User", "Read models and run inference",
			[]string{"Microsoft.CognitiveServices/accounts/read"}, nil,
			[]string{"Microsoft.CognitiveServices/accounts/OpenAI/*"}, nil),
		builtInRole(guidAKSClusterAdmin, "Azure Kubernetes Service Cluster Admin Role", "List cluster admin credential",
			[]string{
				"Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action",
				"Microsoft.ContainerService/managedClusters/accessProfiles/listCredential/action",
			}, nil, nil, nil),
		builtInRole(guidAKSClusterUser, "Azure Kubernetes Service Cluster User Role", "List cluster user credential",
			[]string{"Microsoft.ContainerService/managedClusters/listClusterUserCredential/action"}, nil, nil, nil),
	}
}

// RoleDefinitionARM returns an ARM roleDefinitions resource document.
func RoleDefinitionARM(scopePrefix string, role BuiltInRole) map[string]any {
	id := scopePrefix + "/providers/Microsoft.Authorization/roleDefinitions/" + role.Name
	permissions := role.Permissions
	if len(permissions) == 0 {
		permissions = []Permission{{Actions: []string{}, NotActions: []string{}, DataActions: []string{}, NotDataActions: []string{}}}
	}
	return map[string]any{
		"id":   id,
		"type": "Microsoft.Authorization/roleDefinitions",
		"name": role.Name,
		"properties": map[string]any{
			"roleName":         role.RoleName,
			"type":             "BuiltInRole",
			"description":      role.Description,
			"permissions":      permissions,
			"assignableScopes": []string{"/"},
		},
	}
}
