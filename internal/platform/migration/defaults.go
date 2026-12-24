package migration

func Default() []Migration {
	return []Migration{
		{Version: 1, Name: "initial_owndock_schema", Up: createInitialOwnDockSchema},
		{Version: 2, Name: "internal_registry_grants", Up: indexInternalRegistryGrants},
		{Version: 3, Name: "internal_registry_image_candidates", Up: indexInternalRegistryImageCandidates},
		{Version: 4, Name: "runtime_inventory_organization_summary", Up: createRuntimeInventoryViewIndexes},
		{Version: 5, Name: "organization_application_templates", Up: indexApplicationTemplates},
		{Version: 6, Name: "service_level_objectives", Up: indexServiceLevelObjectives},
		{Version: 7, Name: "audit_event_search", Up: indexAuditEventSearch},
		{Version: 8, Name: "organization_settings", Up: backfillOrganizationSettings},
		{Version: 9, Name: "password_resets", Up: indexPasswordResets},
		{Version: 10, Name: "oidc_login", Up: indexOIDCLogin},
		{Version: 11, Name: "registry_cleanup_schedules", Up: indexRegistryCleanupSchedules},
		{Version: 12, Name: "deployment_watch", Up: indexDeploymentWatch},
		{Version: 13, Name: "git_build_schedule", Up: indexBuildSchedule},
		{Version: 14, Name: "rolling_recovery", Up: indexRollingRecovery},
		{Version: 15, Name: "application_environments", Up: scopeEnvironments},
	}
}
