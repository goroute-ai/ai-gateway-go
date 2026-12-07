package storage

// Capabilities holds the resolved optional repository extensions supported by a Repository.
// ResolveCapabilities should be called once at startup so HTTP handlers and request paths
// use typed fields instead of ad-hoc runtime type assertions.
type Capabilities struct {
	ProjectAndMembership       ProjectAndMembershipRepository
	OIDCUser                   OIDCUserRepository
	UserLookup                 UserLookupRepository
	SCIM                       SCIMRepository
	RoutingRevision            RoutingRevisionProvider
	BudgetWindow               BudgetWindowRepository
	BudgetWindowReset          BudgetWindowResetRepository
	RollingSpendHistory        RollingSpendHistoryRepository
	TempBudget                 TempBudgetRepository
	OperatorSession            OperatorSessionRepository
	OperatorSessionRevocations OperatorSessionRevocationListRepository
	ModelAccessGroup           ModelAccessGroupRepository
	KeyGovernance              KeyGovernanceRepository
	QuotaPolicy                QuotaPolicyRepository
	Tag                        TagRepository
	EndUser                    EndUserRepository
	PTUShare                   PTUShareRepository
	AccessRule                 AccessRuleRepository
	JWTMapping                 JWTMappingRepository
	JWTMappingLookup           JWTMappingLookupRepository
	KeyRotation                KeyRotationRepository
	DeprecatedKeyLookup        DeprecatedKeyLookupRepository
	DeprecatedKeyRevocation    DeprecatedKeyRevocationRepository
	CatalogueModel             CatalogueModelRepository
	GlobalCatalogueSeeder      GlobalCatalogueSeeder
	VirtualKeyBundleLookup     VirtualKeyBundleLookup
	OrganizationUpdate         OrganizationUpdateRepository
	KEKRotation                KEKRotationRepository
	KEKState                   KEKStateRepository
	AuthInvalidation           AuthInvalidationRepository
	StreamAccounting           StreamAccountingRepository
	QuotaRecovery              QuotaRecoveryRepository
	BudgetSpendEpoch           BudgetSpendEpochRepository
	BudgetResetWithIDs         BudgetResetWithIDsRepository
	BudgetResetOutbox          BudgetResetOutboxRepository
	BatchSpendEventAck         BatchSpendEventAckRepository
	SpendOutboxMaintenance     SpendOutboxMaintenanceRepository
	BoundedSpendOutbox         BoundedSpendOutboxRepository
	SpendOutboxCapacity        SpendOutboxCapacityReconciler
	SpendOutboxPoisonObserver  SpendOutboxPoisonObserverRepository
	TeamMembershipBulkSync     TeamMembershipBulkSyncRepository
	TeamSpend                  TeamSpendRepository
	LedgerRetention            LedgerRetentionRepository
	GlobalModelNameLookup      GlobalModelNameLookup
	GlobalModelPricingSummary  GlobalModelPricingSummaryLookup
	GlobalModelCatalogSize     GlobalModelCatalogSize
	GlobalModelPricingMetrics  GlobalModelPricingSummaryMetrics
	PostgresLookupMetrics      PostgresLookupMetrics
	GuardrailRegistry          GuardrailRegistryRepository
	AuditLogObserver           AuditLogObserverRepository
	AuditSIEMOutboxConfigurer  AuditSIEMOutboxConfigurer
	MCPRuntimeSettings         MCPRuntimeSettingsRepository
	HasPostgresPool            bool
}

// ResolveCapabilities inspects repo once and resolves every optional storage extension
// into a typed Capabilities struct. Passing nil returns a zero-value Capabilities.
func ResolveCapabilities(repo Repository) Capabilities {
	if repo == nil {
		return Capabilities{}
	}
	var c Capabilities
	c.ProjectAndMembership, _ = repo.(ProjectAndMembershipRepository)
	c.OIDCUser, _ = repo.(OIDCUserRepository)
	c.UserLookup, _ = repo.(UserLookupRepository)
	c.SCIM, _ = repo.(SCIMRepository)
	c.RoutingRevision, _ = repo.(RoutingRevisionProvider)
	c.BudgetWindow, _ = repo.(BudgetWindowRepository)
	c.BudgetWindowReset, _ = repo.(BudgetWindowResetRepository)
	c.RollingSpendHistory, _ = repo.(RollingSpendHistoryRepository)
	c.TempBudget, _ = repo.(TempBudgetRepository)
	c.OperatorSession, _ = repo.(OperatorSessionRepository)
	c.OperatorSessionRevocations, _ = repo.(OperatorSessionRevocationListRepository)
	c.ModelAccessGroup, _ = repo.(ModelAccessGroupRepository)
	c.KeyGovernance, _ = repo.(KeyGovernanceRepository)
	c.QuotaPolicy, _ = repo.(QuotaPolicyRepository)
	c.Tag, _ = repo.(TagRepository)
	c.EndUser, _ = repo.(EndUserRepository)
	c.PTUShare, _ = repo.(PTUShareRepository)
	c.AccessRule, _ = repo.(AccessRuleRepository)
	c.JWTMapping, _ = repo.(JWTMappingRepository)
	c.JWTMappingLookup, _ = repo.(JWTMappingLookupRepository)
	c.KeyRotation, _ = repo.(KeyRotationRepository)
	c.DeprecatedKeyLookup, _ = repo.(DeprecatedKeyLookupRepository)
	c.DeprecatedKeyRevocation, _ = repo.(DeprecatedKeyRevocationRepository)
	c.CatalogueModel, _ = repo.(CatalogueModelRepository)
	c.GlobalCatalogueSeeder, _ = repo.(GlobalCatalogueSeeder)
	c.VirtualKeyBundleLookup, _ = repo.(VirtualKeyBundleLookup)
	c.OrganizationUpdate, _ = repo.(OrganizationUpdateRepository)
	c.KEKRotation, _ = repo.(KEKRotationRepository)
	c.KEKState, _ = repo.(KEKStateRepository)
	c.AuthInvalidation, _ = repo.(AuthInvalidationRepository)
	c.StreamAccounting, _ = repo.(StreamAccountingRepository)
	c.QuotaRecovery, _ = repo.(QuotaRecoveryRepository)
	c.BudgetSpendEpoch, _ = repo.(BudgetSpendEpochRepository)
	c.BudgetResetWithIDs, _ = repo.(BudgetResetWithIDsRepository)
	c.BudgetResetOutbox, _ = repo.(BudgetResetOutboxRepository)
	c.BatchSpendEventAck, _ = repo.(BatchSpendEventAckRepository)
	c.SpendOutboxMaintenance, _ = repo.(SpendOutboxMaintenanceRepository)
	c.BoundedSpendOutbox, _ = repo.(BoundedSpendOutboxRepository)
	c.SpendOutboxCapacity, _ = repo.(SpendOutboxCapacityReconciler)
	c.SpendOutboxPoisonObserver, _ = repo.(SpendOutboxPoisonObserverRepository)
	c.TeamMembershipBulkSync, _ = repo.(TeamMembershipBulkSyncRepository)
	c.TeamSpend, _ = repo.(TeamSpendRepository)
	c.LedgerRetention, _ = repo.(LedgerRetentionRepository)
	c.GlobalModelNameLookup, _ = repo.(GlobalModelNameLookup)
	c.GlobalModelPricingSummary, _ = repo.(GlobalModelPricingSummaryLookup)
	c.GlobalModelCatalogSize, _ = repo.(GlobalModelCatalogSize)
	c.GlobalModelPricingMetrics, _ = repo.(GlobalModelPricingSummaryMetrics)
	c.PostgresLookupMetrics, _ = repo.(PostgresLookupMetrics)
	c.GuardrailRegistry, _ = repo.(GuardrailRegistryRepository)
	c.AuditLogObserver, _ = repo.(AuditLogObserverRepository)
	c.AuditSIEMOutboxConfigurer, _ = repo.(AuditSIEMOutboxConfigurer)
	c.MCPRuntimeSettings, _ = repo.(MCPRuntimeSettingsRepository)
	if pg, ok := repo.(*PostgresRepository); ok && pg != nil && pg.HasPostgresPool() {
		c.HasPostgresPool = true
	}
	return c
}
