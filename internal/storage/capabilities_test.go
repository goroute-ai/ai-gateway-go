package storage

import "testing"

func TestResolveCapabilities(t *testing.T) {
	t.Parallel()

	zero := ResolveCapabilities(nil)
	if zero.ProjectAndMembership != nil || zero.HasPostgresPool {
		t.Fatalf("expected zero Capabilities for nil repository, got %+v", zero)
	}

	memCaps := ResolveCapabilities(NewMemoryRepository())
	sharedChecks := []struct {
		name string
		ok   bool
	}{
		{"ProjectAndMembership", memCaps.ProjectAndMembership != nil},
		{"OIDCUser", memCaps.OIDCUser != nil},
		{"UserLookup", memCaps.UserLookup != nil},
		{"SCIM", memCaps.SCIM != nil},
		{"RoutingRevision", memCaps.RoutingRevision != nil},
		{"BudgetWindow", memCaps.BudgetWindow != nil},
		{"BudgetWindowReset", memCaps.BudgetWindowReset != nil},
		{"RollingSpendHistory", memCaps.RollingSpendHistory != nil},
		{"TempBudget", memCaps.TempBudget != nil},
		{"OperatorSession", memCaps.OperatorSession != nil},
		{"OperatorSessionRevocations", memCaps.OperatorSessionRevocations != nil},
		{"ModelAccessGroup", memCaps.ModelAccessGroup != nil},
		{"KeyGovernance", memCaps.KeyGovernance != nil},
		{"QuotaPolicy", memCaps.QuotaPolicy != nil},
		{"Tag", memCaps.Tag != nil},
		{"EndUser", memCaps.EndUser != nil},
		{"PTUShare", memCaps.PTUShare != nil},
		{"AccessRule", memCaps.AccessRule != nil},
		{"JWTMapping", memCaps.JWTMapping != nil},
		{"JWTMappingLookup", memCaps.JWTMappingLookup != nil},
		{"KeyRotation", memCaps.KeyRotation != nil},
		{"DeprecatedKeyLookup", memCaps.DeprecatedKeyLookup != nil},
		{"DeprecatedKeyRevocation", memCaps.DeprecatedKeyRevocation != nil},
		{"CatalogueModel", memCaps.CatalogueModel != nil},
		{"VirtualKeyBundleLookup", memCaps.VirtualKeyBundleLookup != nil},
		{"OrganizationUpdate", memCaps.OrganizationUpdate != nil},
		{"KEKRotation", memCaps.KEKRotation != nil},
		{"KEKState", memCaps.KEKState != nil},
		{"AuthInvalidation", memCaps.AuthInvalidation != nil},
		{"StreamAccounting", memCaps.StreamAccounting != nil},
		{"QuotaRecovery", memCaps.QuotaRecovery != nil},
		{"BudgetSpendEpoch", memCaps.BudgetSpendEpoch != nil},
		{"TeamMembershipBulkSync", memCaps.TeamMembershipBulkSync != nil},
		{"TeamSpend", memCaps.TeamSpend != nil},
		{"LedgerRetention", memCaps.LedgerRetention != nil},
		{"GlobalModelNameLookup", memCaps.GlobalModelNameLookup != nil},
		{"GlobalModelPricingSummary", memCaps.GlobalModelPricingSummary != nil},
		{"GlobalModelCatalogSize", memCaps.GlobalModelCatalogSize != nil},
		{"GlobalModelPricingMetrics", memCaps.GlobalModelPricingMetrics != nil},
		{"AuditLogObserver", memCaps.AuditLogObserver != nil},
		{"AuditSIEMOutboxConfigurer", memCaps.AuditSIEMOutboxConfigurer != nil},
		{"MCPRuntimeSettings", memCaps.MCPRuntimeSettings != nil},
	}
	for _, check := range sharedChecks {
		if !check.ok {
			t.Errorf("expected MemoryRepository to satisfy capability %s", check.name)
		}
	}
	if memCaps.HasPostgresPool {
		t.Fatal("MemoryRepository must not report HasPostgresPool=true")
	}
	if memCaps.GlobalCatalogueSeeder != nil || memCaps.PostgresLookupMetrics != nil {
		t.Fatal("MemoryRepository must not satisfy postgres-only capabilities")
	}

	pgCaps := ResolveCapabilities(&PostgresRepository{})
	pgChecks := []struct {
		name string
		ok   bool
	}{
		{"GlobalCatalogueSeeder", pgCaps.GlobalCatalogueSeeder != nil},
		{"PostgresLookupMetrics", pgCaps.PostgresLookupMetrics != nil},
		{"SpendOutboxCapacity", pgCaps.SpendOutboxCapacity != nil},
		{"SpendOutboxPoisonObserver", pgCaps.SpendOutboxPoisonObserver != nil},
	}
	for _, check := range pgChecks {
		if !check.ok {
			t.Errorf("expected PostgresRepository to satisfy capability %s", check.name)
		}
	}
	if pgCaps.HasPostgresPool {
		t.Fatal("zero-value PostgresRepository with nil pool must report HasPostgresPool=false")
	}
}
