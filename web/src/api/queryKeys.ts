export const queryKeys = {
  orgs: (sessionVersion: number) => ['admin', 'orgs', sessionVersion] as const,
  teams: (sessionVersion: number, orgId: string) => ['admin', 'teams', sessionVersion, orgId] as const,
  users: (sessionVersion: number, orgId: string) => ['admin', 'users', sessionVersion, orgId] as const,
  keys: (sessionVersion: number, orgId: string, scope = 'all') =>
    ['admin', 'keys', sessionVersion, orgId, scope] as const,
  credentials: (sessionVersion: number, orgId: string) =>
    ['admin', 'credentials', sessionVersion, orgId] as const,
  modelGroups: (sessionVersion: number, orgId: string) =>
    ['admin', 'model-groups', sessionVersion, orgId] as const,
  deployments: (sessionVersion: number, groupId: string) =>
    ['admin', 'deployments', sessionVersion, groupId] as const,
  telemetry: (sessionVersion: number) => ['admin', 'telemetry', sessionVersion] as const,
  config: (sessionVersion: number) => ['admin', 'config', sessionVersion] as const,
};
