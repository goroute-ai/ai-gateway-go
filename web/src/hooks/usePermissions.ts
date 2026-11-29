import { useAuth } from '../context/AuthContext';

export interface OperatorPermissions {
  role: string | undefined;
  isPlatformAdmin: boolean;
  isOrgAdmin: boolean;
  isTeamAdmin: boolean;
  isReadOnly: boolean;
  canListOrgs: boolean;
  canManageOrgs: boolean;
  canManageCatalogue: boolean;
  canWriteOrg: boolean;
  canWriteTeam: boolean;
}

/**
 * Derives UI-level capability flags strictly from the server-verified OperatorContext role.
 * Backend RBAC remains fail-closed; this hook prevents unauthorized controls and 403 noise.
 */
export function usePermissions(): OperatorPermissions {
  const { operator } = useAuth();
  const role = operator?.role;
  const isPlatformAdmin = role === 'platform_admin';
  const isOrgAdmin = role === 'org_admin';
  const isTeamAdmin = role === 'team_admin';
  const canWriteTeam = isPlatformAdmin || isOrgAdmin || isTeamAdmin;
  const isReadOnly = !canWriteTeam;

  return {
    role,
    isPlatformAdmin,
    isOrgAdmin,
    isTeamAdmin,
    isReadOnly,
    canListOrgs: isPlatformAdmin || isOrgAdmin || role === 'org_viewer',
    canManageOrgs: isPlatformAdmin,
    canManageCatalogue: isPlatformAdmin,
    canWriteOrg: isPlatformAdmin || isOrgAdmin,
    canWriteTeam,
  };
}
