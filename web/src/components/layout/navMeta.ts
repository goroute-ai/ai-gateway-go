import type { LucideIcon } from 'lucide-react';
import {
  Activity,
  Zap,
  Key,
  KeyRound,
  ShieldCheck,
  Layers,
  DollarSign,
  Bot,
  Building2,
  Settings,
} from 'lucide-react';

export type NavView =
  | 'overview'
  | 'playground'
  | 'organizations'
  | 'keys'
  | 'credentials'
  | 'models'
  | 'finops'
  | 'guardrails'
  | 'agentic'
  | 'config';

export type NavScope = 'org' | 'cluster' | 'mixed';

export interface NavItemMeta {
  id: NavView;
  label: string;
  section: string;
  icon: LucideIcon;
  scope: NavScope;
}

export const NAV_SECTIONS: ReadonlyArray<{ title: string; items: ReadonlyArray<NavView> }> = [
  { title: 'Observe & Test', items: ['overview', 'playground'] },
  { title: 'Traffic & Models', items: ['models', 'credentials', 'agentic'] },
  { title: 'Access & Spend', items: ['organizations', 'keys', 'finops'] },
  { title: 'Security & System', items: ['guardrails', 'config'] },
];

export const NAV_META: Record<NavView, NavItemMeta> = {
  overview: {
    id: 'overview',
    label: 'Overview',
    section: 'Observe & Test',
    icon: Activity,
    scope: 'cluster',
  },
  playground: {
    id: 'playground',
    label: 'Playground',
    section: 'Observe & Test',
    icon: Zap,
    scope: 'org',
  },
  models: {
    id: 'models',
    label: 'Models & Routing',
    section: 'Traffic & Models',
    icon: Layers,
    scope: 'mixed',
  },
  credentials: {
    id: 'credentials',
    label: 'Credentials Vault',
    section: 'Traffic & Models',
    icon: KeyRound,
    scope: 'org',
  },
  agentic: {
    id: 'agentic',
    label: 'Agentic Hub',
    section: 'Traffic & Models',
    icon: Bot,
    scope: 'org',
  },
  organizations: {
    id: 'organizations',
    label: 'Orgs & Teams',
    section: 'Access & Spend',
    icon: Building2,
    scope: 'org',
  },
  keys: {
    id: 'keys',
    label: 'Virtual Keys',
    section: 'Access & Spend',
    icon: Key,
    scope: 'org',
  },
  finops: {
    id: 'finops',
    label: 'FinOps & Spend',
    section: 'Access & Spend',
    icon: DollarSign,
    scope: 'org',
  },
  guardrails: {
    id: 'guardrails',
    label: 'Guardrails',
    section: 'Security & System',
    icon: ShieldCheck,
    scope: 'org',
  },
  config: {
    id: 'config',
    label: 'Gateway Config',
    section: 'Security & System',
    icon: Settings,
    scope: 'cluster',
  },
};

export const VALID_VIEWS: ReadonlySet<NavView> = new Set(Object.keys(NAV_META) as NavView[]);
