import type { Surface } from './navigation';
import type { JsonObject } from './types';

type Format = 'words' | 'count' | 'time' | 'status' | 'target' | 'assigned';
type Field = readonly [key: string, label: string, format?: Format];
type View = { noun: string; columns: Field[]; details?: Field[]; references?: Field[] };

const service: View = {
  noun: 'Service',
  columns: [['lifecycle', 'Lifecycle', 'status'], ['availability', 'Availability', 'words'], ['audience', 'Audience', 'words']],
  details: [['ownership', 'Ownership', 'words'], ['operator_model', 'Operators', 'words'], ['trust_profile', 'Trust', 'words']],
  references: [['current_cluster', 'Current cluster'], ['access_policy', 'Access policy']]
};
const artifact: View = {
  noun: 'Artifact',
  columns: [['kind', 'Type', 'words'], ['version', 'Version']],
  details: [['filename', 'Filename'], ['compatibility', 'Compatibility']]
};
const views: Partial<Record<Surface, View>> = {
  Services: service,
  'Service detail': service,
  'Lifecycle / decisions': service,
  Clusters: {
    noun: 'Cluster', columns: [['current_revision', 'Current revision', 'assigned']],
    references: [['service_id', 'Service'], ['current_revision', 'Current revision']]
  },
  'Cluster revisions': {
    noun: 'Revision', columns: [['minecraft_version', 'Minecraft'], ['java_requirement', 'Java']],
    details: [['world_bindings', 'Worlds', 'count'], ['endpoint_bindings', 'Endpoints', 'count']],
    references: [['runtime_profile', 'Runtime profile'], ['artifact_set', 'Artifact set'], ['config_baseline', 'Configuration baseline']]
  },
  'Execution units': { noun: 'Execution unit', columns: [['state', 'State', 'status'], ['status', 'Status', 'status']] },
  Worlds: {
    noun: 'World', columns: [['write_mode', 'Write mode', 'words'], ['current_writers', 'Writers', 'count']],
    details: [['execution_model', 'Execution model', 'words'], ['persistence', 'Persistence']]
  },
  'Proxy pools': { noun: 'Pool', columns: [['instances', 'Instances', 'count']] },
  'Proxy instances': {
    noun: 'Instance', columns: [['state', 'State', 'status']], references: [['pool_id', 'Proxy pool']]
  },
  'External endpoints': {
    noun: 'Endpoint', columns: [['logical_hostname', 'Hostname'], ['port', 'Port'], ['kind', 'Type', 'words']],
    details: [['role', 'Role', 'words']]
  },
  Artifacts: artifact,
  'Plugins / mods': artifact,
  'Backups / restore': {
    noun: 'Backup', columns: [['target', 'Target', 'target'], ['verified_at', 'Last verified', 'time']],
    details: [['provider', 'Provider'], ['required', 'Required']], references: [['session_id', 'Change session']]
  },
  'Access policies': { noun: 'Policy', columns: [['grants', 'Grants', 'count']] },
  Audit: {
    noun: 'Event', columns: [['occurred_at', 'Time', 'time'], ['result', 'Result', 'status'], ['source', 'Source', 'words']],
    details: [['classification', 'Classification', 'words'], ['before_revision', 'Previous revision'], ['after_revision', 'New revision']],
    references: [['actor', 'Actor'], ['target', 'Target'], ['service_id', 'Service'], ['operation_id', 'Operation'], ['request_id', 'Request']]
  }
};

export function resourceView(surface: Surface): View {
  return views[surface] ?? { noun: 'Record', columns: [] };
}

function scalar(value: unknown): string {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  return typeof value === 'string' ? value.trim() : '';
}

function words(value: unknown): string {
  const text = scalar(value).replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[-_]/g, ' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function timestamp(value: unknown): string {
  if (typeof value === 'number') {
    const date = new Date(value * 1000);
    return Number.isFinite(date.getTime()) ? date.toLocaleString() : '';
  }
  // Audit timestamps lack a timezone in the API. Preserve their server time.
  return typeof value === 'string' ? value.replace(/(\d{2}:\d{2}:\d{2})\.\d+$/, '$1') : '';
}

export function fieldValue(item: JsonObject, [key, , format]: Field): string {
  const value = item[key];
  switch (format) {
    case 'words':
    case 'status': return words(value);
    case 'count': return Array.isArray(value) ? String(value.length) : '';
    case 'time': return key === 'verified_at' && value === null ? 'Unverified' : timestamp(value);
    case 'target': return words((value as JsonObject | null)?.kind);
    case 'assigned': return value === null ? 'Unassigned' : scalar(value) ? 'Assigned' : '';
    default: return scalar(value);
  }
}

export function recordName(surface: Surface, item: JsonObject): string {
  const name = ['display_name', 'name', 'title', 'label', 'key'].map((key) => scalar(item[key])).find(Boolean);
  if (name) return name;
  if (surface === 'Service detail' || surface === 'Services') return 'Unnamed service';
  if (surface === 'Cluster revisions' && scalar(item.number)) return `Revision ${scalar(item.number)}`;
  if (surface === 'Audit' && scalar(item.action)) return scalar(item.action);
  if (surface === 'Backups / restore' && scalar(item.kind)) return words(item.kind);
  // Unnamed domain objects (e.g. policies) still need distinguishable links.
  const shortId = scalar(item.id).match(/^([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)?.[1];
  const noun = resourceView(surface).noun;
  return shortId ? `${noun} ${shortId}` : noun;
}

export function recordReferences(surface: Surface, item: JsonObject) {
  const fields: Field[] = [['id', 'ID'], ...(resourceView(surface).references ?? [])];
  const refs = fields.map(([key, label]) => ({ label, value: scalar(item[key]) }));
  if (surface === 'Backups / restore') {
    refs.push({ label: 'Target', value: scalar((item.target as JsonObject | null)?.value) });
  }
  return refs.filter((ref) => ref.value);
}

export function policyGrants(item: JsonObject) {
  const grants: unknown[] = Array.isArray(item.grants) ? item.grants : [];
  return grants.filter((grant): grant is JsonObject => Boolean(grant && typeof grant === 'object' && !Array.isArray(grant))).map((grant) => ({
    role: words(grant.role),
    actor: scalar(grant.actor),
    scope: scalar(grant.service_scope),
    permissions: Array.isArray(grant.permissions) ? grant.permissions.map(scalar).filter(Boolean) : []
  }));
}
