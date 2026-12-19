export const serverTabs = [
  { path: 'execution-units', label: 'Power' },
  { path: 'console', label: 'Console' },
  { path: 'files', label: 'Files' }
] as const;

export type ExecutionUnit = { id: string; name?: string; display_name?: string; service_id?: string };
export type Server = { id: string; name: string; label: string };

export function serverList(units: ExecutionUnit[], serviceId: string | null): Server[] {
  const named = units.map(unit => ({
    id: unit.id,
    serviceId: unit.service_id,
    name: unit.name || unit.display_name || 'Server ' + unit.id.slice(-8)
  }));
  // A literal server name can also match a disambiguated label. Use the same
  // format for the entire list, including when filtering by service.
  const showIds = new Set(named.map(unit => unit.name)).size < named.length;
  return named
    .filter(unit => !serviceId || unit.serviceId === serviceId)
    .map(({ id, name }) => ({ id, name, label: showIds ? `${name} (${id})` : name }));
}
