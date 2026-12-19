export const serverTabs = [
  { path: 'execution-units', label: 'Power' },
  { path: 'console', label: 'Console' },
  { path: 'files', label: 'Files' }
] as const;

export type ExecutionUnit = { id: string; name?: string; display_name?: string; service_id?: string };
export type Server = { id: string; name: string; label: string };

export function serverList(units: ExecutionUnit[], serviceId: string | null): Server[] {
  // Count before filtering so a server keeps the same label when switching tabs.
  const counts = new Map<string, number>();
  const named = units.map(unit => {
    const name = unit.name || unit.display_name || 'Server ' + unit.id.slice(-8);
    counts.set(name, (counts.get(name) ?? 0) + 1);
    return { id: unit.id, serviceId: unit.service_id, name };
  });
  return named
    .filter(unit => !serviceId || unit.serviceId === serviceId)
    .map(({ id, name }) => ({ id, name, label: counts.get(name) === 1 ? name : `${name} (${id})` }));
}
