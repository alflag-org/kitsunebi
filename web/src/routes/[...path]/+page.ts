import { error } from '@sveltejs/kit';
import type { PageLoad } from './$types';
import { api } from '../../lib/api';
import { serverTabs } from '../../lib/navigation';

export const ssr = false;

type ExecutionUnit = { id: string; name?: string; display_name?: string; service_id?: string };

export const load: PageLoad = async ({ params, url, fetch, depends }) => {
  const path = params.path === 'file-diff' ? 'files' : params.path || 'execution-units';
  const tab = serverTabs.find(item => item.path === path);
  if (!tab) error(404, 'Page not found');

  const unitId = url.searchParams.get('unit') ?? '';
  const serviceId = tab.path === 'execution-units' ? url.searchParams.get('service') : null;
  depends('kitsunebi:servers');
  const result = await api<ExecutionUnit[] | { items: ExecutionUnit[] }>('/execution-units', {}, fetch);
  const units = Array.isArray(result.data) ? result.data : result.data?.items;
  const servers = (Array.isArray(units) ? units : [])
    .filter(unit => !serviceId || unit.service_id === serviceId)
    .map(unit => ({ id: unit.id, name: unit.name || unit.display_name || 'Server ' + unit.id.slice(-8) }));
  return { tab, unitId, servers, problem: result.error };
};
