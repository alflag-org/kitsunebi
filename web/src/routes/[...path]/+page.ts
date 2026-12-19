import { error } from '@sveltejs/kit';
import type { PageLoad } from './$types';
import { api } from '../../lib/api';
import { serverList, serverTabs, type ExecutionUnit } from '../../lib/navigation';

export const ssr = false;

export const load: PageLoad = async ({ params, url, fetch, depends }) => {
  const path = params.path === 'file-diff' ? 'files' : params.path || 'execution-units';
  const tab = serverTabs.find(item => item.path === path);
  if (!tab) error(404, 'Page not found');

  const unitId = url.searchParams.get('unit') ?? '';
  const serviceId = tab.path === 'execution-units' ? url.searchParams.get('service') : null;
  depends('kitsunebi:servers');
  const result = await api<ExecutionUnit[] | { items: ExecutionUnit[] }>('/execution-units', {}, fetch);
  const units = Array.isArray(result.data) ? result.data : result.data?.items;
  const servers = serverList(Array.isArray(units) ? units : [], serviceId);
  return { tab, unitId, servers, problem: result.error };
};
