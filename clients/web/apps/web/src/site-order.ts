import type { Source } from './api.js';
import { siteResponseTimes } from './site-speed.js';

/** 已启用的站点，依次按测速结果、用户排列和清单顺序。 */
export function siteOrder(sources: Source[], order: string[]) {
  const last = Number.MAX_SAFE_INTEGER;
  const chosen = new Map(order.map((source, index) => [source, index]));
  const baseline = new Map(sources.map((source, index) => [source.source, source.defaultOrder ?? index]));
  const times = siteResponseTimes();
  return sources
    .filter((item) => item.installed !== false && item.enabled)
    .sort(
      (a, b) =>
        (times?.get(a.source) ?? last) - (times?.get(b.source) ?? last) ||
        (chosen.get(a.source) ?? last) - (chosen.get(b.source) ?? last) ||
        (baseline.get(a.source) ?? last) - (baseline.get(b.source) ?? last),
    );
}
