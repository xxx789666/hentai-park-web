import { useEffect, useState } from 'react';
import { api, request, type ApiWork } from '../api.js';
import { t } from '../i18n.js';
import { errorMessage } from '../page-ui.js';
import { WorkGrid } from './work-card.js';

interface RelatedPage {
  items: ApiWork[];
  hasNext?: boolean;
  cursor?: string;
}

/** 原站的相关作品。`fallback` 时，原站没有提供就列出同站目录里的其他作品，并以不同标题区分。 */
export function RelatedWorks({
  source,
  workId,
  navigate,
  fallback = false,
}: {
  source: string;
  workId: string;
  navigate: (to: string) => void;
  fallback?: boolean;
}) {
  const [items, setItems] = useState<ApiWork[]>([]);
  const [other, setOther] = useState(false);
  const [next, setNext] = useState<{ page: number; cursor?: string }>();
  const [wanted, setWanted] = useState<{ page: number; cursor?: string }>({ page: 1 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();

  useEffect(() => {
    const abort = new AbortController();
    const load = async () => {
      setLoading(true);
      setError(undefined);
      try {
        const query = new URLSearchParams({ page: String(wanted.page) });
        if (wanted.cursor) query.set('cursor', wanted.cursor);
        const path = '/api/v1/works/' + [source, workId].map(encodeURIComponent).join('/') + '/related?' + query;
        const page = await request<RelatedPage>(path, { signal: abort.signal });
        let rows = page.items;
        let sameSite = false;
        if (!rows.length && wanted.page === 1 && fallback) {
          rows = (await api.works({ source, limit: 24 }, abort.signal)).items;
          sameSite = true;
        }
        if (abort.signal.aborted) return;
        setItems((before) => {
          const all = wanted.page === 1 ? rows : [...before, ...rows];
          return [...new Map(all.map((work) => [JSON.stringify([work.source, work.workId]), work])).values()].filter(
            (work) => work.source !== source || work.workId !== workId,
          );
        });
        setOther(sameSite);
        setNext(page.hasNext && rows.length ? { page: wanted.page + 1, cursor: page.cursor } : undefined);
      } catch (reason) {
        if (!abort.signal.aborted) setError(errorMessage(reason));
      } finally {
        if (!abort.signal.aborted) setLoading(false);
      }
    };
    void load();
    return () => abort.abort();
  }, [source, workId, fallback, wanted]);

  if (!loading && !error && !items.length) return null;
  return (
    <section className="related-works" aria-busy={loading}>
      <h2>{t(other ? '本站其他作品' : '相关作品')}</h2>
      {items.length ? <WorkGrid items={items} view="grid" navigate={navigate} /> : null}
      {loading ? <p role="status">{t('正在读取相关作品')}</p> : null}
      {error ? (
        <p role="status">
          {error}{' '}
          <button type="button" className="chip" onClick={() => setWanted({ ...wanted })}>
            {t('重试相关作品')}
          </button>
        </p>
      ) : null}
      {next && !loading && !error ? (
        <button type="button" className="chip" onClick={() => setWanted(next)}>
          {t('继续读取相关作品')}
        </button>
      ) : null}
    </section>
  );
}
