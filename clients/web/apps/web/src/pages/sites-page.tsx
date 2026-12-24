// 全部站点目录：按内容域列出已启用的站点，不自动读取作品。
import { useContext, useEffect, useState } from 'react';
import { EmptyState, StatusMessage } from '@hentai-park/design-system';
import type { Source } from '../api.js';
import { SourceCatalog, navigateClick } from '../app/app-context.js';
import { categoryInScope, categoryLabels, domainHref, domainOrder } from '../browse-ui.js';
import { useHomePreferences } from '../home-preferences.js';
import { HomeSource } from '../home-source.js';
import { t } from '../i18n.js';
import { PageHeader, errorMessage } from '../page-ui.js';
import { usePreferences } from '../preferences.js';
import { siteOrder } from '../site-order.js';

const dimensions = [
  ['all', '全部'],
  ['twoD', '二次元'],
  ['threeD', '三次元'],
] as const;
export const mediaChoices = [
  ['all', '全部'],
  ['image', '图片'],
  ['video', '视频'],
  ['voice', '音声'],
  ['other', '其他'],
] as const;

export function SitesPage({ navigate }: { navigate: (to: string) => void }) {
  const homePreferences = useHomePreferences();
  const prefs = usePreferences();
  const params = new URLSearchParams(window.location.search);
  const pick = (name: 'dimension' | 'media', saved: unknown, allowed: ReadonlyArray<readonly [string, string]>) => {
    const values = [params.get(name), saved].filter((value) => allowed.some(([id]) => id === value));
    return String(values[0] ?? 'all');
  };
  const dimension = pick('dimension', prefs.settings.homeDimension, dimensions);
  const media = pick('media', prefs.settings.homeMedia, mediaChoices);
  const ordered = Array.isArray(prefs.settings.domainOrder) ? (prefs.settings.domainOrder as string[]) : [];
  const categories = [
    ...ordered.filter((value) => domainOrder.includes(value)),
    ...domainOrder.filter((value) => !ordered.includes(value)),
  ].filter((value) => categoryInScope(value, dimension, media));

  const setScope = (name: 'dimension' | 'media', value: string) => {
    void prefs.save(name === 'dimension' ? { homeDimension: value } : { homeMedia: value });
    const query = new URLSearchParams(window.location.search);
    if (value === 'all') query.delete(name);
    else query.set(name, value);
    navigate('/sites' + (query.size ? '?' + query : ''));
  };

  const sources = useContext(SourceCatalog);
  const [knownSources, setKnownSources] = useState<Source[]>([]);
  useEffect(() => {
    if (sources.data) setKnownSources(sources.data);
  }, [sources.data]);
  const enabled = siteOrder(sources.data ?? knownSources, homePreferences.order);
  const selectedSources = enabled.filter((item) => categories.includes(String(item.manifest?.category ?? 'other')));
  const metadataSources = enabled.filter((item) => {
    const manifest = item.manifest ?? {};
    const capabilities = manifest.capabilities as Record<string, unknown> | undefined;
    return (
      (manifest.metadataOnly === true || (manifest.rankingOnly === true && capabilities?.metadataDetail === true)) &&
      (categories.includes(String(manifest.category)) ||
        (Array.isArray(manifest.rankings) &&
          manifest.rankings.some((board: { category?: string }) => categories.includes(board.category ?? ''))))
    );
  });
  const utilitySources = selectedSources.filter(
    (item) => item.manifest?.rankingOnly === true || item.manifest?.reverseSearchOnly === true,
  );
  const searchesMetadata = metadataSources.some((item) => {
    const capabilities = item.manifest?.capabilities as Record<string, unknown> | undefined;
    return item.manifest?.metadataOnly && !item.manifest?.rankingOnly && (capabilities?.search || capabilities?.metadataSearch);
  });
  const entry = (item: Source) => (
    <HomeSource key={item.source} source={item} visible directory navigate={navigate} renderItem={() => null} />
  );

  if (!prefs.ready) {
    return prefs.error ? (
      <StatusMessage tone="danger" title={t('加载失败')}>
        {prefs.error}
        <button className="chip" onClick={() => window.dispatchEvent(new Event('hp:invalidate'))}>
          {t('重试')}
        </button>
      </StatusMessage>
    ) : (
      <p role="status">{t('加载中')}</p>
    );
  }
  const scope = (name: 'dimension' | 'media', current: string, choices: ReadonlyArray<readonly [string, string]>) => (
    <div className="segmented-tabs" style={{ marginBottom: 0 }}>
      {choices.map(([value, label]) => (
        <button
          key={value}
          type="button"
          className={`segmented-tab ${current === value ? 'active' : ''}`}
          aria-pressed={current === value}
          onClick={() => setScope(name, value)}
        >
          {t(label)}
        </button>
      ))}
    </div>
  );
  return (
    <>
      <PageHeader title={t('全部站点')} description={t('按内容领域发现，前往喜欢的站点继续浏览。')} />
      <div className="filter-row" style={{ marginBottom: 14 }} role="toolbar" aria-label={t('内容范围与媒体筛选')}>
        {scope('dimension', dimension, dimensions)}
        {scope('media', media, mediaChoices)}
      </div>
      <nav className="domain-nav" aria-label={t('内容领域')}>
        {categories.map((value) => (
          <a key={value} href={domainHref(value)} onClick={(event) => navigateClick(event, navigate, domainHref(value))}>
            {t(categoryLabels[value] ?? value)}
          </a>
        ))}
      </nav>
      {sources.loading && !knownSources.length ? (
        <p role="status">{t('正在加载')}</p>
      ) : sources.error ? (
        <StatusMessage tone="danger" title={t('此分区暂不可用')}>
          {errorMessage(sources.error)}
          <button className="chip" onClick={() => window.dispatchEvent(new Event('hp:retry-read'))}>
            {t('重试')}
          </button>
        </StatusMessage>
      ) : null}

      {metadataSources.length ? (
        <section className="source-role-section" aria-label={t('作品资料')}>
          <div className="section-header">
            <h2>{t('作品资料')}</h2>
            {searchesMetadata ? (
              <a
                className="navigation-link"
                href="/search?scope=metadata"
                onClick={(event) => navigateClick(event, navigate, '/search?scope=metadata')}
              >
                {t('搜索作品资料')}
              </a>
            ) : null}
          </div>
          <nav className="source-role-links" aria-label={t('资料站点')}>
            {metadataSources.map(entry)}
          </nav>
        </section>
      ) : null}
      {utilitySources.length ? (
        <section className="source-role-section">
          <h2>{t('检索工具')}</h2>
          <nav className="source-role-links">{utilitySources.map(entry)}</nav>
        </section>
      ) : null}
      {categories.map((value) => {
        const rows = selectedSources.filter(
          (item) =>
            String(item.manifest?.category ?? 'other') === value &&
            !item.manifest?.metadataOnly &&
            !item.manifest?.rankingOnly &&
            !item.manifest?.reverseSearchOnly,
        );
        if (!rows.length) return null;
        return (
          <section className="domain-section" key={value} aria-label={t(categoryLabels[value] ?? value)}>
            <div className="section-header domain-heading">
              <h2>{t(categoryLabels[value] ?? value)}</h2>
              <div className="domain-heading-actions">
                <a href={domainHref(value)} onClick={(event) => navigateClick(event, navigate, domainHref(value))}>
                  {t('进入域')}
                </a>
              </div>
            </div>
            <div>{rows.map(entry)}</div>
          </section>
        );
      })}

      {!sources.loading && !sources.error && !selectedSources.length ? (
        <>
          <EmptyState title={t('当前范围没有启用的站点')} detail={t('前往站点管理，安装或启用内容来源')} />
          <a className="primary-link" href="/sources" onClick={(event) => navigateClick(event, navigate, '/sources')}>
            {t('管理站点')}
          </a>
        </>
      ) : null}
    </>
  );
}
