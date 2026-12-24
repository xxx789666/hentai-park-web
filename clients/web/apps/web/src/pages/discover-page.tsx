// 发现页：先是搜索与分类，再是继续看、最新订阅、91视频、AI成人视频、中文彩漫，然后每个分类一排作品。
// 不常用的入口和范围设置收在“更多”里。选中一个分类后，各站点的作品放在同一片网格。
import { useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { AdaptiveSheet, EmptyState, StatusMessage, showToast } from '@hentai-park/design-system';
import type { Source } from '../api.js';
import { SourceCatalog, navigateClick } from '../app/app-context.js';
import { refreshBrowseSessions } from '../browse-session-cache.js';
import { ContentShelf, NavigationIcon, categoryInScope, categoryLabels, computeBatchAspect, domainHref, domainOrder } from '../browse-ui.js';
import { ChineseOnlyToggle } from '../chinese-only-toggle.js';
import { ContinueShelf } from '../continue-shelf.js';
import { clearCoverImages } from '../cover-image.js';
import { DiscoverHeading } from '../discover-heading.js';
import { discoverTopics, pinnedSite, type DiscoverTopic } from '../discover-topics.js';
import { DiscoveryTranslation, useDiscoveryTranslation } from '../discovery-translation.js';
import { HomeSourcePicker, useHomePreferences } from '../home-preferences.js';
import { HomeSource } from '../home-source.js';
import { pluginText, t } from '../i18n.js';
import { useBackDismissable } from '../native.js';
import { errorMessage } from '../page-ui.js';
import { usePreferences } from '../preferences.js';
import { WorkCard, WorkGrid } from '../shared/work-card.js';
import { SiteCheckNotice } from '../site-check.js';
import { siteOrder } from '../site-order.js';
import { ReadVerification } from '../source-login-controls.js';
import { SubscriptionShelf } from '../subscription-shelf.js';
import { useWorkFeed } from '../work-feed.js';
import { mediaChoices } from './sites-page.js';

type Navigate = (to: string) => void;
const capability = (source: Source, name: string) =>
  (source.manifest?.capabilities as Record<string, unknown> | undefined)?.[name] === true;
const siteName = (source: Source) => pluginText(source.manifest ?? {}, String(source.manifest?.name ?? source.source));
const siteHref = (source: Source) => '/source/' + encodeURIComponent(source.source);
const strings = (value: unknown) => (Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string') : []);

function browsable(source: Source) {
  const manifest = source.manifest ?? {};
  return (
    !manifest.metadataOnly && !manifest.rankingOnly && !manifest.reverseSearchOnly &&
    (capability(source, 'feed') || capability(source, 'search') || capability(source, 'subscription'))
  );
}

export function DiscoverPage({ navigate, category, active = true }: { navigate: Navigate; category?: string; active?: boolean }) {
  const homePreferences = useHomePreferences();
  const translation = useDiscoveryTranslation();
  const prefs = usePreferences();
  const { settings } = prefs;
  const catalog = useContext(SourceCatalog);
  const [known, setKnown] = useState<Source[]>([]);
  useEffect(() => {
    if (catalog.data) setKnown(catalog.data);
  }, [catalog.data]);
  const [menu, setMenu] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  useBackDismissable(menu, () => setMenu(false));
  useEffect(() => {
    document
      .querySelector<HTMLElement>('.discover-pills [aria-current="page"]')
      ?.scrollIntoView({ block: 'nearest', inline: 'center' });
  }, [category, prefs.ready, known.length]);

  const saver = settings.dataSavingMode !== 'off';
  const incognito = settings.incognito === true;
  const media = String(settings.homeMedia ?? 'all');
  const interests = strings(settings.homeCategories);
  const order = strings(settings.domainOrder);
  const sites = useMemo(() => siteOrder(catalog.data ?? known, homePreferences.order), [catalog.data, known, homePreferences.order]);

  const sitesIn = (id: string) => sites.filter((item) => browsable(item) && String(item.manifest?.category ?? 'other') === id);
  const topicSites = (topic: DiscoverTopic) =>
    topic.sites.flatMap((key) => sites.find((item) => item.source === key && browsable(item)) ?? []);
  const catalogsIn = (id: string) =>
    sites.filter((item) => {
      const manifest = item.manifest ?? {};
      const boards = Array.isArray(manifest.rankings) ? (manifest.rankings as Array<{ category?: string }>) : [];
      return (
        (manifest.metadataOnly === true || (manifest.rankingOnly === true && capability(item, 'metadataDetail'))) &&
        (manifest.category === id || boards.some((board) => board.category === id))
      );
    });
  const previews = (source: Source) => !saver && !homePreferences.hidden.includes(source.source) && capability(source, 'feed');

  const topics = discoverTopics.filter(
    (topic) =>
      categoryInScope(topic.category, 'all', media) &&
      (!topic.followsInterests || !interests.length || interests.includes(topic.category)) &&
      topicSites(topic).length > 0,
  );
  const categories = [...order.filter((id) => domainOrder.includes(id)), ...domainOrder.filter((id) => !order.includes(id))].filter(
    (id) =>
      categoryInScope(id, 'all', media) &&
      (!interests.length || interests.includes(id)) &&
      (sitesIn(id).length > 0 || catalogsIn(id).length > 0),
  );
  const adultShown = categories.includes('adult');
  const pinned = adultShown
    ? sites.find((item) => item.source === pinnedSite && browsable(item) && !homePreferences.hidden.includes(item.source))
    : undefined;
  const topic = discoverTopics.find((item) => item.id === category);
  const pills = [
    ...topics.map((item) => [item.id, item.label] as const),
    // 从“全部站点”进来的分类不在首页兴趣里，也要在分类列里看得到。
    ...[...new Set([...categories, ...(category && !topic && domainOrder.includes(category) ? [category] : [])])].map(
      (id) => [id, categoryLabels[id] ?? id] as const,
    ),
  ];
  const label = pills.find(([id]) => id === category)?.[1] ?? topic?.label;

  const refresh = async () => {
    if (refreshing || saver) return;
    setRefreshing(true);
    try {
      clearCoverImages();
      window.dispatchEvent(new CustomEvent('hp:browse-invalidated', { detail: {} }));
      const partial = await refreshBrowseSessions();
      showToast(t(partial ? '部分站点暂不可用' : '已刷新推荐内容'), partial ? 'danger' : 'success');
    } catch (error) {
      showToast(errorMessage(error), 'danger');
    } finally {
      setRefreshing(false);
    }
  };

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

  const pill = (id: string | undefined, text: string) => {
    const href = id ? domainHref(id) : '/discover';
    return (
      <a
        key={id ?? ''}
        href={href}
        className={category === id ? 'active' : undefined}
        aria-current={category === id ? 'page' : undefined}
        onClick={(event) => navigateClick(event, navigate, href)}
      >
        {t(text)}
      </a>
    );
  };
  const hasRankings = sites.some((item) => Array.isArray(item.manifest?.rankings) && item.manifest.rankings.length);
  const hasReverse = sites.some((item) => capability(item, 'reverseSearch'));

  const overview = (id: string) => {
    const all = sitesIn(id);
    // 已经单独占一排的站点不在分类里重复，除非分类只有它一个。
    const others = all.filter((item) => item !== pinned);
    const rows = others.length ? others : all;
    const site = rows.find(previews);
    const heading = (
      <DiscoverHeading
        title={t(categoryLabels[id] ?? id)}
        note={rows.length ? siteName(site ?? rows[0]!) : ''}
        href={domainHref(id)}
        navigate={navigate}
      />
    );
    return site && !homePreferences.loading ? (
      <SiteRow key={id} source={site} heading={heading} navigate={navigate} />
    ) : (
      <section key={id} className="discover-row">
        {heading}
      </section>
    );
  };

  return (
    <DiscoveryTranslation.Provider value={translation}>
      <h1 className="sr-only">{label ? t(label) : t('发现')}</h1>
      <div className="discover-toolbar">
        <a className="discover-search" href="/search" onClick={(event) => navigateClick(event, navigate, '/search')}>
          <NavigationIcon name="/search" />
          <span>{t('搜索全部站点')}</span>
        </a>
        <a className="discover-icon" href="/history" aria-label={t('浏览历史')} title={t('浏览历史')} onClick={(event) => navigateClick(event, navigate, '/history')}>
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <circle cx="12" cy="12" r="9" />
            <path d="M12 7v5l3 2" />
          </svg>
        </a>
        <button type="button" className="discover-icon" aria-haspopup="dialog" aria-label={t('更多')} title={t('更多')} onClick={() => setMenu(true)}>
          <svg width="22" height="22" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
            <circle cx="5" cy="12" r="1.8" />
            <circle cx="12" cy="12" r="1.8" />
            <circle cx="19" cy="12" r="1.8" />
          </svg>
        </button>
      </div>
      <nav className="discover-pills" aria-label={t('内容领域')}>
        {pill(undefined, '全部')}
        {pills.map(([id, text]) => pill(id, text))}
      </nav>

      {menu ? (
        <AdaptiveSheet open title={t('更多')} closeLabel={t('关闭')} onClose={() => setMenu(false)}>
          <nav className="discover-menu" aria-label={t('更多')}>
            {[
              ...(hasRankings ? [['/rankings', '排行榜'] as const] : []),
              ['/subscriptions', '订阅'] as const,
              ...(hasReverse ? [['/search?mode=reverse#reverse-search', '图片反搜'] as const] : []),
              ['/sites', '全部站点'] as const,
            ].map(([href, text]) => (
              <a
                key={href}
                href={href}
                onClick={(event) => {
                  setMenu(false);
                  navigateClick(event, navigate, href);
                }}
              >
                {t(text)}
              </a>
            ))}
          </nav>
          <h3>{t('媒体类型')}</h3>
          <div className="action-row" role="group" aria-label={t('媒体类型')}>
            {mediaChoices.map(([value, text]) => (
              <button
                key={value}
                type="button"
                className="chip"
                aria-pressed={media === value}
                onClick={() => void prefs.save({ homeMedia: value })}
              >
                {t(text)}
              </button>
            ))}
          </div>
          <div className="action-row">
            <button
              type="button"
              className="chip"
              disabled={!translation.ready}
              onClick={() => {
                setMenu(false);
                void translation.start();
              }}
            >
              {t('翻译当前页面')}
            </button>
            {translation.enabled ? (
              <button type="button" className="chip" onClick={translation.original}>
                {t('显示原文')}
              </button>
            ) : null}
            <button
              type="button"
              className="chip"
              disabled={refreshing || saver}
              onClick={() => {
                setMenu(false);
                void refresh();
              }}
            >
              {t(refreshing ? '正在刷新…' : '刷新')}
            </button>
          </div>
        </AdaptiveSheet>
      ) : null}

      {catalog.loading && !known.length ? <p role="status">{t('正在加载')}</p> : null}
      {catalog.error || homePreferences.error ? (
        <StatusMessage tone="danger" title={t('此分区暂不可用')}>
          {catalog.error ? errorMessage(catalog.error) : homePreferences.error}
          <button
            className="chip"
            onClick={() => {
              window.dispatchEvent(new Event('hp:retry-read'));
              void homePreferences.reload().catch(() => undefined);
            }}
          >
            {t('重试')}
          </button>
        </StatusMessage>
      ) : null}
      {saver ? <p className="discover-note muted">{t('主页和域页仅显示站点入口，进入站点后再加载作品')}</p> : null}

      {category ? (
        <CategoryPage
          key={category}
          id={category}
          topic={topic}
          sites={topic ? topicSites(topic) : sitesIn(category)}
          catalogs={topic ? [] : catalogsIn(category)}
          previews={previews}
          ready={!homePreferences.loading && known.length > 0}
          failed={Boolean(catalog.error)}
          incognito={incognito}
          preferences={homePreferences}
          navigate={navigate}
        />
      ) : (
        <>
          <SiteCheckNotice active={active} navigate={navigate} />
          <ContinueShelf navigate={navigate} />
          {known.length ? (
            <section className="discover-row">
              <DiscoverHeading title={t('最新订阅')} href="/subscriptions" navigate={navigate} />
              {/* 与自动检查订阅一样，无痕时不自动把订阅条件送到站点。 */}
              <SubscriptionShelf
                sources={sites.filter((item) => !homePreferences.hidden.includes(item.source))}
                active={active && !saver && !incognito && !homePreferences.loading}
                navigate={navigate}
              />
            </section>
          ) : null}
          {pinned && !homePreferences.loading ? (
            previews(pinned) ? (
              <SiteRow
                source={pinned}
                heading={<DiscoverHeading title={siteName(pinned)} href={siteHref(pinned)} navigate={navigate} />}
                navigate={navigate}
              />
            ) : (
              <section className="discover-row">
                <DiscoverHeading title={siteName(pinned)} href={siteHref(pinned)} navigate={navigate} />
              </section>
            )
          ) : null}
          {topics.map((item) => {
            const rows = topicSites(item);
            const site = rows.find((row) => !saver && !homePreferences.hidden.includes(row.source));
            const heading = (
              <DiscoverHeading title={t(item.label)} note={siteName(site ?? rows[0]!)} href={domainHref(item.id)} navigate={navigate} />
            );
            return site && !homePreferences.loading ? (
              <TopicRow key={item.id} topic={item} source={site} heading={heading} incognito={incognito} navigate={navigate} />
            ) : (
              <section key={item.id} className="discover-row">
                {heading}
              </section>
            );
          })}
          {categories.map(overview)}
          {!catalog.loading && !catalog.error && !pills.length ? <NoSites navigate={navigate} /> : null}
        </>
      )}
    </DiscoveryTranslation.Provider>
  );
}

function NoSites({ navigate }: { navigate: Navigate }) {
  return (
    <>
      <EmptyState title={t('当前范围没有启用的站点')} detail={t('前往站点管理，安装或启用内容来源')} />
      <a className="primary-link" href="/sources" onClick={(event) => navigateClick(event, navigate, '/sources')}>
        {t('管理站点')}
      </a>
    </>
  );
}

function SiteRow({ source, heading, navigate }: { source: Source; heading: ReactNode; navigate: Navigate }) {
  return (
    <div className="discover-row">
      <HomeSource
        key={JSON.stringify([source.source, source.updatedAt])}
        source={source}
        visible
        directory={false}
        heading={heading}
        navigate={navigate}
        renderItem={(work, aspect) => <WorkCard work={work} coverAspect={aspect} navigate={navigate} cacheScope="cards" />}
      />
    </div>
  );
}

function TopicRow({ topic, source, heading, incognito, navigate }: {
  topic: DiscoverTopic;
  source: Source;
  heading: ReactNode;
  incognito: boolean;
  navigate: Navigate;
}) {
  const root = useRef<HTMLElement>(null);
  const [visible, setVisible] = useState(false);
  useEffect(() => {
    if (!root.current) return;
    const observer = new IntersectionObserver((entries) => setVisible(entries.some((entry) => entry.isIntersecting)));
    observer.observe(root.current);
    return () => observer.disconnect();
  }, []);
  const { feed, items, loading, hasMore, paused, failures } = useWorkFeed([source], topic, visible, incognito);
  const failure = failures[0];
  const aspect = computeBatchAspect(items.slice(0, 6), String(source.manifest?.type ?? ''), String(source.manifest?.category ?? ''));
  return (
    <section ref={root} className="discover-row" aria-busy={loading}>
      {heading}
      {items.length ? (
        <ContentShelf
          shelf={{ key: topic.id, source: source.source, title: t(topic.label), items }}
          heading={false}
          local
          navigate={navigate}
          batchAspect={aspect}
          loadingMore={loading}
          onReachEnd={visible && hasMore && !paused && !loading ? () => void feed.load() : undefined}
          renderItem={(work, ratio) => <WorkCard work={work} coverAspect={ratio} navigate={navigate} cacheScope="cards" />}
        />
      ) : failure || paused ? null : loading || (hasMore && !paused) ? (
        <div className="home-skeleton-strip" role="status" aria-label={t('正在加载')} />
      ) : (
        <p className="discover-note" role="status">
          {t('暂无内容')}
        </p>
      )}
      {paused && hasMore && !failure ? (
        <button type="button" className="chip" onClick={() => void feed.load()}>
          {t('继续加载')}
        </button>
      ) : null}
      {failure ? (
        <div className="source-feed-status" role="status">
          <p>{errorMessage(failure.error)}</p>
          <ReadVerification source={failure.source} error={failure.error} onRetry={() => feed.retry()} />
          <button type="button" className="chip" onClick={() => feed.retry()}>
            {t('重试')}
          </button>
        </div>
      ) : null}
    </section>
  );
}

function CategoryPage({ id, topic, sites, catalogs, previews, ready, failed, incognito, preferences, navigate }: {
  id: string;
  topic?: DiscoverTopic;
  sites: Source[];
  catalogs: Source[];
  previews: (source: Source) => boolean;
  ready: boolean;
  failed: boolean;
  incognito: boolean;
  preferences: ReturnType<typeof useHomePreferences>;
  navigate: Navigate;
}) {
  const [sheet, setSheet] = useState<'sites' | 'more'>();
  useBackDismissable(Boolean(sheet), () => setSheet(undefined));
  const searchTopic = topic && 'keyword' in topic.read;
  const feeds = sites.filter((item) =>
    searchTopic ? previews({ ...item, manifest: { ...item.manifest, capabilities: { feed: capability(item, 'search') } } }) : previews(item),
  );
  if (!ready) return failed ? null : <p role="status">{t('正在加载')}</p>;
  if (!sites.length && !catalogs.length) return <NoSites navigate={navigate} />;
  const go = (href: string) => (event: React.MouseEvent<HTMLAnchorElement>) => {
    setSheet(undefined);
    navigateClick(event, navigate, href);
  };
  return (
    <>
      <div className="discover-tools">
        {topic ? null : <ChineseOnlyToggle sources={sites} />}
        {sites.length ? (
          <button type="button" className="chip" aria-haspopup="dialog" onClick={() => setSheet('sites')}>
            {t('全部站点')}
          </button>
        ) : null}
        <button type="button" className="chip" aria-haspopup="dialog" onClick={() => setSheet('more')}>
          {t('更多')}
        </button>
        {topic || sites.length < 2 ? null : <HomeSourcePicker sources={sites} preferences={preferences} />}
      </div>
      {sheet ? (
        <AdaptiveSheet open title={t(sheet === 'sites' ? '全部站点' : '更多')} closeLabel={t('关闭')} onClose={() => setSheet(undefined)}>
          {sheet === 'sites' ? (
            <nav className="discover-menu" aria-label={t('全部站点')}>
              {sites.map((item) => (
                <a key={item.source} href={siteHref(item)} onClick={go(siteHref(item))}>
                  {siteName(item)}
                </a>
              ))}
            </nav>
          ) : (
            <>
              <nav className="discover-menu" aria-label={t('更多')}>
                {topic ? null : (
                  <a href={'/history?categories=' + encodeURIComponent(id)} onClick={go('/history?categories=' + encodeURIComponent(id))}>
                    {t('浏览历史')}
                  </a>
                )}
                {catalogs.length ? (
                  <a
                    href={'/search?scope=metadata&category=' + encodeURIComponent(id)}
                    onClick={go('/search?scope=metadata&category=' + encodeURIComponent(id))}
                  >
                    {t('搜索作品资料')}
                  </a>
                ) : null}
              </nav>
              <fieldset className="discover-visibility" disabled={preferences.saving}>
                <legend>{t('显示该站点的作品并自动加载')}</legend>
                {sites.map((item) => (
                  <label key={item.source}>
                    <span>{siteName(item)}</span>
                    <input
                      type="checkbox"
                      role="switch"
                      checked={!preferences.hidden.includes(item.source)}
                      onChange={() => void preferences.toggleHidden(item.source).catch(() => undefined)}
                    />
                  </label>
                ))}
              </fieldset>
            </>
          )}
        </AdaptiveSheet>
      ) : null}
      {feeds.length ? (
        <CategoryWorks sources={feeds} topic={topic} incognito={incognito} navigate={navigate} />
      ) : (
        sites.map((item) => <DiscoverHeading key={item.source} title={siteName(item)} href={siteHref(item)} navigate={navigate} />)
      )}
    </>
  );
}

function CategoryWorks({ sources, topic, incognito, navigate }: {
  sources: Source[];
  topic?: DiscoverTopic;
  incognito: boolean;
  navigate: Navigate;
}) {
  const { feed, items, loading, hasMore, paused, failures } = useWorkFeed(sources, topic, true, incognito);
  const tail = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!tail.current || loading || paused || !hasMore || !items.length) return;
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) void feed.load();
      },
      { rootMargin: '0px 0px 600px 0px' },
    );
    observer.observe(tail.current);
    return () => observer.disconnect();
  }, [feed, items.length, loading, paused, hasMore]);
  const first = sources[0]?.manifest;
  return (
    <>
      {items.length ? (
        <WorkGrid
          items={items}
          view="grid"
          navigate={navigate}
          cacheScope="cards"
          firstAspect={computeBatchAspect(items.slice(0, 6), String(first?.type ?? ''), String(first?.category ?? ''))}
        />
      ) : loading ? (
        <div className="home-skeleton-strip" role="status" aria-label={t('正在加载')} />
      ) : null}
      {failures.length && !loading ? (
        <section className="discover-failures" aria-label={t('站点加载失败')}>
          <div className="section-header">
            <h2>{t('站点加载失败')}</h2>
            <button type="button" className="chip" onClick={() => feed.retry()}>
              {t('重试')}
            </button>
          </div>
          <ul>
            {failures.map(({ source, error }) => {
              const site = sources.find((item) => item.source === source)!;
              return (
                <li key={source}>
                  <a href={siteHref(site)} onClick={(event) => navigateClick(event, navigate, siteHref(site))}>
                    {siteName(site)}
                  </a>
                  <p>{errorMessage(error)}</p>
                  <ReadVerification source={source} error={error} onRetry={() => feed.retry(source)} />
                </li>
              );
            })}
          </ul>
        </section>
      ) : null}
      {!items.length && !loading && !failures.length && !hasMore ? (
        <EmptyState title={t('暂无内容')} detail={t('可调整筛选条件，或返回上一级继续浏览。')} />
      ) : null}
      <div ref={tail} className="discover-tail">
        {loading && items.length ? <span className="inline-spinner" role="status" aria-label={t('正在加载')} /> : null}
        {!loading && hasMore ? (
          <button type="button" className="chip" onClick={() => void feed.load()}>
            {t('加载更多')}
          </button>
        ) : null}
      </div>
    </>
  );
}
