// 发现页的“继续看”：小卡片直接回到上次的章节，其余操作收在卡片菜单里。
import { useContext, useEffect, useRef, useState } from 'react';
import { AdaptiveSheet, confirmAction, showToast } from '@hentai-park/design-system';
import { isWorkBlocked } from '@hentai-park/domain-model';
import { api, historyScopeKey, type ApiWork, type HistoryEntry } from './api.js';
import { SourceNames, navigateClick } from './app/app-context.js';
import { MediaPlaceholderIcon, workCoverAspect } from './browse-ui.js';
import { CategoryEditor } from './collection-controls.js';
import { CoverImage } from './cover-image.js';
import { DiscoverHeading } from './discover-heading.js';
import { DiscoveryTitle } from './discovery-translation.js';
import { t } from './i18n.js';
import { useBackDismissable } from './native.js';
import { errorMessage, useAsync, useServerVersion } from './page-ui.js';
import { usePreferences } from './preferences.js';
import { HistoryCardActions } from './shared/history-card-actions.js';

const link = (...parts: string[]) => parts.map(encodeURIComponent).join('/');

function clock(seconds: number) {
  const whole = Math.floor(seconds);
  const rest = String(whole % 60).padStart(2, '0');
  const minutes = Math.floor(whole / 60);
  return minutes < 60 ? `${minutes}:${rest}` : `${Math.floor(minutes / 60)}:${String(minutes % 60).padStart(2, '0')}:${rest}`;
}

function workOf(entry: HistoryEntry): ApiWork {
  return {
    source: entry.source,
    workId: entry.workId,
    title: entry.workTitle || entry.workId,
    sourceUrl: '',
    mediaKind: entry.mediaKind ?? 'comic',
    version: 1,
    updatedAt: entry.updatedAt ?? '',
    category: entry.category ?? 'comic',
    coverAuthorization: entry.coverAuthorization,
    capabilities: {} as ApiWork['capabilities'],
  };
}

export function ContinueShelf({ navigate }: { navigate: (to: string) => void }) {
  const prefs = usePreferences();
  const version = useServerVersion(['chapter.progressed', 'work.updated', 'account.updated']);
  const history = useAsync(() => api.history({ limit: 12, uniqueWorks: true }), [], undefined, {
    refreshKey: version,
    cacheKey: 'home-history',
  });
  const [removed, setRemoved] = useState<string[]>([]);
  const items = (history.data?.items ?? [])
    .map((entry) => ({ entry, work: workOf(entry), key: historyScopeKey(entry) }))
    .filter(({ work, key }) => !removed.includes(key) && !isWorkBlocked(work, prefs.settings));
  useEffect(() => setRemoved([]), [history.data]);

  const remove = async (key: string, title: string) => {
    const confirmed = await confirmAction({
      title: t('删除所选访问记录？收藏、已读状态和下载文件都会保留。'),
      description: title,
      confirmLabel: t('删除'),
      danger: true,
    });
    if (!confirmed) return;
    try {
      await api.deleteHistoryEntries([key]);
      setRemoved((value) => [...value, key]);
    } catch (error) {
      showToast(errorMessage(error), 'danger');
    }
  };

  if (!items.length) return null;
  return (
    <section className="discover-row">
      <DiscoverHeading title={t('继续看')} href="/history" navigate={navigate} />
      <div className="continue-track" tabIndex={0} role="region" aria-label={t('继续看')}>
        {items.map(({ entry, work, key }) => (
          <ContinueCard key={key} entry={entry} work={work} navigate={navigate} onRemove={() => void remove(key, work.title)} />
        ))}
      </div>
    </section>
  );
}

function ContinueCard({ entry, work, navigate, onRemove }: {
  entry: HistoryEntry;
  work: ApiWork;
  navigate: (to: string) => void;
  onRemove: () => void;
}) {
  const names = useContext(SourceNames);
  const [open, setOpen] = useState(false);
  const button = useRef<HTMLButtonElement>(null);
  const close = () => {
    setOpen(false);
    requestAnimationFrame(() => button.current?.focus({ preventScroll: true }));
  };
  useBackDismissable(open, close);
  const details = '/work/' + link(entry.source, entry.workId);
  const plays = entry.nodeType ? ['audio', 'video'].includes(entry.nodeType) : ['video', 'voice'].includes(work.mediaKind);
  const href = entry.chapterId ? (plays ? '/watch/' : '/read/') + link(entry.source, entry.workId, entry.chapterId) : details;
  const progress = entry.page != null ? `${entry.page + 1}${entry.pageCount ? '/' + entry.pageCount : ''}P` : entry.position ? clock(entry.position) : '';
  const chapter = entry.chapterTitle && entry.chapterTitle !== work.title ? entry.chapterTitle : names[entry.source] ?? entry.source;
  return (
    <article
      className="continue-mini-card"
      onContextMenu={(event) => {
        if (open || event.shiftKey) return;
        event.preventDefault();
        setOpen(true);
      }}
    >
      <div className={'continue-mini-thumb' + (workCoverAspect(work) > 1.15 ? ' is-landscape' : '')}>
        {work.coverAuthorization ? (
          <CoverImage authorization={work.coverAuthorization} alt="" className="cover-image" scope="cards" />
        ) : (
          <MediaPlaceholderIcon mediaKind={work.mediaKind} category={work.category} />
        )}
      </div>
      <div className="continue-mini-body">
        <a className="continue-mini-link" href={href} title={work.title} onClick={(event) => navigateClick(event, navigate, href)}>
          <DiscoveryTitle text={work.title} />
        </a>
        <p className="continue-mini-meta">
          {progress ? <span className="continue-mini-progress">{progress} </span> : null}
          {chapter}
        </p>
      </div>
      <button
        ref={button}
        type="button"
        className="continue-mini-menu"
        aria-haspopup="dialog"
        aria-label={t('更多操作') + ' · ' + work.title}
        onClick={() => setOpen(true)}
      >
        ⋯
      </button>
      {open ? (
        <AdaptiveSheet open title={work.title} closeLabel={t('关闭')} onClose={close}>
          <div className="action-row">
            <a
              className="primary-link"
              href={details}
              onClick={(event) => {
                setOpen(false);
                navigateClick(event, navigate, details);
              }}
            >
              {t('打开作品')}
            </a>
            <button
              type="button"
              className="chip danger-action"
              onClick={() => {
                setOpen(false);
                onRemove();
              }}
            >
              {t('移除')}
            </button>
          </div>
          <CategoryEditor source={work.source} workId={work.workId} title={work.title} />
          <HistoryCardActions work={work} />
        </AdaptiveSheet>
      ) : null}
    </article>
  );
}
