import { useEffect, useState, useSyncExternalStore } from 'react';
import { t } from './i18n.js';
import { getInternalNavDepth } from './native.js';

/** POP through internal SPA history when available, falling back to semantic parent route. */
/** `phone` 是手机标题列里的返回键，除底部导航的根页面外都要有出口。 */
export function DesktopBack({ location, navigate, phone = false }: { location: string; navigate: (url: string, replace?: boolean) => void; phone?: boolean }) {
  const [path, query = ''] = location.split('#')[0]!.split('?');
  const parts = path!.split('/');
  const kind = parts[1];
  const params = new URLSearchParams(query);
  const section = kind === 'settings' && params.has('section');
  if (
    !phone &&
    !section &&
    !['sites', 'source', 'work', 'read', 'watch', 'channel', 'post', 'album', 'rankings', 'reverse-search', 'history', 'offline', 'tavern', 'logs', 'licenses'].includes(
      kind ?? '',
    )
  ) {
    return null;
  }
  const source = '/source/' + (parts[2] ?? '');
  const fallback = section
    ? '/settings'
    : kind === 'logs' || kind === 'licenses'
      ? '/settings?section=about'
      : kind === 'work' || kind === 'channel' || kind === 'album' || kind === 'post'
        ? source
        : kind === 'read' || kind === 'watch'
          ? '/work/' + [parts[2], parts[3]].join('/')
          : kind === 'source'
            ? '/sites'
            : kind === 'history' || kind === 'tavern'
              ? '/library'
              : kind === 'offline'
                ? '/downloads'
                : '/discover';
  const previous =
    typeof window.history.state?.hpFrom === 'string' && /^\/(?!\/)/.test(window.history.state.hpFrom)
      ? window.history.state.hpFrom
      : undefined;
  const canGoBack = Boolean(previous) || getInternalNavDepth() > 0;
  const label = kind === 'read' || kind === 'watch' ? '退出阅读' : '返回';
  return (
    <div className={phone ? 'phone-back' : 'desktop-back'}>
      <a
        href={previous ?? fallback}
        aria-label={t(label)}
        title={t(label)}
        onClick={(event) => {
          if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
          event.preventDefault();
          if (canGoBack) window.history.back();
          else navigate(fallback, true);
        }}
      >
        {phone ? (
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="m15 4-8 8 8 8" />
          </svg>
        ) : (
          <>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
              <path d="M20 12H4m7-7-7 7 7 7" />
            </svg>
            {t(label)}
          </>
        )}
      </a>
    </div>
  );
}

const barTitle = { value: '', listeners: new Set<() => void>() };
function setBarTitle(value: string) {
  if (barTitle.value === value) return;
  barTitle.value = value;
  for (const listener of barTitle.listeners) listener();
}
/** 播放页把作品标题交给标题列，离开时收回。 */
export function useBarTitle(value: string | undefined) {
  useEffect(() => {
    setBarTitle(value ?? '');
    return () => setBarTitle('');
  }, [value]);
}
export const useCurrentBarTitle = () => useSyncExternalStore(
  (listener) => { barTitle.listeners.add(listener); return () => { barTitle.listeners.delete(listener); }; },
  () => barTitle.value,
);

export function DesktopScrollTop({ location = '' }: { location?: string }) {
  const [visible, setVisible] = useState(false);
  const path = location.split('?')[0]!.split('#')[0]!;
  const suppressed = /^\/(?:read|watch|tavern|offline)(?:\/|$)/.test(path);

  useEffect(() => {
    if (suppressed || typeof window === 'undefined') {
      setVisible(false);
      return;
    }
    const update = () => {
      const inShortVideo = Boolean(document.querySelector('[data-short-video]'));
      setVisible(!inShortVideo && window.scrollY > 360);
    };
    update();
    window.addEventListener('scroll', update, { passive: true });
    return () => window.removeEventListener('scroll', update);
  }, [suppressed, location]);

  if (!visible || suppressed) return null;

  return (
    <button
      className="desktop-scroll-top"
      type="button"
      aria-label={t('回到顶部')}
      title={t('回到顶部')}
      onClick={() =>
        window.scrollTo({ top: 0, behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
      }
    >
      {t('回到顶部')}
    </button>
  );
}
