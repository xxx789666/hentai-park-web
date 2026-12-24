// 站点检查的结果：站点页列出哪些站点无法使用、卡在哪一步；发现页只在有问题时给一行链接。
import { useCallback, useEffect, useState } from 'react';
import { api, type SiteCheck, type SiteCheckItem } from './api.js';
import { navigateClick } from './app/app-context.js';
import { t } from './i18n.js';
import { errorMessage } from './page-ui.js';

type Navigate = (to: string) => void;
const steps = { list: '列表读不到', detail: '作品打不开', cover: '封面显示不了', content: '影片或内容打不开' } as const;
const only = (items: SiteCheckItem[], ...status: SiteCheckItem['status'][]) => items.filter((item) => status.includes(item.status));

function Sites({ items, navigate }: { items: SiteCheckItem[]; navigate: Navigate }) {
  return (
    <ul>
      {items.map((item) => {
        const href = '/source/' + encodeURIComponent(item.source);
        return (
          <li key={item.source}>
            <a href={href} onClick={(event) => navigateClick(event, navigate, href)}>
              {item.name}
            </a>
            {item.status === 'broken' ? <span>{t(steps[item.step ?? 'list'])}</span> : null}
          </li>
        );
      })}
    </ul>
  );
}

export function SiteCheckPanel({ navigate }: { navigate: Navigate }) {
  const [state, setState] = useState<SiteCheck>();
  const [error, setError] = useState('');
  const [attempt, setAttempt] = useState(0);
  const load = useCallback(async (read: Promise<SiteCheck>, signal?: AbortSignal) => {
    try {
      const value = await read;
      if (signal?.aborted) return;
      setState(value);
      setError('');
    } catch (reason) {
      if (!signal?.aborted) setError(errorMessage(reason));
    }
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    void load(api.siteCheck(controller.signal), controller.signal);
    return () => controller.abort();
  }, [load]);
  const running = state?.running === true;
  useEffect(() => {
    if (!running) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void load(api.siteCheck(controller.signal), controller.signal).then(() => {
        if (!controller.signal.aborted) setAttempt((value) => value + 1);
      });
    }, 3000);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [running, attempt, load]);

  const last = state?.last;
  const items = last?.result?.items ?? [];
  const broken = only(items, 'broken');
  const waiting = only(items, 'login', 'verify');
  const limited = only(items, 'limited');
  const skipped = only(items, 'skipped');
  return (
    <section className="settings-panel site-check" aria-labelledby="site-check-title">
      <h2 id="site-check-title">{t('站点检查')}</h2>
      {last?.status === 'failed' ? (
        <p>{t(last.code === 'NETWORK' ? '上次检查没有连上网络，稍后会自动重试。' : '上次检查没有完成，稍后会自动重试。')}</p>
      ) : null}
      {items.length ? (
        <p>
          {t('{ok} 个正常，{broken} 个无法使用', { ok: only(items, 'ok').length, broken: broken.length })}
          {last?.status === 'completed' ? ' · ' + new Date(last.at).toLocaleString() : null}
        </p>
      ) : state && !running && !last ? (
        <p>{t('还没有检查过')}</p>
      ) : null}
      {broken.length ? <Sites items={broken} navigate={navigate} /> : null}
      {waiting.length ? (
        <details>
          <summary>{t('{count} 个需要登录或验证', { count: waiting.length })}</summary>
          <Sites items={waiting} navigate={navigate} />
        </details>
      ) : null}
      {limited.length ? (
        <details>
          <summary>{t('站点限流') + ' · ' + limited.length}</summary>
          <Sites items={limited} navigate={navigate} />
        </details>
      ) : null}
      {skipped.length ? (
        <details>
          <summary>{t('{count} 个没有列表，无法自动检查', { count: skipped.length })}</summary>
          <Sites items={skipped} navigate={navigate} />
        </details>
      ) : null}
      {error ? <p role="alert">{error}</p> : null}
      <div className="action-row">
        <button
          type="button"
          className="secondary-link"
          disabled={!state || running}
          onClick={() => void load(api.startSiteCheck())}
        >
          {t('立即检查')}
        </button>
        {running ? (
          <span role="status">{t('正在检查 {done}/{total}', { done: state.done ?? 0, total: state.total ?? 0 })}</span>
        ) : null}
      </div>
    </section>
  );
}

export function SiteCheckNotice({ active, navigate }: { active: boolean; navigate: Navigate }) {
  const [broken, setBroken] = useState(0);
  useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    // 只是提示，读不到时不打扰浏览。
    api.siteCheck(controller.signal).then(
      (state) => setBroken(!state.enabled ? 0 : only(state.last?.result?.items ?? [], 'broken').length),
      () => undefined,
    );
    return () => controller.abort();
  }, [active]);
  if (!broken) return null;
  return (
    <p className="discover-note">
      <a href="/sources" onClick={(event) => navigateClick(event, navigate, '/sources')}>
        {t('{count} 个站点无法使用，查看是哪些', { count: broken })}
      </a>
    </p>
  );
}
