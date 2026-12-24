// 发现页的“最新订阅”：把每个影片订阅的最新几部放在同一排。只读列表，不改订阅的检查进度，也不存快照。
import { useCallback, useEffect, useRef, useState } from 'react';
import { allPages, api, request, type ApiWork, type MediaTokenRequest, type Source, type Subscription } from './api.js';
import { navigateClick } from './app/app-context.js';
import { ContentShelf, computeBatchAspect } from './browse-ui.js';
import { t } from './i18n.js';
import { useServerVersion } from './page-ui.js';
import { WorkCard } from './shared/work-card.js';
import { searchPage } from './work-feed.js';

/** 订阅很多时只读最近加入的这些，避免一打开就对站点送出大量请求。 */
const limit = 20;
const staleAfter = 30 * 60 * 1000;
type Entry = { work: ApiWork; label: string; subscription: string };
type Plan = { key: string; subscribed: boolean; wanted: Array<{ item: Subscription; source: Source }> };
const workKey = (work: ApiWork) => JSON.stringify([work.source, work.workId]);

function readable(source: Source, dimension: string) {
  const capabilities = source.manifest?.capabilities as Record<string, unknown> | undefined;
  if (dimension === 'work') return false; // 连载章节不是影片。
  if (dimension === 'posts') return capabilities?.subscription === true;
  return source.manifest?.type === 'video' && capabilities?.search === true;
}

/** 帖子要读到内容才知道有没有影片。 */
async function videoPosts(item: Subscription, category: string, signal: AbortSignal): Promise<ApiWork[]> {
  const page = await request<{ items: Array<Record<string, unknown>> }>(
    '/api/v1/channels/' + encodeURIComponent(item.source) + '/posts?' + new URLSearchParams({ target: item.target }),
    { signal },
  );
  return page.items.flatMap((post) => {
    const media = Array.isArray(post.media) ? (post.media as Array<Record<string, unknown>>) : [];
    const video = media.find((entry) => entry.type === 'video');
    if (!video) return [];
    const text = String(post.title || post.text || '').trim().split('\n')[0]!.slice(0, 120);
    const work: ApiWork = {
      source: item.source,
      workId: String(post.id),
      title: text || item.label || item.target,
      presentation: 'post',
      sourceUrl: '',
      mediaKind: 'video',
      category,
      version: 1,
      updatedAt: String(post.date ?? ''),
      blocked: post.blocked === true,
      coverAuthorization: video.previewAuthorization as MediaTokenRequest | undefined,
      capabilities: {} as ApiWork['capabilities'],
    };
    return [work];
  });
}

async function read(item: Subscription, source: Source, signal: AbortSignal): Promise<ApiWork[]> {
  if (item.dimension === 'posts') return (await videoPosts(item, String(source.manifest?.category ?? ''), signal)).slice(0, 12);
  const query = await api.subscriptionQuery(item.subscriptionId, signal);
  return (await searchPage(item.source, query.keyword, query.filters, undefined, signal, 12)).items;
}

export function SubscriptionShelf({ sources, active, navigate }: { sources: Source[]; active: boolean; navigate: (to: string) => void }) {
  const version = useServerVersion(['subscription.updated', 'account.updated']);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [state, setState] = useState({ loading: true, subscribed: true, failures: 0 });
  const [attempt, setAttempt] = useState(0);
  const [plan, setPlan] = useState<Plan>();
  const [listFailed, setListFailed] = useState(false);
  const loaded = useRef({ key: '', at: 0 });
  const reading = useRef(false);
  const expire = useCallback(() => {
    loaded.current.key = '';
    setAttempt((value) => value + 1);
  }, []);
  const known = sources.map((item) => item.source).join(',');

  useEffect(() => {
    // 登录前后能看的影片不同，屏蔽规则变动后也要重读。
    const resume = () => {
      if (!document.hidden && !reading.current && Date.now() - loaded.current.at > staleAfter) setAttempt((value) => value + 1);
    };
    window.addEventListener('hp:browse-invalidated', expire);
    document.addEventListener('visibilitychange', resume);
    return () => {
      window.removeEventListener('hp:browse-invalidated', expire);
      document.removeEventListener('visibilitychange', resume);
    };
  }, [expire]);

  // 检查订阅与其他写入都会触发 version，这里只重读本机的订阅清单；订阅没变就不动正在进行的读取。
  useEffect(() => {
    if (!active) return;
    let live = true;
    void allPages(api.subscriptions).then(
      (items) => {
        if (!live) return;
        setListFailed(false);
        const subscriptions = items.filter((item) => item.enabled);
        const rows = subscriptions.flatMap((item) => {
          const source = sources.find((entry) => entry.source === item.source);
          return source && readable(source, item.dimension) ? [{ item, source }] : [];
        });
        const key = JSON.stringify(
          rows.map(({ item }) => JSON.stringify([item.subscriptionId, item.dimension, item.target, item.label])).sort(),
        );
        const subscribed = subscriptions.length > 0;
        // 清单按更新时间排列，检查会改变顺序。超过上限时，沿用订阅变动那一刻选中的几个。
        setPlan((value) => value?.key === key && value.subscribed === subscribed ? value : { key, subscribed, wanted: rows.slice(0, limit) });
      },
      () => {
        if (live) setListFailed(true);
      },
    );
    return () => {
      live = false;
    };
  }, [active, attempt, version, known]);

  useEffect(() => {
    if (!active || !plan) return;
    const { wanted, subscribed, key } = plan;
    // 已移除、暂停或隐藏的订阅马上拿掉，不等这一轮读完。
    const current = new Set(wanted.map(({ item }) => item.subscriptionId));
    setEntries((value) => value.filter((entry) => current.has(entry.subscription)));
    if (key === loaded.current.key && Date.now() - loaded.current.at < staleAfter) {
      setState((value) => ({ ...value, loading: false, subscribed }));
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    const run = async () => {
      reading.current = true;
      setState({ loading: true, subscribed, failures: 0 });

      // 同一个站点的订阅依序读，有些站点会拒绝太密集的搜索。
      const grouped = new Map<string, typeof wanted>();
      for (const row of wanted) grouped.set(row.item.source, [...(grouped.get(row.item.source) ?? []), row]);
      const lanes = [...grouped.values()];
      const batches: Entry[][] = [];
      const seen = new Set<string>();
      let failures = 0;
      const worker = async () => {
        for (let lane = lanes.shift(); lane; lane = lanes.shift()) {
          for (const { item, source } of lane) {
            if (signal.aborted) return;
            try {
              const works = await read(item, source, AbortSignal.any([signal, AbortSignal.timeout(50_000)]));
              const fresh = works.filter((work) => !work.blocked && !seen.has(workKey(work)));
              for (const work of fresh) seen.add(workKey(work));
              batches.push(fresh.map((work) => ({ work, label: item.label || item.target, subscription: item.subscriptionId })));
            } catch {
              if (signal.aborted) return;
              failures++;
            }
          }
        }
      };
      await Promise.all(Array.from({ length: 4 }, worker));
      if (signal.aborted) return;
      const shown = batches.flatMap((batch) => batch.slice(0, 4));
      for (let index = 4; index < 12; index++) {
        for (const batch of batches) if (batch[index]) shown.push(batch[index]!);
      }
      // 全部失败时保留上一次的内容。
      if (shown.length || !failures) setEntries(shown);
      loaded.current = { key, at: Date.now() };
      reading.current = false;
      setState({ loading: false, subscribed, failures });
    };
    void run();
    return () => {
      controller.abort();
      reading.current = false;
    };
  }, [active, attempt, plan]);

  if (!active) return null;
  const labels = new Map(entries.map((entry) => [workKey(entry.work), entry.label]));
  const works = entries.map((entry) => entry.work);
  // 清单一次都没读到时，不会有后续的读取。
  const loading = state.loading && !(listFailed && !plan);
  const failed = listFailed || state.failures > 0;
  const line = (text: string, action: string, run: () => void) => (
    <p className="discover-note">
      <span role="status">{t(text)}</span>
      <button type="button" className="chip" onClick={run}>
        {t(action)}
      </button>
    </p>
  );
  return (
    <>
      {works.length ? (
        <ContentShelf
          shelf={{ key: 'subscriptions', source: '', title: t('最新订阅'), items: works }}
          heading={false}
          local
          navigate={navigate}
          batchAspect={computeBatchAspect(works, 'video', 'adult')}
          renderItem={(work, aspect) => (
            <div className="discover-labelled">
              <WorkCard work={work} coverAspect={aspect} navigate={navigate} />
              <a className="discover-label" href="/subscriptions" onClick={(event) => navigateClick(event, navigate, '/subscriptions')}>
                {labels.get(workKey(work))}
              </a>
            </div>
          )}
        />
      ) : loading ? (
        <div className="home-skeleton-strip" role="status" aria-label={t('正在加载')} />
      ) : !state.subscribed && !listFailed ? (
        line('还没有订阅', '添加订阅', () => navigate('/subscriptions'))
      ) : !failed ? (
        line('暂无内容', '刷新', expire)
      ) : null}
      {failed && !loading ? line('部分订阅加载失败', '重试', expire) : null}
    </>
  );
}
