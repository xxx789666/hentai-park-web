// 发现页的多站点作品流：每站各自分页，先放几部，其余等这一轮读完再交错接在后面。
import { useEffect, useMemo, useSyncExternalStore } from 'react';
import { ApiError, api, requestErrorMessage, type ApiWork, type Source } from './api.js';
import { acceptedWorks, type DiscoverTopic } from './discover-topics.js';

const lifetime = 15 * 60 * 1000;
const concurrency = 4;
const firstBatch = 6;

export type FeedFailure = { source: string; error: unknown };
type Snapshot = { items: ApiWork[]; loading: boolean; hasMore: boolean; paused: boolean; failures: FeedFailure[] };
type Page = { items: ApiWork[]; cursor?: string };
type Lane = { source: string; cursor?: string; done: boolean; error?: unknown; cursors: Set<string>; pages: number };
const shown = (works: ApiWork[]) => works.filter((work) => !work.blocked).length;

export function defaultFeed(source: Source) {
  const manifest = source.manifest ?? {};
  const feeds = manifest.feeds as Array<{ key: string; options?: Array<{ key: string; default?: unknown }> }> | undefined;
  const feed = String(manifest.defaultFeed ?? feeds?.[0]?.key ?? '');
  const options = feeds?.find((item) => item.key === feed)?.options ?? [];
  const filters = Object.fromEntries(options.filter((item) => item.default !== undefined).map((item) => [item.key, item.default]));
  return { feed, filters: JSON.stringify(filters) };
}

export async function searchPage(
  source: string,
  query: string,
  filters: Record<string, unknown> | undefined,
  cursor: string | undefined,
  signal: AbortSignal,
  limit: number,
): Promise<Page> {
  const page = await api.search({ query, source, scope: 'all', filters: filters as never, cursor, limit }, signal);
  const rows = page.sources as Array<{ status?: string; code?: string; details?: unknown }> | undefined;
  const failed = rows?.find((row) => row.status === 'error');
  // 读到一部分时先用读到的；什么都没有才算失败。
  if (failed && !page.items.length) {
    throw Object.assign(new Error(requestErrorMessage(failed.code)), { details: failed.details });
  }
  return { items: page.items, cursor: page.page.nextCursor ?? undefined };
}

async function readPage(source: Source, topic: DiscoverTopic | undefined, cursor: string | undefined, signal: AbortSignal): Promise<Page> {
  if (topic && 'keyword' in topic.read) return searchPage(source.source, topic.read.keyword, undefined, cursor, signal, 24);
  const { feed, filters } =
    topic && 'feed' in topic.read
      ? { feed: topic.read.feed, filters: JSON.stringify(topic.read.filters) }
      : defaultFeed(source);
  const page = await api.works({ source: source.source, feed, filters, limit: 24, cursor }, signal);
  const grouped = page.sections?.flatMap((section) => section.items) ?? [];
  return { items: [...grouped, ...page.items], cursor: page.page.nextCursor ?? undefined };
}

export class WorkFeed {
  private snapshot: Snapshot = { items: [], loading: false, hasMore: true, paused: false, failures: [] };
  private listeners = new Set<() => void>();
  private lanes: Lane[];
  private seen = new Set<string>();
  private request?: AbortController;
  /** 还没读完就离开，或还没开始读。 */
  private unfinished = true;
  private wanted = false;
  private viewers = 0;
  readonly created = Date.now();

  constructor(
    private readonly sources: Source[],
    private readonly topic?: DiscoverTopic,
  ) {
    this.lanes = sources.map((source) => ({ source: source.source, done: false, cursors: new Set(), pages: 0 }));
  }

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };
  getSnapshot = () => this.snapshot;
  get watched() {
    return this.listeners.size > 0;
  }

  private update(patch: Partial<Snapshot>) {
    this.snapshot = { ...this.snapshot, ...patch };
    for (const listener of this.listeners) listener();
  }

  private publish(items: ApiWork[], loading: boolean, paused = false) {
    this.update({
      items,
      loading,
      paused,
      hasMore: this.lanes.some((lane) => !lane.done && !lane.error),
      failures: this.lanes.filter((lane) => lane.error).map((lane) => ({ source: lane.source, error: lane.error })),
    });
  }

  /** 画面出现时调用：没读过或上次中途离开才读。首页的一排与分类页可能共用同一份，最后一个离开才中止。 */
  watch() {
    this.viewers++;
    if (this.request) this.wanted = true;
    else if (this.unfinished) void this.load();
    let left = false;
    return () => {
      if (left) return;
      left = true;
      if (--this.viewers === 0) this.stop();
    };
  }

  /** 中止读取；已经读到的留着，回来接着读。 */
  stop() {
    this.wanted = false;
    this.request?.abort();
  }

  retry(source?: string) {
    if (this.request) return;
    for (const lane of this.lanes) if (!source || lane.source === source) lane.error = undefined;
    void this.load();
  }

  async load() {
    if (this.request) return;
    const queue = this.lanes.filter((lane) => !lane.done && !lane.error);
    if (!queue.length) return;
    const request = (this.request = new AbortController());
    this.unfinished = true;
    let items = this.snapshot.items;
    const before = shown(items);
    const held: ApiWork[][] = [];
    this.update({ loading: true, paused: false });
    const worker = async () => {
      for (let lane = queue.shift(); lane && !request.signal.aborted; lane = queue.shift()) {
        const fresh = await this.advance(lane, request.signal);
        if (!fresh.length) continue;
        items = [...items, ...fresh.slice(0, firstBatch)];
        held.push(fresh.slice(firstBatch));
        if (!request.signal.aborted) this.publish(items, true);
      }
    };
    await Promise.all(Array.from({ length: concurrency }, worker));
    // 已经显示的作品不移动，其余交错接在后面。
    const rest: ApiWork[] = [];
    for (let index = 0; held.some((group) => index < group.length); index++) {
      for (const group of held) if (index < group.length) rest.push(group[index]!);
    }
    items = [...items, ...rest];
    const aborted = request.signal.aborted;
    this.unfinished = aborted;
    this.request = undefined;
    // 这一轮没有新作品就停下来等用户，不一直往后翻。
    this.publish(items, false, !aborted && shown(items) === before);
    if (aborted && this.wanted) void this.load();
    this.wanted = false;
  }

  private async advance(lane: Lane, signal: AbortSignal): Promise<ApiWork[]> {
    const source = this.sources.find((item) => item.source === lane.source)!;
    const found: ApiWork[] = [];
    // 标题筛选或屏蔽规则可能整页都不显示，最多往后多看两页。
    let rounds = 3;
    let restarted = false;
    for (let round = 0; round < rounds; round++) {
      let page: Page;
      try {
        page = await readPage(source, this.topic, lane.cursor, AbortSignal.any([signal, AbortSignal.timeout(50_000)]));
      } catch (error) {
        if (signal.aborted) return found;
        // 服务端的分页位置约十分钟就过期。从第一页重读，已经显示过的会略过。
        if (lane.cursor && !restarted && error instanceof ApiError && error.status === 400) {
          restarted = true;
          rounds = round + 1 + Math.min(lane.pages + 1, 10);
          lane.cursor = undefined;
          lane.cursors.clear();
          lane.pages = 0;
          continue;
        }
        lane.error = error;
        return found;
      }
      if (signal.aborted) return found;
      lane.pages++;
      lane.cursor = page.cursor;
      lane.done = !page.cursor || lane.cursors.has(page.cursor);
      if (page.cursor) lane.cursors.add(page.cursor);
      const fresh = acceptedWorks(this.topic, page.items).filter((work) => {
        const key = JSON.stringify([work.source, work.workId]);
        if (this.seen.has(key)) return false;
        this.seen.add(key);
        return true;
      });
      found.push(...fresh);
      if (shown(fresh) || lane.done) return found;
    }
    return found;
  }
}

const feeds = new Map<string, WorkFeed>();
const watchers = new Set<() => void>();
let generation = 0;

/** 站点账号、设置或屏蔽规则变动，或用户要求刷新后，读到的内容全部作废。 */
export function clearWorkFeeds() {
  for (const feed of feeds.values()) feed.stop();
  feeds.clear();
  generation++;
  for (const watcher of watchers) watcher();
}
if (typeof window !== 'undefined') window.addEventListener('hp:browse-invalidated', clearWorkFeeds);

const watchGeneration = (watcher: () => void) => {
  watchers.add(watcher);
  return () => {
    watchers.delete(watcher);
  };
};

export function useWorkFeed(sources: Source[], topic: DiscoverTopic | undefined, active: boolean, privateMode: boolean) {
  const revision = useSyncExternalStore(watchGeneration, () => generation);
  const key = JSON.stringify([topic?.id ?? '', privateMode, sources.map((item) => [item.source, item.updatedAt])]);
  const feed = useMemo(() => {
    for (const [id, entry] of feeds) if (!entry.watched && Date.now() - entry.created > lifetime) feeds.delete(id);
    const kept = feeds.get(key);
    if (kept) return kept;
    const created = new WorkFeed(sources, topic);
    feeds.set(key, created);
    return created;
  }, [key, revision]);
  const snapshot = useSyncExternalStore(feed.subscribe, feed.getSnapshot);
  useEffect(() => {
    if (!active) return;
    return feed.watch();
  }, [feed, active]);
  return { feed, ...snapshot };
}
