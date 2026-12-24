// 分类里的“中文”开关：写入的是各站点自己的语言设置。
import { useEffect, useState } from 'react';
import { showToast } from '@hentai-park/design-system';
import { request, type Source } from './api.js';
import { clearBrowseSessions } from './browse-session-cache.js';
import { t } from './i18n.js';
import { errorMessage } from './page-ui.js';
import { uuid } from './uuid.js';

type Declaration = { key: string; type?: string; default?: unknown; options?: Array<{ value: unknown }>; values?: Array<{ value: unknown }> };
type Saved = { settings: Record<string, unknown>; version: number };

function language(source: Source) {
  const settings = Array.isArray(source.manifest?.settings) ? (source.manifest.settings as Declaration[]) : [];
  const option = settings.find((item) => item.key === 'language' && item.type === 'select');
  const values = (option?.options ?? option?.values ?? []).map((item) => item.value);
  return values.includes('chinese') && values.includes('') ? option : undefined;
}
const path = (source: Source) => '/api/v1/sources/' + encodeURIComponent(source.source) + '/settings';

export function ChineseOnlyToggle({ sources }: { sources: Source[] }) {
  const eligible = sources.filter(language);
  const [state, setState] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const key = eligible.map((item) => item.source).join(',');
  useEffect(() => {
    const controller = new AbortController();
    void Promise.all(
      eligible.map(async (source) => {
        const saved = await request<Saved>(path(source), { signal: controller.signal });
        return [source.source, (saved.settings.language ?? language(source)?.default) === 'chinese'] as const;
      }),
    )
      .then((rows) => {
        if (!controller.signal.aborted) setState(Object.fromEntries(rows));
      })
      .catch(() => undefined); // 读不到设置时不显示开关，不影响浏览。
    return () => controller.abort();
  }, [key]);

  if (!eligible.length || !eligible.every((item) => item.source in state)) return null;
  const on = eligible.every((item) => state[item.source]);
  const change = async () => {
    setBusy(true);
    const changed: string[] = [];
    try {
      for (const source of eligible) {
        const { settings, version } = await request<Saved>(path(source));
        await request<Saved>(path(source), {
          method: 'PATCH',
          body: JSON.stringify({ settings: { ...settings, language: on ? '' : 'chinese' }, version, requestKey: uuid() }),
        });
        changed.push(source.source);
        setState((value) => ({ ...value, [source.source]: !on }));
      }
    } catch (error) {
      showToast(errorMessage(error), 'danger');
    } finally {
      // 全部写完再重读一次。
      for (const source of changed) clearBrowseSessions(source);
      setBusy(false);
    }
  };
  return (
    <button type="button" className="chip" aria-pressed={on} disabled={busy} onClick={() => void change()}>
      {t('中文')}
    </button>
  );
}
