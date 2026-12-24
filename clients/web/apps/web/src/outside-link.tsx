import { confirmAction } from '@hentai-park/design-system';
import { t } from './i18n.js';

/** 会离开本站的地址；站内页面、下载用的 blob 与 data 地址不算。 */
export function outsideAddress(href: string): URL | undefined {
  let url: URL;
  try {
    url = new URL(href, location.href);
  } catch {
    return undefined;
  }
  if (['blob:', 'data:', 'javascript:', 'about:'].includes(url.protocol)) return undefined;
  return url.origin === location.origin ? undefined : url;
}

/** 帐号密码写在前面的地址容易让人看错网站，所以把真正的网站单独列一行。磁力链接没有网站，只显示地址。 */
export function OutsideAddress({ url }: { url: URL }) {
  return (
    <span className="outside-address">
      {url.host ? <strong>{t('目标网站：{host}').replace('{host}', url.host)}</strong> : null}
      <bdi dir="ltr">{url.href}</bdi>
    </span>
  );
}

/** 离开本站之前先显示目标网站与完整地址，按“打开”才继续。 */
export function confirmOutside(url: URL): Promise<boolean> {
  return confirmAction({
    title: t('要离开应用打开这个链接吗？'),
    description: <OutsideAddress url={url} />,
    confirmLabel: t('打开'),
  });
}

/** 所有外部链接都从这里经过，各页照常写 <a href>。自行处理确认的链接加 data-outside-handled。 */
export function guardOutsideLinks() {
  let asking = false;
  const guard = (event: MouseEvent) => {
    if (event.type === 'auxclick' && event.button !== 1) return;
    const anchor = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>('a[href]') : null;
    if (!anchor || anchor.dataset.outsideHandled !== undefined) return;
    const url = outsideAddress(anchor.href);
    if (!url) return;
    event.preventDefault();
    event.stopPropagation();
    if (asking) return;
    asking = true;
    void confirmOutside(url)
      .then((accepted) => {
        if (!accepted) return;
        const link = document.createElement('a');
        link.href = url.href;
        link.rel = 'noopener noreferrer';
        if (url.protocol === 'https:' || url.protocol === 'http:') link.target = '_blank';
        link.dataset.outsideHandled = '';
        link.hidden = true;
        document.body.append(link);
        link.click();
        link.remove();
      })
      .finally(() => {
        asking = false;
      });
  };
  window.addEventListener('click', guard, true);
  window.addEventListener('auxclick', guard, true);
}
