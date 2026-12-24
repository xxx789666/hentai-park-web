/* 静态解码已验证的媒体元素百分号字符串，不执行远程脚本。 */
Park.register({
  i18n: {
    "zh-Hant": {"在原站页面登录后，订阅会推送最新影片。未登录时，上传未满 10 天的影片不能观看，订阅会先略过，满 10 天再推送。":"在原站頁面登入後，訂閱會推送最新影片。未登入時，上傳未滿 10 天的影片無法觀看，訂閱會先略過，滿 10 天再推送。","上月最热":"上月最熱","91视频":"91視頻","成人视频社区，支持推荐、搜索和原画播放": "成人影片社群，支援推薦、搜尋和原畫播放"},
    "ja": {"在原站页面登录后，订阅会推送最新影片。未登录时，上传未满 10 天的影片不能观看，订阅会先略过，满 10 天再推送。":"元サイトのページでログインすると、購読で最新動画が届きます。未ログインの場合、投稿から10日未満の動画は視聴できないため、10日経過してから届きます。","上月最热":"先月の人気","91视频":"91porn","成人视频社区，支持推荐、搜索和原画播放": "おすすめ・検索・元画質再生に対応した成人向け動画コミュニティ"},
    "ko": {"在原站页面登录后，订阅会推送最新影片。未登录时，上传未满 10 天的影片不能观看，订阅会先略过，满 10 天再推送。":"원본 사이트 페이지에서 로그인하면 구독에 최신 동영상이 표시됩니다. 로그인하지 않으면 업로드 후 10일이 지나지 않은 동영상은 볼 수 없으므로 10일이 지난 뒤 표시됩니다.","上月最热":"지난달 인기","91视频":"91porn","成人视频社区，支持推荐、搜索和原画播放": "추천, 검색 및 원본 화질 재생을 지원하는 성인 동영상 커뮤니티"},
    "en": {"在原站页面登录后，订阅会推送最新影片。未登录时，上传未满 10 天的影片不能观看，订阅会先略过，满 10 天再推送。":"Sign in on the original site to get the newest videos in subscriptions. Without signing in, videos less than 10 days old cannot be watched, so subscriptions hold them back until they are 10 days old.","上月最热":"Last month's top","91视频":"91porn","成人视频社区，支持推荐、搜索和原画播放": "Adult video community with recommendations, search and original-quality playback"},
    "es": {"在原站页面登录后，订阅会推送最新影片。未登录时，上传未满 10 天的影片不能观看，订阅会先略过，满 10 天再推送。":"Inicia sesión en el sitio original para recibir los vídeos más recientes en tus suscripciones. Sin iniciar sesión, los vídeos de menos de 10 días no se pueden ver, así que se envían al cumplir 10 días.","上月最热":"Lo más visto del mes pasado","91视频":"91porn","成人视频社区，支持推荐、搜索和原画播放": "Comunidad de vídeos para adultos con recomendaciones, búsqueda y calidad original"},
    "ru": {"在原站页面登录后，订阅会推送最新影片。未登录时，上传未满 10 天的影片不能观看，订阅会先略过，满 10 天再推送。":"Войдите на исходном сайте, чтобы получать в подписках самые новые видео. Без входа видео моложе 10 дней недоступны, поэтому подписки показывают их через 10 дней.","上月最热":"Топ прошлого месяца","91视频":"91porn","成人视频社区，支持推荐、搜索和原画播放": "Сообщество видео для взрослых с рекомендациями, поиском и оригинальным качеством"},
    "ar": {"在原站页面登录后，订阅会推送最新影片。未登录时，上传未满 10 天的影片不能观看，订阅会先略过，满 10 天再推送。":"سجّل الدخول في الموقع الأصلي لتصلك أحدث الفيديوهات في الاشتراكات. من دون تسجيل الدخول لا يمكن مشاهدة الفيديوهات التي لم يمضِ عليها 10 أيام، لذلك تظهر في الاشتراكات بعد مرور 10 أيام.","上月最热":"الأكثر شعبية الشهر الماضي","91视频":"91porn","成人视频社区，支持推荐、搜索和原画播放": "مجتمع فيديوهات للبالغين مع توصيات وبحث وتشغيل بالجودة الأصلية"},
  },
  key: 'porn91', name: '91视频', version: '0.0.20', minAppVersion: '0.13.6', type: 'video', category: 'adult', color: '#D81B60',
  description: '成人视频社区，支持推荐、搜索和原画播放', homepage: 'https://91porn.com', domains: ['91porn.com'], language: 'zh',
  network: {mode: 'auto', vpnHint: true}, account: {type: 'cookies', title: '登录', required: false, hint: '在原站页面登录后，订阅会推送最新影片。未登录时，上传未满 10 天的影片不能观看，订阅会先略过，满 10 天再推送。', loginUrl: 'https://91porn.com/login.php', cookieUrl: 'https://91porn.com/', requiredCookies: [], async status() { const r = this.http.ensureOk(await this.http.get(this.BASE + '/my_favour.php', {timeout: 30000})), path = this.final(r).pathname, doc = Park.html.parse(r.body), loggedIn = path === '/my_favour.php' && !doc.querySelector('a[href*="login.php"], #loginForm'); if (loggedIn && !doc.querySelector('a[href*="my_favour.php"]')) throw Park.error('PARSE', '暂时无法确认登录状态'); return {loggedIn, name: '', configured: loggedIn}; }, async logout() { await this.cookies.clear(this.BASE + '/'); }}, imageHeaders: {Referer: 'https://91porn.com/'},
  media: {mode: 'native', scope: 'session', origin: 'https://91porn.com'},
  linkPatterns: ['91porn\\.com/view_video\\.php\\?(?:[^#]*&)?viewkey=([a-zA-Z0-9]{5,64})(?:&|#|$)'],
  idPattern: '^[a-zA-Z0-9]{5,64}$', idExample: '402751768',
  // 新片只对登录用户开放，所以预设用免登录也能看的上月榜单。
  defaultFeed: 'lastmonth', feeds: [{key: 'lastmonth', label: '上月最热'}, {key: 'recommend', label: '推荐'}, {key: 'categories', label: '分类', options: [{key: 'category', label: '分类', default: 'category=rf&viewtype=basic', dynamic: true, values: []}]}], searchHint: '搜索作品名或标签', BASE: 'https://91porn.com',
  async filterOptions(req) {
    if (req.scope !== 'feed' || req.feed !== 'categories' || req.filter !== 'category') return [];
    const {doc} = await this.getPage(this.BASE + '/v.php?category=rf&viewtype=basic'), seen = new Set(), values = [];
    for (const a of doc.querySelectorAll('.navbar a[href],nav a[href]')) {
      // 单一链接无法解析就略过，不影响其他选项。
      let u; try { u = new URL(a.getAttribute('href'), this.BASE); } catch (_) { continue; }
      const label = Park.html.text(a);
      if (!this.siteUrl(u) || u.pathname !== '/v.php' || !/^(?:ori|hot|top|long|longer|tf|rf|hd|md|mf)$/.test(u.searchParams.get('category') || '') || !label) continue;
      const params = new URLSearchParams({category: u.searchParams.get('category'), viewtype: 'basic'});
      if (u.searchParams.get('m') === '-1') params.set('m', '-1');
      const value = params.toString(); if (!seen.has(value)) {seen.add(value); values.push({value, label});}
    }
    if (!values.length) throw Park.error('PARSE', '未找到分类'); return values;
  },
  validId(id) {
    const value = String(id);
    if (!/^[a-zA-Z0-9]{5,64}$/.test(value)) throw Park.error('NOT_FOUND', '影片编号无效');
    return value;
  },
  // 原站的影片页少了 c 就回 404；它不核对内容，但不能留空，所以固定带 1，不沿用列表里各访客不同的值。
  workUrl(id) { return this.BASE + '/view_video.php?viewkey=' + this.validId(id) + '&c=1'; },
  async workPage(id) {
    const url = this.workUrl(id), page = await this.getPage(url);
    // 新片没有播放区块，原站改放登录与注册两个相邻的链接。提示文字随语言变化，所以只看结构；如实告诉用户，不当成解析失败。
    if (!/strencode2\(/.test(page.html) && /<a href=["']?login\.php["']?>[^<]*<\/a>[^<]*<a href=["']?signup\.php["']?>/i.test(page.html)) throw Park.error('LOGIN_REQUIRED', '最新影片仅限登录用户观看');
    return {...page, url};
  },
  siteUrl(u) { return u.protocol === 'https:' && u.hostname === '91porn.com' && !u.port && !u.username && !u.password && !u.hash; },
  // 解析回应之前核对最终地址；回应没有带绝对地址就拒绝，不拿请求地址代替。
  final(r) { let u = null; try { u = new URL(r.url); } catch (_) {} if (!u || !this.siteUrl(u)) throw Park.error('BLOCKED', '站点需要在浏览器中确认后访问'); return u; },
  // 页码只接受 1 到 10000 的整数：数字，或只含十进制数字的字符串；布尔值、数组与科学记号不算。
  pageOf(value, message) { const n = value == null ? 1 : typeof value === 'number' ? value : typeof value === 'string' && /^\d{1,5}$/.test(value) ? Number(value) : NaN; if (!Number.isSafeInteger(n) || n < 1 || n > 10000) throw Park.error('CONFIG', message); return n; },
  // 列表地址送出之前核对必须是首页的精确来源。
  pageUrl(value) {
    let u;
    try { u = new URL(value, this.BASE); } catch (_) { throw Park.error('CONFIG', '视频列表地址无效'); }
    if (!this.siteUrl(u)) throw Park.error('CONFIG', '视频列表地址无效');
    return u.href;
  },
  mediaUrl(value) {
    try {
      // 视频 CDN 会更换主机，按会话授权，只校验公网 HTTPS 与 MP4 路径。
      const u = new URL(String(value).trim());
      return u.protocol === 'https:' && Park.url.parse(u.href, u.href, [u.hostname]) && /\.mp4$/i.test(u.pathname) ? u.href : null;
    } catch (_) { return null; }
  },
  async getPage(url) {
    const r = await this.http.get(url, {timeout: 30000, headers: {'Accept-Language': 'zh-CN,zh;q=0.9'}});
    if (r.status === 404) throw Park.error('NOT_FOUND', '影片不存在');
    if (!r.ok) throw Park.error('HTTP', '成人视频请求失败');
    this.final(r);
    if (r.body.length > 4 * 1024 * 1024) throw Park.error('PARSE', '影片页面过大');
    const doc = Park.html.parse(r.body);
    if (/at least 18 years/.test(r.body) && !doc.querySelector('a[href*="view_video.php"], #videodetails')) throw Park.error('BLOCKED', '站点需要在浏览器中确认后访问');
    return {html: r.body, doc, url: r.url};
  },
  cards(doc, skipRecent) {
    const items = [], seen = new Set();
    for (const c of doc.querySelectorAll('.well')) {
      const a = c.querySelector('a[href*="view_video.php"]'), img = c.querySelector('img');
      const m = a && /(?:\?|&)viewkey=([a-zA-Z0-9]{5,64})(?:&|$)/.exec(a.getAttribute('href') || '');
      const title = Park.html.text(c.querySelector('.video-title')) || img?.getAttribute('title') || img?.getAttribute('alt') || Park.html.text(a).replace(/^(?:(?:HD|91) )*(?:\d+:)?\d{1,2}:\d{2} /, '').replace(/^.{8}$/u, '$&…'), cover = img && (img.getAttribute('data-src') || img.getAttribute('src'));
      // 插入的推广卡会复用真实影片链接，但封面属于另一影片；必须在去重前排除。
      const videoId = /playvthumb_(\d+)/.exec(c.querySelector('[id^="playvthumb_"]')?.getAttribute('id') || '')?.[1];
      const coverId = /\/thumb\/(\d+)\./.exec(cover || '')?.[1];
      if (videoId && coverId && videoId !== coverId || skipRecent && /(?:Added|添加[时時][间間]): ?(?:\d+ ?(?:sec|min|h|秒|分|小)|\d ?(?:d|天))/.test(Park.html.text(c))) continue;
      if (!m || !title || !/^https:\/\//.test(cover || '') || seen.has(m[1])) continue;
      seen.add(m[1]); items.push({id: m[1], title, cover, coverAspect: 16/9, duration: Park.html.text(c.querySelector('.duration'))});
    }
    return items;
  },
  // 不保存回应给的翻页地址：页码取自这一次的请求，地址由写死的首页与这一次的条件重组；传回的游标与存下的进度都不再决定地址。
  async listing(url, req, playable) {
    const page = this.pageOf(req.page, '视频列表地址无效');
    url = this.pageUrl(url);
    if (page > 1) { const u = new URL(url); u.searchParams.set('page', page); url = this.pageUrl(u.href); }
    let {html, doc, url: finalUrl} = await this.getPage(url);
    // 原站限制搜索间隔并写明剩余秒数。同站有几个订阅时会接连搜索，订阅照它写的时间等完再读一次，不绕过，每次搜索最多等一次；一般搜索直接报告。
    const wait = playable && !playable.waited && !doc.querySelector('a[href*="view_video.php"]') && Number(/(?:搜索太频繁，请|Please wait) ?(\d{1,2}) ?(?:秒|seconds?)/i.exec(html)?.[1]);
    if (wait && wait <= 20) { playable.waited = true; await Park.utils.sleep((wait + 1) * 1000); ({html, doc, url: finalUrl} = await this.getPage(url)); }
    const items = this.cards(doc, playable && !!doc.querySelector('a[href*="login.php"]'));
    // 搜索太密时原站回 200 和等待提示，不能当成没有结果。
    if (!items.length && /Please wait \d+ seconds? to retry|搜索太频繁/i.test(html)) throw Park.error('HTTP', '搜索太频繁，请稍后重试');
    let hasNext = false;
    for (const a of page < 10000 ? doc.querySelectorAll('a[href]') : []) {
      let u; try { u = new URL(a.getAttribute('href'), finalUrl); } catch (_) { continue; }
      if (this.siteUrl(u) && u.pathname === new URL(url).pathname && Number(u.searchParams.get('page')) === page + 1) { hasNext = true; break; }
    }
    return {items, page, hasNext};
  },
  async feed(key, req) {
    if (key === 'categories') {
      const value = String(req.options?.category || 'category=rf&viewtype=basic');
      if (!/^category=(?:ori|hot|top|long|longer|tf|rf|hd|md|mf)&viewtype=basic(?:&m=-1)?$/.test(value)) throw Park.error('CONFIG', '分类无效');
      return this.listing(this.BASE + '/v.php?' + value, req);
    }
    if (key === 'lastmonth') return this.listing(this.BASE + '/v.php?category=top&viewtype=basic&m=-1', req);
    if (key !== 'recommend') throw Park.error('CONFIG', '未知视频列表');
    return this.listing(this.BASE + '/v.php?category=rf&viewtype=basic', req);
  },
  async search(req) {
    const keyword = String(req.keyword || '').trim();
    if (!keyword) return {items: [], page: 1, hasNext: false};
    const url = this.BASE + '/search_result.php?search_type=search_videos&search_id=' + encodeURIComponent(keyword);
    if (req.filters?.playable !== '1') return this.listing(url, req);
    // 只有订阅带这个条件。未登录时新片打不开，先略过；不足 12 部就往后找，最多读三页。游标只是下一页的页码，仍经 pageOf 核对。
    let r, page = this.pageOf(req.cursor ?? req.page, '视频列表地址无效'); const last = page + 2, found = new Map(), limit = {waited: false};
    for (;; page++) { try { r = await this.listing(url, {page}, limit); } catch (e) { if (!found.size || !/搜索太频繁/.test(e.message)) throw e; return {...r, items: [...found.values()], hasNext: true, cursor: String(page)}; } for (const i of r.items) found.set(i.id, i); if (found.size >= 12 || !r.hasNext || page >= last) break; }
    return {...r, items: [...found.values()], cursor: r.hasNext ? String(page + 1) : null};
  },
  async comments(value, req = {}) {
    const work = this.validId(value), page = this.pageOf(req.page, '评论参数无效');
    if (req.parentId || (req.sort && req.sort !== 'default')) throw Park.error('UNSUPPORTED', '评论暂不支持此操作');
    const url = this.workUrl(work), detail = await this.getPage(url);
    const vid = /show_comments2\.php\?VID=(\d+)/.exec(detail.html)?.[1] || [...detail.doc.querySelectorAll('[id="VID"]')].map(n => Park.html.text(n)).find(v => /^\d+$/.test(v));
    const maxPage = Number(/max_page\s*:\s*(\d+)/.exec(detail.html)?.[1]);
    if (!vid) throw Park.error('PARSE', '评论数据无效');
    const response = this.http.ensureOk(await this.http.get(this.BASE + '/show_comments2.php', {params: {VID: vid, start: page, comment_per_page: 20}, headers: {Referer: url}}));
    this.final(response);
    const doc = Park.html.parse(response.body), items = [], seen = new Set();
    for (const row of doc.querySelectorAll('.comment-divider')) {
      const content = row.querySelector('.comment-body[id]'), id = /^comment_format_(\d+)$/.exec(content?.id || '')?.[1];
      if (!id || seen.has(id)) continue;
      const copy = content.cloneNode(true), quotes = [];
      for (const quote of copy.querySelectorAll('.comment_quote')) {quotes.push({type: 'quote', text: Park.html.text(quote)}); quote.remove();}
      // 原站把举报、回复操作放在正文末尾，不能展示成用户发表的链接。
      for (const a of copy.querySelectorAll('a[href]')) {
        const href = a.getAttribute('href') || '';
        const target = Park.comments.url(href, url);
        const parsed = target ? new URL(target) : null;
        if (/javascript:|comment_reply/i.test(href) || (parsed?.origin === this.BASE && parsed.pathname === '/report.php' && parsed.searchParams.get('COMID') === id)) a.remove();
      }
      const body = [...quotes.filter(q => q.text), ...Park.comments.html(copy.innerHTML, url)];
      if (!body.length) continue;
      const author = row.querySelector('td > a'); seen.add(id);
      items.push({id, author: {name: Park.html.text(author), url: Park.comments.url(author?.getAttribute('href'), url)}, body});
    }
    if (doc.querySelector('.comment-body') && !items.length) throw Park.error('PARSE', '评论数据无效');
    if (!items.length && !(Number.isFinite(maxPage) && page > maxPage)) throw Park.error('PARSE', '评论数据无效');
    let previous = [];
    if (req.cursor) {let state; try {state = JSON.parse(req.cursor);} catch (_) {} if (!state || state.work !== work || state.page !== page || !Array.isArray(state.ids)) throw Park.error('CONFIG', '评论参数无效'); previous = state.ids;}
    const fresh = items.filter(item => !previous.includes(item.id)), hasNext = fresh.length > 0 && Number.isFinite(maxPage) && page < maxPage && page < 10000;
    return {items: fresh, page, hasNext, cursor: hasNext ? JSON.stringify({work, page: page + 1, ids: [...previous, ...fresh.map(x => x.id)]}) : null};
  },
  async detail(id, preview) {
    id = this.validId(id);
    const {doc, url} = await this.workPage(id);
    const meta = key => doc.querySelector('meta[property="og:' + key + '"]')?.getAttribute('content')?.trim();
    const title = Park.html.text(doc.querySelector('#videodetails > h4, #videodetails h4, #videodetails h1')) ||
      (doc.querySelector('video') && meta('title'));
    // Some detail pages include a title but no player poster. Only reuse the
    // validated thumbnail from the card for this same work.
    let thumbnail;
    if (preview?.id === id && preview.cover && doc.querySelector('#videodetails')) {
      try {
        const candidate = new URL(preview.cover);
        if (candidate.protocol === 'https:' && !candidate.username && !candidate.password &&
            !candidate.port && !candidate.hash && /\/thumb\/\d+\./.test(candidate.pathname)) {
          thumbnail = Park.url.parse(candidate.href, candidate.href, [candidate.hostname])?.href;
        }
      } catch (_) { /* Discard invalid preview URLs. */ }
    }
    const cover = doc.querySelector('video[poster]')?.getAttribute('poster') ||
      (doc.querySelector('#videodetails') && meta('image')) || thumbnail;
    if (!title || !cover) throw Park.error('PARSE', '成人视频详情解析失败');
    return {id, title, cover, coverAspect: 16/9, url, description: Park.html.text(doc.querySelector('#v_desc')),
      authors: [Park.html.text(doc.querySelector('#videodetails-content a[href*="UID="] .title'))].filter(Boolean),
      tags: [], related: this.cards(doc).filter(i => i.id !== id)};
  },
  async videos(id) {
    const {html, url: referer} = await this.workPage(id);
    const block = /document\.write\(\s*strencode2\(\s*["']((?:%[0-9a-f]{2})+)["']\s*\)\s*\)/i.exec(html);
    if (!block || block[1].length > 16384) throw Park.error('UNSUPPORTED', '此影片没有可用的 MP4 清晰度');
    const doc = Park.html.parse(block[1].replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))));
    const url = this.mediaUrl(doc.querySelector('source[src]')?.getAttribute('src'));
    if (!url) throw Park.error('UNSUPPORTED', '此影片没有可用的 MP4 清晰度');
    return [{quality: 0, label: '原画', url, preferred: true, headers: {Referer: referer}}];
  },
});

// 更新订阅维度由本站插件声明，保留原有浏览入口。
Park.enableUpdateSubscriptions(Park.__pending, {"dimensions":[{"key":"search","label":"搜索关键词","hint":"输入作品、作者或话题关键词"},{"key":"filter","label":"标签或作者筛选","hint":"从详情页标签菜单添加"}],"searchFilters":{"playable":"1"}});
