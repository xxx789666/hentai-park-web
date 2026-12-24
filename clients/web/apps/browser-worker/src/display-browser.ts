// 在虚拟屏幕上按普通方式打开的浏览器，供用户亲自完成站点验证。
// 不改写页面和浏览器身份，也不代替用户点击；网络范围由出口代理按站点限制。
import { spawn, type ChildProcess } from 'node:child_process';
import { accessSync, constants } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium, type Browser, type BrowserContext, type Page } from 'playwright';
import type { NetworkRequest, NetworkResponse } from '@hentai-park/source-host';
import { hostAllowed, responseChallenge, validateNetworkUrl } from '@hentai-park/source-host';
import { toAbortError, type PluginManifest } from '@hentai-park/source-contract';
import { createBrowserTunnel } from './browser-tunnel.js';
import { challengeFailure } from './challenge.js';
import type { GuardedPageContext } from './guarded-context.js';
import type { BrowserCookie } from './index.js';

const XVFB = '/usr/bin/Xvfb';
const CHALLENGE_DOMAINS = ['challenges.cloudflare.com'];
const VIEW = { width: 960, height: 540 };
const MAX_BROWSERS = 2;
const IDLE_MS = 15 * 60_000;

interface DisplayEntry {
  source: string;
  browser: Browser;
  context: BrowserContext;
  page: Page;
  cookies: string;
  /** 用户正在验证，读取请求不得导航这个页面。 */
  leased: boolean;
  busy: boolean;
  verified: boolean;
  used: number;
  idle?: ReturnType<typeof setTimeout>;
  close(): Promise<void>;
}

const failure = (code: string) =>
  Object.assign(new Error('Display browser operation failed'), { code, retryable: ['NETWORK', 'TIMEOUT', 'RATE_LIMITED'].includes(code) });

const entries = new Map<string, DisplayEntry>();
let mutation: Promise<unknown> = Promise.resolve();
let display: { name: string; process?: ChildProcess } | undefined;
let store: { has(source: string): boolean; set(source: string, verified: boolean): void } = (() => {
  const verified = new Set<string>();
  return { has: (source) => verified.has(source), set: (source, on) => void (on ? verified.add(source) : verified.delete(source)) };
})();

/** 实例把已验证的站点存进设置，重启后可用保存的 Cookie 恢复。 */
export function configureDisplayStore(value: typeof store) {
  store = value;
}

function locked<T>(run: () => Promise<T>): Promise<T> {
  const result = mutation.then(run);
  mutation = result.catch(() => {});
  return result;
}

/** 只有带虚拟屏幕的 Linux 环境（本项目的容器）可用，其他环境沿用原有流程。 */
export function displayAvailable() {
  if (process.platform !== 'linux') return false;
  try {
    accessSync(XVFB, constants.X_OK);
    accessSync(executable(), constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

const executable = () => process.env.PLAYWRIGHT_EXECUTABLE_PATH ?? chromium.executablePath();

const cookieKey = (cookies: BrowserCookie[]) =>
  JSON.stringify(cookies.map((c) => [c.domain, c.path ?? '/', c.name, c.value].join('\n')).sort());

async function openDisplay() {
  if (display && (!display.process || display.process.exitCode === null)) return display.name;
  const child = spawn(XVFB, ['-displayfd', '3', '-screen', '0', '1280x900x24', '-nolisten', 'tcp'], {
    stdio: ['ignore', 'ignore', 'ignore', 'pipe'],
  });
  const number = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(failure('ENVIRONMENT')), 10000);
    let text = '';
    child.stdio[3]!.on('data', (chunk) => {
      text += String(chunk);
      if (!text.includes('\n')) return;
      clearTimeout(timer);
      resolve(text.trim());
    });
    child.once('error', () => { clearTimeout(timer); reject(failure('ENVIRONMENT')); });
    child.once('exit', () => { clearTimeout(timer); reject(failure('ENVIRONMENT')); });
  }).catch((error) => {
    child.kill('SIGKILL');
    throw error;
  });
  display = { name: ':' + number, process: child };
  return display.name;
}

// 端口填 0 时 Chromium 会把自己标记为自动化测试实例，因此先取一个空闲端口。
async function freePort() {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const { port } = server.address() as AddressInfo;
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}

async function connect(port: number, child: ChildProcess) {
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline && child.exitCode === null) {
    const browser = await chromium.connectOverCDP('http://127.0.0.1:' + port, { timeout: 4000 }).catch(() => undefined);
    if (browser) return browser;
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw failure('ENVIRONMENT');
}

async function launch(source: string, domains: string[], cookies: BrowserCookie[]): Promise<DisplayEntry> {
  const name = await openDisplay();
  const profile = await mkdtemp(join(tmpdir(), 'park-display-'));
  const tunnel = await createBrowserTunnel([...domains, ...CHALLENGE_DOMAINS]);
  let child: ChildProcess | undefined;
  let browser: Browser | undefined;
  let closing: Promise<void> | undefined;
  const close = () =>
    (closing ??= (async () => {
      if (entries.get(source)?.browser === browser) entries.delete(source);
      await browser?.close().catch(() => {});
      if (child && child.exitCode === null && child.signalCode === null) {
        await new Promise<void>((resolve) => {
          child!.once('exit', () => resolve());
          child!.kill('SIGKILL');
        });
      }
      await tunnel.close().catch(() => {});
      await rm(profile, { recursive: true, force: true, maxRetries: 3 }).catch(() => {});
    })());
  try {
    // 控制端口只监听容器回环地址；网页访问回环地址会进入代理并被拒绝。
    const port = await freePort();
    child = spawn(
      executable(),
      [
        '--no-sandbox',
        '--no-first-run',
        '--user-data-dir=' + profile,
        '--remote-debugging-address=127.0.0.1',
        '--remote-debugging-port=' + port,
        `--window-size=${VIEW.width},700`,
        '--disable-quic',
        '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        '--proxy-server=' + tunnel.server,
        '--proxy-bypass-list=<-loopback>',
        '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
        'about:blank',
      ],
      { stdio: 'ignore', env: { PATH: process.env.PATH, HOME: profile, TMPDIR: profile, LANG: process.env.LANG, DISPLAY: name } },
    );
    child.on('error', () => {});
    browser = await connect(port, child);
    const context = browser.contexts()[0]!;
    const page = context.pages()[0] ?? (await context.newPage());
    context.on('page', (popup) => void popup.close().catch(() => {}));
    const control = await browser.newBrowserCDPSession();
    await control.send('Browser.setDownloadBehavior', { behavior: 'deny' });
    // 验证窗口的点击坐标按 960×540 传回，正文区域需要与截图一致。
    const target = await context.newCDPSession(page);
    const { windowId, bounds } = await target.send('Browser.getWindowForTarget');
    const inner = await page.evaluate(() => ({ width: innerWidth, height: innerHeight }));
    await target.send('Browser.setWindowBounds', {
      windowId,
      bounds: {
        width: (bounds.width ?? VIEW.width) + VIEW.width - inner.width,
        height: (bounds.height ?? 700) + VIEW.height - inner.height,
      },
    });
    await target.detach();
    if (cookies.length) await context.addCookies(cookies);
    const entry: DisplayEntry = {
      source, browser, context, page, close,
      cookies: cookieKey(cookies), leased: false, busy: false, verified: false, used: Date.now(),
    };
    browser.on('disconnected', () => void close());
    return entry;
  } catch (error) {
    await close();
    throw error;
  }
}

async function acquire(source: string, domains: string[], cookies: BrowserCookie[]) {
  return locked(async () => {
    const current = entries.get(source);
    if (current?.leased) throw failure('RATE_LIMITED');
    if (current && !current.page.isClosed()) {
      clearTimeout(current.idle);
      return current;
    }
    await current?.close();
    if (entries.size >= MAX_BROWSERS) {
      const oldest = [...entries.values()].filter((item) => !item.leased && !item.busy).sort((a, b) => a.used - b.used)[0];
      if (!oldest) throw failure('RATE_LIMITED');
      clearTimeout(oldest.idle);
      await oldest.close();
    }
    const entry = await launch(source, domains, cookies);
    entries.set(source, entry);
    return entry;
  });
}

function rest(entry: DisplayEntry) {
  entry.used = Date.now();
  clearTimeout(entry.idle);
  entry.idle = setTimeout(() => {
    if (!entry.leased && !entry.busy) void entry.close();
  }, IDLE_MS);
  entry.idle.unref();
}

/** 打开由用户操作的验证页。未完成就关闭时，浏览器和资料一并删除。 */
export async function openDisplayContext(options: {
  source: string;
  domains: string[];
  cookies: BrowserCookie[];
  signal?: AbortSignal;
}): Promise<GuardedPageContext> {
  options.signal?.throwIfAborted();
  store.set(options.source, false);
  await closeDisplayBrowsers(options.source);
  const entry = await acquire(options.source, options.domains, options.cookies);
  entry.leased = true;
  let closed: Promise<void> | undefined;
  const close = () =>
    (closed ??= (async () => {
      options.signal?.removeEventListener('abort', close);
      entry.leased = false;
      if (entry.verified) rest(entry);
      else await entry.close();
    })());
  options.signal?.addEventListener('abort', close, { once: true });
  if (options.signal?.aborted) {
    await close();
    throw toAbortError(options.signal);
  }
  return {
    context: entry.context,
    page: entry.page,
    activePage: entry.page,
    resetError() {},
    async verified() {
      entry.verified = true;
      entry.cookies = '';
      store.set(entry.source, true);
    },
    close,
  };
}

/** 该站点已由用户在普通浏览器中验证，后续页面需要留在同一浏览器身份下读取。 */
export function displayVerified(source: string) {
  return displayAvailable() && store.has(source) && !entries.get(source)?.leased;
}

export async function readDisplayDocument(input: {
  source: string;
  manifest: PluginManifest;
  request: NetworkRequest;
  cookies: BrowserCookie[];
  origin: URL;
  target: URL;
  documentRequest: boolean;
  signal: AbortSignal;
}): Promise<NetworkResponse & { cookies: BrowserCookie[] }> {
  const { source, manifest, request, target, origin, signal } = input;
  const entry = await acquire(source, manifest.domains, input.cookies);
  entry.busy = true;
  const cancel = () => void entry.close();
  signal.addEventListener('abort', cancel, { once: true });
  try {
    signal.throwIfAborted();
    const { page, context } = entry;
    const cookies = cookieKey(input.cookies);
    if (entry.cookies && entry.cookies !== cookies) {
      await context.clearCookies();
      if (input.cookies.length) await context.addCookies(input.cookies);
    }
    const open = async (url: string, referer?: string) => {
      const response = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000, ...(referer ? { referer } : {}) });
      if (!response) throw failure('NETWORK');
      const headers = await response.allHeaders();
      const current = await page.evaluate(() => ({ url: location.href, type: document.contentType, body: document.documentElement.outerHTML }));
      const body = current.type === 'text/html' ? Buffer.from(current.body) : await response.body();
      if (body.length > 32 * 1024 * 1024) throw failure('PARSE');
      const code = responseChallenge({ status: response.status(), headers, body: body.toString('utf8') });
      if (code) throw challengeFailure(code, 'display-document');
      delete headers['content-length'];
      delete headers['content-encoding'];
      return { status: response.status(), headers, body: body.toString('base64'), url: current.url };
    };
    let result: NetworkResponse;
    if (input.documentRequest) {
      const referer = Object.entries(request.headers ?? {}).find(([name]) => name.toLowerCase() === 'referer')?.[1];
      result = await open(target.href, referer);
    } else {
      if (new URL(page.url()).origin !== origin.origin) await open(origin.href);
      result = await page.evaluate(
        async (data) => {
          const response = await fetch(data.url, {
            method: data.method, headers: data.headers, body: data.body, credentials: 'include', redirect: 'follow',
          });
          const bytes = new Uint8Array(await response.arrayBuffer());
          if (bytes.length > 32 * 1024 * 1024) throw Error('response exceeds limit');
          let body = '';
          for (let i = 0; i < bytes.length; i += 16384) body += String.fromCharCode(...bytes.subarray(i, i + 16384));
          return { status: response.status, headers: Object.fromEntries(response.headers.entries()), body: btoa(body), url: response.url };
        },
        { url: target.href, method: request.method ?? 'GET', headers: request.headers, body: request.body },
      );
      const code = responseChallenge({ ...result, body: Buffer.from(result.body, 'base64').toString('utf8') });
      if (code) throw challengeFailure(code, 'display-response');
    }
    await validateNetworkUrl(result.url, manifest.domains);
    const current = (await context.cookies()).filter((cookie) =>
      hostAllowed(cookie.domain.replace(/^\./, ''), manifest.domains),
    );
    entry.cookies = cookieKey(current);
    entry.verified = true;
    return {
      ...result,
      body: request.responseType === 'base64' ? result.body : Buffer.from(result.body, 'base64').toString('utf8'),
      cookies: current,
    };
  } catch (error) {
    if (signal.aborted) throw toAbortError(signal);
    // 站点重新要求验证时，回到提示用户验证的流程。
    if (error && typeof error === 'object' && 'code' in error && ['CLOUDFLARE', 'BLOCKED', 'VERIFICATION_REQUIRED'].includes(String(error.code))) {
      store.set(source, false);
      await entry.close();
    }
    throw error;
  } finally {
    signal.removeEventListener('abort', cancel);
    entry.busy = false;
    if (entries.get(source) === entry) rest(entry);
  }
}

export async function closeDisplayBrowsers(source?: string) {
  await locked(async () => {
    await Promise.all([...entries.values()].filter((entry) => source === undefined || entry.source === source).map((entry) => {
      clearTimeout(entry.idle);
      return entry.close();
    }));
  });
  if (source === undefined && display?.process) {
    display.process.kill();
    display = undefined;
  }
}
