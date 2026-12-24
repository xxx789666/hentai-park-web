import { createHash, createHmac, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { isIPv4, isIPv6 } from 'node:net';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

type Session = {
  /** 会话 Cookie 的摘要。Cookie 原值只交给浏览器，不留在服务端。 */
  id: string;
  publicId: string;
  csrf: string;
  expiresAt: number;
  activeAt: number;
  locked: boolean;
  tabs: Map<string, { visible: boolean; at: number }>;
  hiddenAt?: number;
  /** 重启前建立，本次启动后还没用过。 */
  restored?: boolean;
  /** 连续输错 PIN 或凭据的次数，与可以再试的时间。 */
  failures: number;
  retryAt: number;
};

const shortLife = 12 * 60 * 60 * 1000;
const longLife = 30 * 24 * 60 * 60 * 1000;

export interface SecuritySettingsSnapshot {
  appLockEnabled: boolean;
  appLockTimeoutMs: number;
  appLockPinHash?: string;
}

export interface SessionOptions {
  sessionMode?: 'local' | 'server';
  authToken?: string;
  allowedOrigin?: string;
  /** 登录记录的位置，须在数据卷之外。只有 HTTPS 的 Server 实例使用。 */
  sessionFile?: string;
  securitySettings?: () => SecuritySettingsSnapshot;
  saveAppLockPinHash?: (hash: string | null) => void;
}

export class SessionConfigError extends Error {
  readonly code: 'INVALID_SESSION_MODE' | 'INVALID_HOST' | 'INVALID_AUTH_TOKEN' | 'INVALID_ALLOWED_ORIGIN';

  constructor(code: SessionConfigError['code']) {
    super(code);
    this.code = code;
  }
}

function privateAddress(address: string) {
  // A dual-stack listener may report IPv4 peers as IPv4-mapped IPv6.
  const hostname = address.replace(/^::ffff:/, '');
  if (isIPv6(hostname)) return hostname === '::1' || /^f[cd][0-9a-f]{2}:/.test(hostname);
  if (!isIPv4(hostname)) return false;
  const [a, b] = hostname.split('.').map(Number);
  return (
    a === 127 ||
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function privateHost(hostname: string) {
  if (hostname === 'localhost') return true;
  if (hostname.startsWith('[')) {
    const ip = hostname.slice(1, -1);
    return !ip.startsWith('::ffff:') && privateAddress(ip);
  }
  return privateAddress(hostname);
}

// Use the configured browser origin, never forwarding headers or the container's listen address.
export function serverOrigin(value?: string): URL {
  // Check the raw authority too: URL normalizes dot segments and abbreviated IPv4 addresses.
  const authority = value?.match(/^https?:\/\/(\[[a-f\d:.]+\]|[^:/?#@\\\s%,*]+)(?::\d+)?\/?$/i);
  const url = URL.parse(value ?? '');
  if (
    !authority ||
    !url ||
    url.port === '0' ||
    (isIPv4(url.hostname) && authority[1] !== url.hostname) ||
    (url.protocol === 'http:' && !privateHost(url.hostname))
  ) {
    throw new SessionConfigError('INVALID_ALLOWED_ORIGIN');
  }
  return url;
}

export function validateCredential(token?: string) {
  if (
    !token ||
    token.trim().length < 16 ||
    token.length > 4096 ||
    /[\r\n]/.test(token) ||
    token === 'replace-with-at-least-32-random-characters' ||
    token === 'replace-with-your-own-long-random-credential'
  ) {
    throw new SessionConfigError('INVALID_AUTH_TOKEN');
  }
}

const failure = (statusCode: number, code: string) =>
  Object.assign(new Error(code), { statusCode, code, causeCategory: 'validation', publicError: true });

function cookies(request: FastifyRequest) {
  return Object.fromEntries(
    String(request.headers.cookie ?? '')
      .split(';')
      .map((part) => {
        const at = part.indexOf('=');
        if (at < 0) return ['', ''];
        return [part.slice(0, at).trim(), part.slice(at + 1)];
      })
      .filter(([k]) => Boolean(k)),
  );
}

export function hashAppLockPin(pin: string): string {
  const salt = randomBytes(16).toString('base64url');
  const derived = scryptSync(pin, salt, 32).toString('base64url');
  return `scrypt$${salt}$${derived}`;
}

export function verifyAppLockPin(pin: string, stored?: string): boolean {
  if (!stored || !pin || pin.length > 256) return false;
  if (stored.startsWith('scrypt$')) {
    const [, salt, expected] = stored.split('$');
    if (!salt || !expected) return false;
    const actual = scryptSync(pin, salt, 32);
    const expBuf = Buffer.from(expected, 'base64url');
    return actual.length === expBuf.length && timingSafeEqual(actual, expBuf);
  }
  const actual = createHash('sha256').update(pin).digest();
  const expBuf = Buffer.from(stored, 'hex');
  return actual.length === expBuf.length && timingSafeEqual(actual, expBuf);
}

export function installSessions(
  app: FastifyInstance,
  options: SessionOptions,
  revoked: (id: string) => void,
) {
  const mode = options.sessionMode ?? (process.env.WEB_SESSION_MODE === 'server' ? 'server' : 'local');
  const sessions = new Map<string, Session>();
  const attached = new WeakMap<FastifyRequest, Session>();
  const credential = options.authToken ?? process.env.AUTH_TOKEN;
  const configured = options.allowedOrigin ?? process.env.WEB_ALLOWED_ORIGIN;
  const external = mode === 'server' && configured ? serverOrigin(configured) : undefined;
  const secure = external?.protocol === 'https:' ? '; Secure' : '';
  if (mode === 'server') validateCredential(credential);

  const canLock = (security?: SecuritySettingsSnapshot) =>
    Boolean(
      security?.appLockEnabled &&
        (Boolean(security.appLockPinHash) || mode === 'server' || Boolean(credential)),
    );

  // 明文 HTTP 的 Cookie 可能被同一网络截取，不延长也不保存。
  const file = mode === 'server' && secure ? options.sessionFile : undefined;
  const life = file ? longLife : shortLife;
  // 以实例凭据为密钥：更换凭据后，已保存的登录全部失效。
  const secret = credential || randomBytes(32);
  const digest = (cookie: string) => createHmac('sha256', secret).update('session:' + cookie).digest('base64url');
  // 页面读得到这个值，所以只由随机的 Cookie 推得，不牵涉凭据。
  const csrfOf = (cookie: string) => createHash('sha256').update('csrf:' + cookie).digest('base64url');

  if (file) {
    try {
      const saved: unknown = JSON.parse(readFileSync(file, 'utf8'));
      const now = Date.now();
      for (const row of Array.isArray(saved) ? saved : []) {
        if (typeof row?.id !== 'string' || !(row.expiresAt > now && row.expiresAt <= now + longLife)) continue;
        sessions.set(row.id, {
          tabs: new Map(),
          id: row.id,
          publicId: randomBytes(16).toString('base64url'),
          csrf: '',
          expiresAt: row.expiresAt,
          activeAt: now,
          locked: false,
          restored: true,
          failures: 0,
          retryAt: 0,
        });
      }
    } catch {
      // 没有记录或文件损坏时重新登录即可。
    }
  }
  let unsaved = false;
  const save = () => {
    if (!file) return;
    unsaved = true;
    const rows = [...sessions.values()].map(({ id, expiresAt }) => ({ id, expiresAt }));
    writeFileSync(file + '.tmp', JSON.stringify(rows), { mode: 0o600, flush: true });
    renameSync(file + '.tmp', file);
    unsaved = false;
  };

  // 可见的页面每 15 秒回报一次。断电、强制关闭或断网时收不到隐藏通知，超过一分钟没有回报就从最后一次算起。
  const lockIfAway = (value: Session, security?: SecuritySettingsSnapshot) => {
    const now = Date.now();
    const away = value.hiddenAt ?? (now - value.activeAt > 60_000 ? value.activeAt : undefined);
    if (canLock(security) && away !== undefined && now - away >= (security?.appLockTimeoutMs ?? 0)) value.locked = true;
  };

  const create = (reply: FastifyReply, startLocked = false) => {
    const cookie = randomBytes(32).toString('base64url');
    const value: Session = {
      tabs: new Map(),
      id: digest(cookie),
      publicId: randomBytes(16).toString('base64url'),
      csrf: csrfOf(cookie),
      expiresAt: Date.now() + life,
      activeAt: Date.now(),
      locked: startLocked,
      failures: 0,
      retryAt: 0,
    };
    sessions.set(value.id, value);
    try {
      save();
    } catch {
      // 存不下来时本次登录照常可用，重启后再登录。
    }
    reply.header('set-cookie', [
      `hp_session=${cookie}; Path=/; HttpOnly; SameSite=Strict${secure}; Max-Age=${life / 1000}`,
      `hp_csrf=${value.csrf}; Path=/; SameSite=Strict${secure}; Max-Age=${life / 1000}`,
    ]);
    return value;
  };

  const drop = (id: string) => {
    sessions.delete(id);
    revoked(id);
  };

  const verifyCredential = (supplied: string, security?: SecuritySettingsSnapshot): boolean => {
    if (!supplied || supplied.length > 4096) return false;
    if (security?.appLockPinHash && verifyAppLockPin(supplied, security.appLockPinHash)) {
      return true;
    }
    return Boolean(
      credential &&
      Buffer.byteLength(supplied) === Buffer.byteLength(credential) &&
      timingSafeEqual(Buffer.from(supplied), Buffer.from(credential)),
    );
  };

  // 连错五次后等 30 秒，之后每错一次加倍，最长 15 分钟。
  const attempt = (current: Session | undefined, supplied: string, security?: SecuritySettingsSnapshot) => {
    if (current && current.retryAt > Date.now()) throw failure(429, 'RATE_LIMITED');
    if (verifyCredential(supplied, security)) {
      if (current) current.failures = 0;
      return;
    }
    if (current && ++current.failures >= 5) {
      current.retryAt = Date.now() + Math.min(30_000 * 2 ** (current.failures - 5), 15 * 60_000);
    }
    throw failure(401, 'AUTH');
  };

  app.addHook('onRequest', async (request, reply) => {
    const path = request.url.split('?')[0]!;
    let expected = external?.origin ?? configured;
    if (mode === 'server' && external?.protocol !== 'https:' && path !== '/health') {
      // Direct HTTP only. Never infer a public origin from Host or forwarding headers.
      const host = request.headers.host;
      const direct = host && URL.parse(`http://${host}`);
      if (
        !direct || direct.host !== host || direct.port === '0' ||
        !privateHost(direct.hostname) || !privateAddress(request.ip) ||
        (external && direct.origin !== external.origin)
      ) {
        throw failure(403, 'ORIGIN_FORBIDDEN');
      }
      expected = direct.origin;
    }
    if (!path.startsWith('/api/v1/')) return;
    if (request.headers['sec-fetch-site'] === 'cross-site') throw failure(403, 'ORIGIN_FORBIDDEN');
    if (mode === 'local') {
      let hostname: string;
      try {
        hostname = new URL(`http://${request.headers.host}`).hostname;
      } catch {
        throw failure(403, 'ORIGIN_FORBIDDEN');
      }
      if (!['localhost', '127.0.0.1', '[::1]'].includes(hostname)) throw failure(403, 'ORIGIN_FORBIDDEN');
    }
    const now = Date.now();
    for (const [id, value] of sessions) if (value.expiresAt <= now) drop(id);
    if (unsaved) {
      try {
        save();
      } catch {
        // 下一个请求再试。
      }
    }
    const cookie = cookies(request);
    let current = cookie.hp_session ? sessions.get(digest(cookie.hp_session)) : undefined;
    const security = options.securitySettings?.();
    if (current?.restored) {
      current.restored = false;
      current.csrf = csrfOf(cookie.hp_session!);
      // 重启期间不知道离开了多久，启用应用锁时先锁上。
      current.locked = canLock(security);
    }

    if (current) lockIfAway(current, security);

    if (!current && mode === 'local') {
      current = create(reply, canLock(security));
    }
    if (current) attached.set(request, current);

    const sessionPublicEndpoints = [
      '/api/v1/session',
      '/api/v1/session/login',
      '/api/v1/session/unlock',
      '/api/v1/session/logout',
      '/api/v1/session/activity',
    ];
    if (!current && !['/api/v1/session', '/api/v1/session/login'].includes(path)) {
      throw failure(401, 'AUTH');
    }
    if (current?.locked && !sessionPublicEndpoints.includes(path)) {
      throw failure(423, 'APP_LOCKED');
    }

    const write = !['GET', 'HEAD', 'OPTIONS'].includes(request.method);
    if (write) {
      const origin = request.headers.origin;
      expected ??= `${request.protocol}://${request.headers.host}`;
      if ((origin !== undefined && origin !== expected) || (mode === 'server' && !origin)) {
        throw failure(403, 'ORIGIN_FORBIDDEN');
      }
      if (mode === 'server' && path !== '/api/v1/session/login') {
        if (!current || request.headers['x-csrf-token'] !== current.csrf || cookie.hp_csrf !== current.csrf) {
          throw failure(403, 'CSRF_INVALID');
        }
      }
    }
    if (current && path === '/api/v1/session/activity') current.activeAt = now;
  });

  const describe = (current?: Session) => {
    const security = options.securitySettings?.();
    return {
      sessionId: current?.publicId ?? '',
      mode,
      authenticated: Boolean(current),
      locked: Boolean(current?.locked),
      hasPin: Boolean(security?.appLockPinHash),
      hasInstanceCredential: Boolean(credential),
      csrfToken: current?.csrf,
    };
  };

  app.post('/api/v1/session/activity', async (request) => {
    const body = request.body as { tabId?: unknown; visible?: unknown } | undefined;
    const current = attached.get(request);
    const security = options.securitySettings?.();
    if (current && body?.tabId !== undefined) {
      if (typeof body.tabId !== 'string' || body.tabId.length > 128 || typeof body.visible !== 'boolean') {
        throw failure(400, 'BAD_REQUEST');
      }
      const now = Date.now();
      current.tabs.set(body.tabId, { visible: body.visible, at: now });
      for (const [id, tab] of current.tabs) if (now - tab.at > 60_000) current.tabs.delete(id);
      if ([...current.tabs.values()].some((tab) => tab.visible)) current.hiddenAt = undefined;
      else current.hiddenAt ??= now;
      if (canLock(security) && current.hiddenAt !== undefined && (security?.appLockTimeoutMs ?? 0) === 0) {
        current.locked = true;
      }
    }
    return { active: true, locked: Boolean(current?.locked), requestId: request.id };
  });

  app.get('/api/v1/session', async (request) => ({ ...describe(attached.get(request)), requestId: request.id }));

  app.post('/api/v1/session/login', async (request, reply) => {
    const body = request.body as { token?: unknown } | undefined;
    const security = options.securitySettings?.();
    if (mode === 'server' || canLock(security)) {
      const supplied = typeof body?.token === 'string' ? body.token : '';
      // A PIN unlocks an existing session, never a new server login.
      attempt(attached.get(request), supplied, mode === 'local' ? security : undefined);
    }
    const previous = attached.get(request);
    if (previous && previous.locked) {
      previous.locked = false;
      previous.hiddenAt = undefined;
      previous.activeAt = Date.now();
      return { ...describe(previous), requestId: request.id };
    }
    if (previous) drop(previous.id);
    const current = create(reply, false);
    return { ...describe(current), requestId: request.id };
  });

  app.post('/api/v1/session/unlock', async (request, reply) => {
    const body = request.body as { token?: unknown; pin?: unknown } | undefined;
    const supplied = typeof body?.pin === 'string' ? body.pin : typeof body?.token === 'string' ? body.token : '';
    const security = options.securitySettings?.();
    attempt(attached.get(request), supplied, security);
    let current = attached.get(request);
    if (!current) {
      current = create(reply, false);
    } else {
      current.locked = false;
      current.hiddenAt = undefined;
      current.activeAt = Date.now();
    }
    return { ...describe(current), requestId: request.id };
  });

  app.post('/api/v1/session/lock', async (request) => {
    const current = attached.get(request);
    const security = options.securitySettings?.();
    if (current && canLock(security)) {
      current.locked = true;
    }
    return { ...describe(current), requestId: request.id };
  });

  app.post('/api/v1/session/app-lock-pin', async (request) => {
    const current = attached.get(request);
    if (!current || current.locked) throw failure(401, 'AUTH');
    const body = request.body as { pin?: unknown; currentPin?: unknown } | undefined;
    const security = options.securitySettings?.();
    if (security?.appLockPinHash) {
      const suppliedCurrent = typeof body?.currentPin === 'string' ? body.currentPin : '';
      attempt(current, suppliedCurrent, security);
    }
    if (body?.pin === null || body?.pin === '') {
      options.saveAppLockPinHash?.(null);
      return { configured: false, requestId: request.id };
    }
    if (typeof body?.pin !== 'string' || body.pin.trim().length < 4 || body.pin.length > 64) {
      throw failure(400, 'BAD_REQUEST');
    }
    options.saveAppLockPinHash?.(hashAppLockPin(body.pin.trim()));
    return { configured: true, requestId: request.id };
  });

  app.post('/api/v1/session/logout', async (request, reply) => {
    const current = attached.get(request);
    if (current) drop(current.id);
    reply.header('set-cookie', [
      `hp_session=; Path=/; HttpOnly; SameSite=Strict${secure}; Max-Age=0`,
      `hp_csrf=; Path=/; SameSite=Strict${secure}; Max-Age=0`,
    ]);
    // 存不下来就报错：之后的请求会补存，在那之前重启会让这次登录恢复。
    if (current) save();
    return { ...describe(), requestId: request.id };
  });

  return {
    id: (request: FastifyRequest) => attached.get(request)?.id ?? '',
    valid: (request: FastifyRequest) => {
      const value = attached.get(request);
      const security = options.securitySettings?.();
      if (!value || !sessions.has(value.id)) return false;
      if (value.expiresAt <= Date.now()) {
        drop(value.id);
        return false;
      }
      lockIfAway(value, security);
      return !value.locked;
    },
    mode,
  };
}
