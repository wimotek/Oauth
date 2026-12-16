import type { RedisConfigDTO } from '../types';

export const DEFAULT_REDIS_CONFIG_DTO: RedisConfigDTO = {
  enabled: false,
  addr: '127.0.0.1:6379',
  db: 0,
  tlsEnabled: false,
  hasPassword: false,
  passwordMasked: '',
  simulatedDown: false,
  activeMode: 'sql_fallback',
  source: 'config',
  updatedAt: '',
};

const SAFE_REDIS_HOST_RE = /^[a-zA-Z0-9.-]+$/;

export function validateRedisAddr(raw: unknown): { valid: boolean; addr: string; host: string; port: number; reason?: string } {
  const addr = String(raw ?? '').trim();
  if (!addr) {
    return { valid: false, addr: '', host: '', port: 0, reason: 'Redis server address (host:port) is required.' };
  }
  if (addr.length > 260) {
    return { valid: false, addr: '', host: '', port: 0, reason: 'Redis address is too long.' };
  }
  if (/[\r\n\0\s/\\@]/.test(addr) || addr.includes('://')) {
    return {
      valid: false,
      addr: '',
      host: '',
      port: 0,
      reason: 'Provide bare host:port (e.g. 127.0.0.1:6379 or redis.internal:6379) without redis:// scheme.',
    };
  }
  const lastColon = addr.lastIndexOf(':');
  if (lastColon <= 0 || lastColon === addr.length - 1) {
    return { valid: false, addr: '', host: '', port: 0, reason: 'Redis address must include host and port (e.g. 127.0.0.1:6379).' };
  }
  const host = addr.slice(0, lastColon).toLowerCase();
  const portStr = addr.slice(lastColon + 1);
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { valid: false, addr: '', host: '', port: 0, reason: 'Redis port must be an integer between 1 and 65535.' };
  }
  if (!SAFE_REDIS_HOST_RE.test(host)) {
    return { valid: false, addr: '', host: '', port: 0, reason: 'Redis host contains invalid characters.' };
  }
  if (
    host === '169.254.169.254' ||
    host.startsWith('169.254.') ||
    host === 'metadata.google.internal' ||
    host === 'metadata.goog'
  ) {
    return { valid: false, addr: '', host: '', port: 0, reason: 'Cloud metadata addresses are blocked for security.' };
  }
  return { valid: true, addr: `${host}:${port}`, host, port };
}

export function sanitizeRedisDb(raw: unknown): number {
  const num = typeof raw === 'number' ? raw : Number(String(raw ?? '').trim());
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < 0 || num > 15) {
    return 0;
  }
  return num;
}

export interface RedisUpdateInput {
  enabled?: unknown;
  addr?: unknown;
  password?: unknown;
  clearPassword?: unknown;
  db?: unknown;
  tlsEnabled?: unknown;
}

export interface NormalizedRedisInput {
  enabled: boolean;
  addr: string;
  password?: string;
  clearPassword: boolean;
  db: number;
  tlsEnabled: boolean;
}

export function validateRedisConfigInput(
  input: RedisUpdateInput
): { ok: true; value: NormalizedRedisInput } | { ok: false; error: string; message: string } {
  const enabled = Boolean(input.enabled);
  const rawAddr = String(input.addr ?? '').trim();
  const rawDb = input.db;
  const parsedDb = typeof rawDb === 'number' ? rawDb : Number(String(rawDb ?? '').trim());

  if (rawDb !== undefined && rawDb !== '' && rawDb !== null) {
    if (!Number.isInteger(parsedDb) || parsedDb < 0 || parsedDb > 15) {
      return { ok: false, error: 'invalid_redis_db', message: 'Redis DB index must be an integer between 0 and 15.' };
    }
  }
  const db = sanitizeRedisDb(rawDb);

  let addr = '';
  if (rawAddr !== '' || enabled) {
    const check = validateRedisAddr(rawAddr);
    if (!check.valid) {
      return { ok: false, error: 'invalid_redis_addr', message: check.reason || 'Invalid Redis address.' };
    }
    addr = check.addr;
  }

  const clearPassword = Boolean(input.clearPassword);
  const password =
    typeof input.password === 'string' && input.password.length > 0 ? input.password.slice(0, 512) : undefined;

  return {
    ok: true,
    value: {
      enabled,
      addr,
      password,
      clearPassword,
      db,
      tlsEnabled: Boolean(input.tlsEnabled),
    },
  };
}

export function maskRedisPassword(hasPassword: boolean): string {
  return hasPassword ? '••••••••••••' : '';
}
