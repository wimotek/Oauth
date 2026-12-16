import React, { useCallback, useEffect, useState } from 'react';
import {
  Server,
  PlugZap,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertCircle,
  Loader2,
  Trash2,
  ShieldCheck,
} from 'lucide-react';
import type { Locale, RedisConfigDTO, SystemConfig } from '../types';
import { DEFAULT_REDIS_CONFIG_DTO, validateRedisConfigInput } from '../lib/redisConfig';
import { toast } from '../lib/toast';

interface RedisConfigSectionProps {
  id?: string;
  locale: Locale;
  sessionToken: string;
  onRedisUpdated?: (payload: {
    config: SystemConfig;
    cacheStats: { mode: string; redisKeys: number; sqlFallbackKeys: number };
  }) => void;
}

export function RedisConfigSection({
  id = 'redis-config',
  locale,
  sessionToken,
  onRedisUpdated,
}: RedisConfigSectionProps) {
  const isZh = locale === 'zh-CN' || locale === 'zh-TW';

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);

  const [serverState, setServerState] = useState<RedisConfigDTO>(DEFAULT_REDIS_CONFIG_DTO);
  const [enabled, setEnabled] = useState(true);
  const [addr, setAddr] = useState('127.0.0.1:6379');
  const [db, setDb] = useState('0');
  const [tlsEnabled, setTlsEnabled] = useState(false);
  const [password, setPassword] = useState('');
  const [clearPassword, setClearPassword] = useState(false);
  const [showPassword, setShowPassword] = useState(false);

  const [formError, setFormError] = useState<string | null>(null);
  const [testFeedback, setTestFeedback] = useState<{ ok: boolean; text: string } | null>(null);

  const buildHeaders = useCallback(
    (extra: Record<string, string> = {}): Record<string, string> => {
      const h: Record<string, string> = { 'X-Requested-With': 'XMLHttpRequest', ...extra };
      if (sessionToken && sessionToken !== 'cookie_session') {
        h.Authorization = `Bearer ${sessionToken}`;
      }
      return h;
    },
    [sessionToken]
  );

  const hydrateFromDTO = useCallback((dto: RedisConfigDTO) => {
    setServerState(dto);
    setEnabled(dto.enabled);
    setAddr(dto.addr || '127.0.0.1:6379');
    setDb(String(dto.db ?? 0));
    setTlsEnabled(Boolean(dto.tlsEnabled));
    setPassword('');
    setClearPassword(false);
  }, []);

  const fetchRedisConfig = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/system/redis', {
        credentials: 'include',
        headers: buildHeaders(),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        toast.error(data.message || (isZh ? '加载 Redis 配置失败' : 'Failed to load Redis settings'));
        return;
      }
      if (data.redis) {
        hydrateFromDTO(data.redis as RedisConfigDTO);
      }
    } catch {
      toast.error(isZh ? '无法连接后端加载 Redis 配置' : 'Network error loading Redis settings');
    } finally {
      setLoading(false);
    }
  }, [buildHeaders, hydrateFromDTO, isZh]);

  useEffect(() => {
    void fetchRedisConfig();
  }, [fetchRedisConfig]);

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setFormError(null);
    setTestFeedback(null);

    const validated = validateRedisConfigInput({
      enabled,
      addr,
      password,
      clearPassword,
      db: Number(db),
      tlsEnabled,
    });
    if (!validated.ok) {
      setFormError(validated.message);
      return;
    }

    setSaving(true);
    try {
      const res = await fetch('/api/system/redis', {
        method: 'PUT',
        credentials: 'include',
        headers: buildHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          enabled: validated.value.enabled,
          addr: validated.value.addr,
          password: validated.value.password || '',
          clearPassword: validated.value.clearPassword,
          db: validated.value.db,
          tlsEnabled: validated.value.tlsEnabled,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const msg = data.message || (isZh ? '保存 Redis 配置失败' : 'Failed to save Redis settings');
        setFormError(msg);
        toast.error(msg);
        return;
      }
      if (data.redis) {
        hydrateFromDTO(data.redis as RedisConfigDTO);
      }
      if (data.config && data.cacheStats && onRedisUpdated) {
        onRedisUpdated({ config: data.config as SystemConfig, cacheStats: data.cacheStats });
      }
      toast.success(
        isZh
          ? 'Redis 缓存配置已加密保存并实时热重载。'
          : 'Redis cache settings encrypted, saved, and hot-reloaded live.'
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : isZh ? '保存 Redis 配置失败' : 'Failed to save Redis settings';
      setFormError(msg);
      toast.error(msg);
    } finally {
      setSaving(false);
    }
  }

  async function handleTestConnection() {
    setFormError(null);
    setTestFeedback(null);

    const validated = validateRedisConfigInput({
      enabled: true,
      addr,
      password,
      clearPassword,
      db: Number(db),
      tlsEnabled,
    });
    if (!validated.ok) {
      setTestFeedback({ ok: false, text: validated.message });
      return;
    }

    setTesting(true);
    try {
      const res = await fetch('/api/system/redis/test', {
        method: 'POST',
        credentials: 'include',
        headers: buildHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          addr: validated.value.addr,
          password: validated.value.password || '',
          clearPassword: validated.value.clearPassword,
          db: validated.value.db,
          tlsEnabled: validated.value.tlsEnabled,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        const msg =
          data.message ||
          (isZh ? 'Redis 连接测试失败，请检查地址、密码与网络策略。' : 'Redis connection test failed.');
        setTestFeedback({ ok: false, text: msg });
        toast.error(msg);
        return;
      }
      const okMsg =
        data.message ||
        (isZh
          ? `Redis 连接正常（${validated.value.addr}，DB ${validated.value.db}）。`
          : `Redis PING succeeded (${validated.value.addr}, DB ${validated.value.db}).`);
      setTestFeedback({ ok: true, text: okMsg });
      toast.success(okMsg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : isZh ? 'Redis 测试请求失败' : 'Redis test request failed';
      setTestFeedback({ ok: false, text: msg });
      toast.error(msg);
    } finally {
      setTesting(false);
    }
  }

  const isRedisActive = serverState.activeMode === 'redis';
  const statusLabel = !serverState.enabled
    ? isZh
      ? '已停用 · SQL 降级缓存'
      : 'Disabled · SQL Fallback'
    : isRedisActive
      ? isZh
        ? '已连接 · Redis 主缓存'
        : 'Connected · Redis Primary'
      : isZh
        ? '降级中 · SQL sys_caches'
        : 'Degraded · SQL sys_caches';

  return (
    <section
      id={id}
      className="scroll-mt-24 bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl divide-y divide-slate-100 dark:divide-slate-800 overflow-hidden"
    >
      {/* Header */}
      <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <Server className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              {isZh ? 'Redis 缓存服务器设置' : 'Redis Cache Server Settings'}
            </h2>
            <span className="text-xs text-slate-400" aria-hidden="true">·</span>
            <span
              className={`inline-flex items-center gap-1 text-xs font-medium ${
                serverState.enabled && isRedisActive
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {serverState.enabled && isRedisActive ? (
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
              )}
              <span>{loading ? (isZh ? '加载中...' : 'Loading...') : statusLabel}</span>
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            {isZh
              ? '管理 OAuth 授权码、PKCE 状态、风控限流计数器与邮件验证码的 Redis 缓存连接。密码使用 AES-256-GCM 加密持久化，保存后即时热切换；停用或断连时自动平滑降级至 SQL sys_caches。'
              : 'Configure Redis for OAuth authorization codes, PKCE state, rate-limit counters, and verification codes. Passwords are encrypted at rest with AES-256-GCM and hot-reloaded live with automatic SQL sys_caches fallback.'}
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <span className="text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap">
            {isZh ? '启用 Redis 缓存' : 'Enable Redis'}
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-label={isZh ? '启用 Redis 缓存' : 'Enable Redis cache'}
            disabled={loading}
            onClick={() => setEnabled((prev) => !prev)}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
              enabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                enabled ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
        </div>
      </div>

      {/* Form Body */}
      <form onSubmit={handleSave} className="p-6 space-y-5">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
          <div className="md:col-span-6">
            <label htmlFor="redis-addr" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {isZh ? 'Redis 服务器地址 (host:port)' : 'Redis Server Address (host:port)'}
            </label>
            <input
              id="redis-addr"
              type="text"
              autoComplete="off"
              placeholder="127.0.0.1:6379"
              value={addr}
              onChange={(e) => setAddr(e.target.value)}
              className="w-full min-h-[38px] px-3 py-1.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
          </div>

          <div className="md:col-span-2">
            <label htmlFor="redis-db" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {isZh ? '数据库索引 (DB)' : 'DB Index (0–15)'}
            </label>
            <input
              id="redis-db"
              type="number"
              min={0}
              max={15}
              step={1}
              value={db}
              onChange={(e) => setDb(e.target.value)}
              className="w-full min-h-[38px] px-3 py-1.5 text-sm font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
          </div>

          <div className="md:col-span-4">
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <label htmlFor="redis-pass" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                {isZh ? '访问密码 (AUTH，可选)' : 'Password (AUTH, optional)'}
              </label>
              {serverState.hasPassword && !clearPassword && (
                <button
                  type="button"
                  onClick={() => {
                    setClearPassword(true);
                    setPassword('');
                  }}
                  className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
                >
                  <Trash2 className="w-3 h-3" />
                  <span>{isZh ? '清除密码' : 'Clear saved'}</span>
                </button>
              )}
              {clearPassword && (
                <button
                  type="button"
                  onClick={() => setClearPassword(false)}
                  className="text-xs text-indigo-600 dark:text-indigo-400 hover:underline"
                >
                  {isZh ? '撤销清除' : 'Undo clear'}
                </button>
              )}
            </div>
            <div className="relative">
              <input
                id="redis-pass"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                placeholder={
                  clearPassword
                    ? isZh
                      ? '保存后将清空已存密码'
                      : 'Saved password will be cleared'
                    : serverState.hasPassword
                      ? isZh
                        ? '已加密存储（留空保持不变）'
                        : 'Encrypted & saved (leave blank to keep)'
                      : isZh
                        ? '无密码可留空'
                        : 'Optional Redis password'
                }
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (e.target.value) setClearPassword(false);
                }}
                className="w-full min-h-[38px] pl-3 pr-10 py-1.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? (isZh ? '隐藏密码' : 'Hide password') : (isZh ? '显示密码' : 'Show password')}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>
        </div>

        {/* TLS Toggle Row */}
        <div className="flex items-center justify-between gap-4 py-3 px-4 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-slate-800">
          <div className="flex items-start gap-2.5 min-w-0">
            <ShieldCheck className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0 mt-0.5" />
            <div className="min-w-0">
              <div className="text-xs font-medium text-slate-900 dark:text-white">
                {isZh ? '启用 TLS 加密传输 (rediss / TLS 1.2+)' : 'Enable TLS Encryption (rediss / TLS 1.2+)'}
              </div>
              <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                {isZh
                  ? '适用于云托管 Redis（如 Upstash、AWS ElastiCache、阿里云 Redis TLS 端口）。本地 Docker 内网可保持关闭。'
                  : 'Enable for managed cloud Redis instances requiring TLS 1.2+. Keep off for plain internal Docker networks.'}
              </p>
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={tlsEnabled}
            aria-label={isZh ? '启用 Redis TLS' : 'Enable Redis TLS'}
            onClick={() => setTlsEnabled((prev) => !prev)}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
              tlsEnabled ? 'bg-indigo-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                tlsEnabled ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
        </div>

        {formError && (
          <div className="flex items-start gap-2 text-xs text-rose-600 dark:text-rose-400">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{formError}</span>
          </div>
        )}

        {testFeedback && (
          <div
            className={`flex items-start gap-2 text-xs ${
              testFeedback.ok
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-rose-600 dark:text-rose-400'
            }`}
          >
            {testFeedback.ok ? (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            ) : (
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <span>{testFeedback.text}</span>
          </div>
        )}

        {/* Action Strip */}
        <div className="pt-4 border-t border-slate-100 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            disabled={testing || loading}
            onClick={() => void handleTestConnection()}
            className="min-h-[38px] px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-medium text-slate-700 dark:text-slate-200 flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
          >
            {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <PlugZap className="w-3.5 h-3.5" />}
            <span>{testing ? (isZh ? '测试中...' : 'Testing...') : (isZh ? '测试 Redis 连接' : 'Test Redis Connection')}</span>
          </button>

          <button
            type="submit"
            disabled={saving || loading}
            className="min-h-[38px] px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-medium whitespace-nowrap shrink-0 transition-colors"
          >
            {saving ? (isZh ? '保存中...' : 'Saving...') : (isZh ? '保存并实时生效' : 'Save & Apply Live')}
          </button>
        </div>
      </form>
    </section>
  );
}
