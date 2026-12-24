import React, { useEffect, useState } from 'react';
import {
  Bot,
  Activity,
  ShieldAlert,
  Info,
  CheckCircle2,
  KeyRound,
  Lock,
  Eye,
  EyeOff,
  Trash2,
  Ban,
  ExternalLink,
} from 'lucide-react';
import type { AuthPolicyConfig, AuthPolicyUpdatePayload, CaptchaProvider, Locale } from '../types';
import { TRANSLATIONS } from '../lib/i18n';
import { toast } from '../lib/toast';
import { SmtpConfigSection } from './SmtpConfigSection';

interface RiskAndMailViewProps {
  locale: Locale;
  policy: AuthPolicyConfig;
  sessionToken: string;
  onSavePolicy: (next: AuthPolicyUpdatePayload) => Promise<void>;
  onSmtpStatusChange?: (configured: boolean) => void;
}

const CAPTCHA_PROVIDER_META: Record<
  Exclude<CaptchaProvider, 'none'>,
  {
    name: string;
    shortName: string;
    vendorNoteZh: string;
    vendorNoteEn: string;
    siteKeyLabelZh: string;
    siteKeyLabelEn: string;
    secretKeyLabelZh: string;
    secretKeyLabelEn: string;
    siteKeyPlaceholder: string;
    secretKeyPlaceholder: string;
    testSiteKey: string;
    testSecretKey: string;
    dashboardUrl: string;
    dashboardLabel: string;
    formatHintZh: string;
    formatHintEn: string;
    accentBorder: string;
    accentBg: string;
    accentText: string;
    dotColor: string;
  }
> = {
  turnstile: {
    name: 'Cloudflare Turnstile',
    shortName: 'Turnstile',
    vendorNoteZh: '由 Cloudflare 提供，共需 2 个参数：前端 Site Key + 后端 Secret Key。',
    vendorNoteEn: 'By Cloudflare. Requires 2 parameters: public Site Key + server-side Secret Key.',
    siteKeyLabelZh: 'Site Key（前端公钥）',
    siteKeyLabelEn: 'Site Key (Public)',
    secretKeyLabelZh: 'Secret Key（后端私钥）',
    secretKeyLabelEn: 'Secret Key (Private)',
    siteKeyPlaceholder: '0x4AAAAAA...',
    secretKeyPlaceholder: '0x4AAAAAA...',
    testSiteKey: '1x00000000000000000000AA',
    testSecretKey: '1x0000000000000000000000000000000AA',
    dashboardUrl: 'https://dash.cloudflare.com/?to=/:account/turnstile',
    dashboardLabel: 'Cloudflare Dashboard',
    formatHintZh: '以 0x4 开头（正式）或 1x/2x/3x（官方测试），需在 Cloudflare 控制台绑定域名获取。',
    formatHintEn: 'Starts with 0x4 (live) or 1x/2x/3x (official test key), issued in Cloudflare Dashboard.',
    accentBorder: 'border-amber-200 dark:border-amber-900/60',
    accentBg: 'bg-amber-50/60 dark:bg-amber-950/20',
    accentText: 'text-amber-800 dark:text-amber-200',
    dotColor: 'bg-amber-500',
  },
  hcaptcha: {
    name: 'hCaptcha',
    shortName: 'hCaptcha',
    vendorNoteZh: '由 Intuition Machines 提供（非 Google 产品），同样需 2 个参数：Site Key + Secret Key。',
    vendorNoteEn: 'By Intuition Machines (not Google). Also requires 2 parameters: Site Key + Secret Key.',
    siteKeyLabelZh: 'Site Key（前端公钥 · UUID）',
    siteKeyLabelEn: 'Site Key (Public · UUID)',
    secretKeyLabelZh: 'Secret Key（后端私钥）',
    secretKeyLabelEn: 'Secret Key (Private)',
    siteKeyPlaceholder: '10000000-ffff-ffff-ffff-000000000001',
    secretKeyPlaceholder: '0x...',
    testSiteKey: '10000000-ffff-ffff-ffff-000000000001',
    testSecretKey: '0x0000000000000000000000000000000000000000',
    dashboardUrl: 'https://dashboard.hcaptcha.com/sites',
    dashboardLabel: 'hCaptcha Dashboard',
    formatHintZh: 'Site Key 为 UUID 格式，Secret Key 通常以 0x 或 ES_ 开头，在 hCaptcha 控制台获取。',
    formatHintEn: 'UUID Site Key and 0x/ES_ Secret Key issued in the hCaptcha dashboard.',
    accentBorder: 'border-cyan-200 dark:border-cyan-900/60',
    accentBg: 'bg-cyan-50/60 dark:bg-cyan-950/20',
    accentText: 'text-cyan-800 dark:text-cyan-200',
    dotColor: 'bg-cyan-500',
  },
};

export function RiskAndMailView({
  locale,
  policy,
  sessionToken,
  onSavePolicy,
  onSmtpStatusChange,
}: RiskAndMailViewProps) {
  const t = TRANSLATIONS[locale];
  const isZh = locale === 'zh-CN' || locale === 'zh-TW';

  const [draft, setDraft] = useState<AuthPolicyConfig>(policy);
  const [secretInput, setSecretInput] = useState('');
  const [clearSecret, setClearSecret] = useState(false);
  const [showSecret, setShowSecret] = useState(false);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setDraft(policy);
  }, [policy]);

  function buildAuthHeaders(extra: Record<string, string> = {}): Record<string, string> {
    const h: Record<string, string> = { 'X-Requested-With': 'XMLHttpRequest', ...extra };
    if (sessionToken && sessionToken !== 'cookie_session') {
      h.Authorization = `Bearer ${sessionToken}`;
    }
    return h;
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const payload: AuthPolicyUpdatePayload = {
        ...policy,
        ipRateLimitPerMin: draft.ipRateLimitPerMin,
        lockoutThreshold: draft.lockoutThreshold,
        captchaProvider: draft.captchaProvider,
        captchaSiteKey: draft.captchaSiteKey.trim(),
      };
      if (clearSecret) {
        payload.clearCaptchaSecret = true;
      } else if (secretInput.trim()) {
        payload.captchaSecretKey = secretInput.trim();
      }
      await onSavePolicy(payload);
      setSecretInput('');
      setClearSecret(false);
      toast.success(
        isZh ? '风控与人机验证配置已加密保存并实时生效。' : 'Risk control and CAPTCHA settings encrypted and saved.'
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : isZh ? '保存风控配置失败' : 'Failed to save risk settings');
    } finally {
      setSaving(false);
    }
  }

  async function handleSimulateBruteForce() {
    try {
      const res = await fetch('/api/security/risk/test-bruteforce', {
        method: 'POST',
        credentials: 'include',
        headers: buildAuthHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ email: 'bruteforce-probe@acme-corp.com' }),
      });
      if (!res.ok) {
        toast.error(isZh ? '模拟风控探测失败。' : 'Risk control probe failed.');
        return;
      }
      const probe = (await res.json()) as {
        attempts: number;
        backoffSec: number;
        locked: boolean;
        cacheBackend: string;
      };
      const summary = `Attempts: ${probe.attempts} · Backoff: ${probe.backoffSec}s · ${probe.locked ? 'LOCKED' : 'Open'} (${probe.cacheBackend})`;
      if (probe.locked) {
        toast.warning(summary);
      } else {
        toast.info(summary);
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Risk control probe failed.');
    }
  }

  const activeMeta =
    draft.captchaProvider !== 'none' ? CAPTCHA_PROVIDER_META[draft.captchaProvider] : null;
  const trimmedKey = draft.captchaSiteKey.trim();
  const isOfficialTestKey = Boolean(activeMeta && trimmedKey === activeMeta.testSiteKey);
  const isKeyFormatValid =
    draft.captchaProvider === 'turnstile'
      ? /^([0-3]x)[A-Za-z0-9_-]{10,}$/.test(trimmedKey)
      : draft.captchaProvider === 'hcaptcha'
        ? /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(trimmedKey)
        : true;
  const hasEffectiveSecret =
    (!clearSecret && Boolean(policy.hasCaptchaSecret)) || Boolean(secretInput.trim());

  function handleSelectProvider(provider: CaptchaProvider) {
    setDraft((prev) => {
      if (prev.captchaProvider === provider) return prev;
      return {
        ...prev,
        captchaProvider: provider,
      };
    });
  }

  function handleFillTestKeyPair() {
    if (!activeMeta) return;
    setDraft((p) => ({ ...p, captchaSiteKey: activeMeta.testSiteKey }));
    setSecretInput(activeMeta.testSecretKey);
    setClearSecret(false);
  }

  return (
    <div className="space-y-8">
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          {t.riskMailTitle}
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 i18n-safe">
          {t.riskMailSubtitle}
        </p>
      </div>

      {/* Invisible Risk Control & Bot Protection Slot */}
      <form onSubmit={handleSave}>
        <section className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Bot className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                {isZh ? '隐形风控与人机验证 (Bot Protection)' : 'Invisible Risk Control & Bot Protection Slot'}
              </h2>
            </div>
            <span className="text-xs text-slate-500">
              {isZh ? 'IP 限流 · 指数退避锁定 · CAPTCHA 插槽' : 'Rate limit · Exponential backoff · CAPTCHA slot'}
            </span>
          </div>

          {/* Numeric Risk Parameters */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div>
              <label htmlFor="policy-rl" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                {isZh ? 'IP 频率限制 (req/min)' : 'IP Rate Limit (req/min)'}
              </label>
              <input
                id="policy-rl"
                type="number"
                min={5}
                max={1000}
                value={draft.ipRateLimitPerMin}
                onChange={(e) => setDraft((p) => ({ ...p, ipRateLimitPerMin: Number(e.target.value) }))}
                className="ergo-input min-h-[38px] px-3 py-1.5 text-sm font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
              />
            </div>

            <div>
              <label htmlFor="policy-lock" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                {isZh ? '连续失败锁定阈值 (次)' : 'Backoff Lockout Threshold'}
              </label>
              <input
                id="policy-lock"
                type="number"
                min={2}
                max={10}
                value={draft.lockoutThreshold}
                onChange={(e) => setDraft((p) => ({ ...p, lockoutThreshold: Number(e.target.value) }))}
                className="ergo-input min-h-[38px] px-3 py-1.5 text-sm font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
              />
            </div>
          </div>

          {/* Human Verification Provider Selector */}
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                {isZh ? '人机验证服务商 (Human Verification Slot)' : 'Human Verification Slot'}
              </span>
              <span className="text-[11px] font-mono text-slate-500">
                {draft.captchaProvider === 'none'
                  ? isZh ? '当前：已禁用' : 'Active: Disabled'
                  : `${isZh ? '当前：' : 'Active: '}${activeMeta?.name}`}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3" role="radiogroup" aria-label={isZh ? '人机验证服务商' : 'Human Verification Provider'}>
              {(
                [
                  {
                    id: 'turnstile' as const,
                    title: 'Cloudflare Turnstile',
                    descZh: 'Cloudflare 出品 · Site Key + Secret Key',
                    descEn: 'By Cloudflare · Site + Secret Key',
                    dot: 'bg-amber-500',
                  },
                  {
                    id: 'hcaptcha' as const,
                    title: 'hCaptcha',
                    descZh: 'Intuition Machines · 非 Google · 双参数',
                    descEn: 'By Intuition Machines (not Google) · 2 keys',
                    dot: 'bg-cyan-500',
                  },
                  {
                    id: 'none' as const,
                    title: isZh ? '禁用验证 (Disabled)' : 'Disabled',
                    descZh: '仅保留 IP 限流与失败退避',
                    descEn: 'Rate limiting & backoff only',
                    dot: 'bg-slate-400',
                  },
                ]
              ).map((option) => {
                const selected = draft.captchaProvider === option.id;
                return (
                  <button
                    key={option.id}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    onClick={() => handleSelectProvider(option.id)}
                    className={`p-3.5 rounded-xl border text-left transition-all ${
                      selected
                        ? 'border-indigo-600 bg-indigo-50/70 dark:border-indigo-500 dark:bg-indigo-950/35 ring-1 ring-indigo-600/20'
                        : 'border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700 bg-white dark:bg-slate-900/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="flex items-center gap-2 text-xs font-semibold text-slate-900 dark:text-white">
                        <span className={`w-2 h-2 rounded-full shrink-0 ${option.dot}`} />
                        <span>{option.title}</span>
                      </span>
                      {selected && <CheckCircle2 className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400 shrink-0" />}
                    </div>
                    <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                      {isZh ? option.descZh : option.descEn}
                    </p>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Dynamic Provider-Specific Configuration Panel */}
          {activeMeta ? (
            <div className={`rounded-xl border p-4 sm:p-5 space-y-4 transition-colors ${activeMeta.accentBorder} ${activeMeta.accentBg}`}>
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2">
                    <span className={`w-2.5 h-2.5 rounded-full ${activeMeta.dotColor}`} />
                    <h3 className={`text-xs font-semibold ${activeMeta.accentText}`}>
                      {isZh ? `${activeMeta.name} 接入配置` : `${activeMeta.name} Configuration`}
                    </h3>
                  </div>
                  <p className="text-[11px] text-slate-600 dark:text-slate-400">
                    {isZh ? activeMeta.vendorNoteZh : activeMeta.vendorNoteEn}
                  </p>
                </div>

                <div className="flex items-center gap-3 shrink-0 flex-wrap">
                  <button
                    type="button"
                    onClick={handleFillTestKeyPair}
                    className="text-[11px] font-medium text-indigo-600 dark:text-indigo-400 hover:underline whitespace-nowrap"
                  >
                    {isZh ? '填入官方测试 Key 组合（仅调试）' : 'Use Official Test Key Pair (Dev)'}
                  </button>
                  <a
                    href={activeMeta.dashboardUrl}
                    target="_blank"
                    rel="noreferrer"
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-700 dark:text-slate-300 hover:text-indigo-600 dark:hover:text-indigo-400 hover:underline whitespace-nowrap"
                  >
                    <span>{activeMeta.dashboardLabel}</span>
                    <ExternalLink className="w-3 h-3" />
                  </a>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                {/* Site Key (Public) */}
                <div className="space-y-1.5">
                  <label
                    htmlFor="policy-sitekey"
                    className="text-xs font-medium text-slate-800 dark:text-slate-200 flex items-center gap-1.5"
                  >
                    <KeyRound className="w-3.5 h-3.5 text-slate-500" />
                    <span>{isZh ? activeMeta.siteKeyLabelZh : activeMeta.siteKeyLabelEn}</span>
                  </label>
                  <input
                    id="policy-sitekey"
                    type="text"
                    placeholder={activeMeta.siteKeyPlaceholder}
                    value={draft.captchaSiteKey}
                    onChange={(e) => setDraft((p) => ({ ...p, captchaSiteKey: e.target.value }))}
                    className="ergo-input min-h-[38px] px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
                  />
                  <div className="flex items-start gap-1.5 text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">
                    {!trimmedKey ? (
                      <>
                        <ShieldAlert className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
                        <span>
                          {isZh
                            ? '请填写控制台签发的 Site Key，或点击右上角填入官方测试 Key 组合。'
                            : 'Enter the Site Key from your dashboard or fill the official test key pair.'}
                        </span>
                      </>
                    ) : isOfficialTestKey ? (
                      <>
                        <Info className="w-3.5 h-3.5 text-indigo-600 dark:text-indigo-400 mt-0.5 shrink-0" />
                        <span>
                          {isZh
                            ? `当前为 ${activeMeta.name} 官方测试 Always-Pass Site Key（上线前请替换）。`
                            : `Official ${activeMeta.name} always-pass test Site Key (replace before production).`}
                        </span>
                      </>
                    ) : !isKeyFormatValid ? (
                      <>
                        <ShieldAlert className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
                        <span>{isZh ? activeMeta.formatHintZh : activeMeta.formatHintEn}</span>
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" />
                        <span>{isZh ? activeMeta.formatHintZh : activeMeta.formatHintEn}</span>
                      </>
                    )}
                  </div>
                </div>

                {/* Secret Key (Private, encrypted server-side) */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="policy-secretkey"
                      className="text-xs font-medium text-slate-800 dark:text-slate-200 flex items-center gap-1.5"
                    >
                      <Lock className="w-3.5 h-3.5 text-slate-500" />
                      <span>{isZh ? activeMeta.secretKeyLabelZh : activeMeta.secretKeyLabelEn}</span>
                    </label>
                    {policy.hasCaptchaSecret && !clearSecret && (
                      <button
                        type="button"
                        onClick={() => {
                          setClearSecret(true);
                          setSecretInput('');
                        }}
                        className="inline-flex items-center gap-1 text-[11px] text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 transition-colors"
                      >
                        <Trash2 className="w-3 h-3" />
                        <span>{isZh ? '清除已存密钥' : 'Clear saved'}</span>
                      </button>
                    )}
                    {clearSecret && (
                      <button
                        type="button"
                        onClick={() => setClearSecret(false)}
                        className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline"
                      >
                        {isZh ? '撤销清除' : 'Undo clear'}
                      </button>
                    )}
                  </div>
                  <div className="relative ergo-input">
                    <input
                      id="policy-secretkey"
                      type={showSecret ? 'text' : 'password'}
                      autoComplete="new-password"
                      placeholder={
                        clearSecret
                          ? isZh
                            ? '保存后将清空已存 Secret Key'
                            : 'Saved Secret Key will be cleared on save'
                          : policy.hasCaptchaSecret
                            ? isZh
                              ? `已加密存储 (${policy.captchaSecretMasked || '••••'})，留空保持不变`
                              : `Encrypted (${policy.captchaSecretMasked || '••••'}) — leave blank to keep`
                            : activeMeta.secretKeyPlaceholder
                      }
                      value={secretInput}
                      onChange={(e) => {
                        setSecretInput(e.target.value);
                        if (e.target.value) setClearSecret(false);
                      }}
                      className="w-full min-h-[38px] pl-3 pr-10 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
                    />
                    <button
                      type="button"
                      onClick={() => setShowSecret((prev) => !prev)}
                      aria-label={showSecret ? (isZh ? '隐藏密钥' : 'Hide secret') : (isZh ? '显示密钥' : 'Show secret')}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                    >
                      {showSecret ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                    </button>
                  </div>
                  <div className="flex items-start gap-1.5 text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">
                    {hasEffectiveSecret ? (
                      <>
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" />
                        <span>
                          {secretInput.trim()
                            ? isZh
                              ? '保存后将使用 AES-256-GCM 加密存储于服务端，绝不返回至前端页面。'
                              : 'Will be encrypted server-side with AES-256-GCM and never exposed to browsers.'
                            : isZh
                              ? '已配置并加密存储，留空保存会保留现有 Secret Key。'
                              : 'Configured and encrypted at rest. Leave blank to keep existing Secret Key.'}
                        </span>
                      </>
                    ) : (
                      <>
                        <ShieldAlert className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 mt-0.5 shrink-0" />
                        <span>
                          {isZh
                            ? '尚未配置 Secret Key，服务端无法向服务商核验前端提交的验证令牌。'
                            : 'Secret Key is missing; server-side token verification cannot run without it.'}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              </div>

              {/* Hosted Login Slot Preview */}
              <div className="rounded-lg border border-slate-200 dark:border-slate-700/80 bg-white dark:bg-slate-900 p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  <span className="font-medium text-slate-700 dark:text-slate-300">
                    {isZh ? '托管登录页预览：' : 'Hosted Login Preview: '}
                  </span>
                  {isZh
                    ? 'Site Key 渲染前端组件，Secret Key 仅供服务端验签，二者均不可随机生成。'
                    : 'Site Key renders the widget; Secret Key verifies tokens server-side. Neither can be randomly generated.'}
                </div>
                <div className="flex items-center justify-between gap-3 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950/60 text-xs text-slate-700 dark:text-slate-300 shrink-0">
                  <span className="flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                    <span>{isZh ? '已完成人机验证' : 'Human verified'}</span>
                  </span>
                  <span className="text-[10px] font-mono text-slate-400">{activeMeta.shortName}</span>
                </div>
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/50 p-4 flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-400">
              <Ban className="w-4 h-4 text-slate-400 mt-0.5 shrink-0" />
              <div className="space-y-0.5">
                <p className="font-medium text-slate-800 dark:text-slate-200">
                  {isZh ? '人机验证已禁用' : 'Human verification is disabled'}
                </p>
                <p className="text-[11px]">
                  {isZh
                    ? '托管登录页与注册页将隐藏 CAPTCHA 组件；仍会强制执行上方的 IP 频率限制与连续失败指数退避锁定。'
                    : 'CAPTCHA widgets are hidden on hosted login and sign-up pages. IP rate limiting and exponential backoff lockout remain enforced.'}
                </p>
              </div>
            </div>
          )}

          <div className="pt-4 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between gap-4 flex-wrap">
            <button
              type="button"
              onClick={() => void handleSimulateBruteForce()}
              className="px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium flex items-center gap-1.5"
            >
              <Activity className="w-3.5 h-3.5" />
              <span>{isZh ? '模拟登录失败风控探测' : 'Simulate Failed Login Attempt'}</span>
            </button>

            <button
              type="submit"
              disabled={saving}
              className="min-h-[38px] px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-medium transition-colors"
            >
              {saving ? (isZh ? '保存中...' : 'Saving...') : isZh ? '保存风控配置并生效' : 'Save Risk Policy & Apply'}
            </button>
          </div>
        </section>
      </form>

      {/* SMTP Mail Server Configuration */}
      <SmtpConfigSection
        locale={locale}
        sessionToken={sessionToken}
        onSmtpStatusChange={onSmtpStatusChange}
      />
    </div>
  );
}
