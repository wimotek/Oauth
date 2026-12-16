import React, { useCallback, useEffect, useState } from 'react';
import {
  Mail,
  Send,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertCircle,
  Loader2,
  Trash2,
} from 'lucide-react';
import type { Locale, SmtpConfigDTO, SmtpTlsMode } from '../types';
import {
  DEFAULT_SMTP_CONFIG_DTO,
  SMTP_PROVIDER_PRESETS,
  defaultPortForTlsMode,
  validateSmtpConfigInput,
} from '../lib/smtpConfig';
import { isValidEmailAddress } from '../lib/emailVerification';
import { toast } from '../lib/toast';

interface SmtpConfigSectionProps {
  locale: Locale;
  sessionToken: string;
  onSmtpStatusChange?: (configured: boolean) => void;
}

export function SmtpConfigSection({ locale, sessionToken, onSmtpStatusChange }: SmtpConfigSectionProps) {
  const isZh = locale === 'zh-CN' || locale === 'zh-TW';

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);

  const [serverState, setServerState] = useState<SmtpConfigDTO>(DEFAULT_SMTP_CONFIG_DTO);
  const [enabled, setEnabled] = useState(false);
  const [host, setHost] = useState('');
  const [port, setPort] = useState('587');
  const [tlsMode, setTlsMode] = useState<SmtpTlsMode>('starttls');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [clearPassword, setClearPassword] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [fromAddress, setFromAddress] = useState('');
  const [fromName, setFromName] = useState('Wimotek OAuth');

  const [testEmail, setTestEmail] = useState('');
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

  const hydrateFromDTO = useCallback((dto: SmtpConfigDTO) => {
    setServerState(dto);
    setEnabled(dto.enabled);
    setHost(dto.host || '');
    setPort(String(dto.port || 587));
    setTlsMode(dto.tlsMode || 'starttls');
    setUsername(dto.username || '');
    setFromAddress(dto.fromAddress || '');
    setFromName(dto.fromName || 'Wimotek OAuth');
    setPassword('');
    setClearPassword(false);
    onSmtpStatusChange?.(Boolean(dto.configured));
  }, [onSmtpStatusChange]);

  const fetchSmtpConfig = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/system/smtp', {
        credentials: 'include',
        headers: buildHeaders(),
      });
      const data = await res.json();
      if (!res.ok) {
        toast.error(data.message || (isZh ? '加载 SMTP 配置失败' : 'Failed to load SMTP configuration'));
        return;
      }
      if (data.smtp) {
        hydrateFromDTO(data.smtp as SmtpConfigDTO);
      }
    } catch {
      toast.error(isZh ? '无法连接后端加载 SMTP 配置' : 'Network error loading SMTP configuration');
    } finally {
      setLoading(false);
    }
  }, [buildHeaders, hydrateFromDTO, isZh]);

  useEffect(() => {
    void fetchSmtpConfig();
  }, [fetchSmtpConfig]);

  function handleApplyPreset(presetHost: string, presetPort: number, presetTls: SmtpTlsMode) {
    setHost(presetHost);
    setPort(String(presetPort));
    setTlsMode(presetTls);
    setEnabled(true);
    setFormError(null);
    setTestFeedback(null);
  }

  function handleTlsModeChange(nextMode: SmtpTlsMode) {
    const prevDefault = defaultPortForTlsMode(tlsMode);
    setTlsMode(nextMode);
    if (Number(port) === prevDefault || !port.trim()) {
      setPort(String(defaultPortForTlsMode(nextMode)));
    }
  }

  async function handleSave(e: React.FormEvent) {
    e.preventDefault();
    setFormError(null);
    setTestFeedback(null);

    const validated = validateSmtpConfigInput({
      enabled,
      host,
      port: Number(port),
      username,
      password,
      clearPassword,
      fromAddress,
      fromName,
      tlsMode,
    });
    if (!validated.ok) {
      setFormError(validated.message);
      return;
    }

    setSaving(true);
    try {
      const res = await fetch('/api/system/smtp', {
        method: 'PUT',
        credentials: 'include',
        headers: buildHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          enabled: validated.value.enabled,
          host: validated.value.host,
          port: validated.value.port,
          username: validated.value.username,
          password: validated.value.password || '',
          clearPassword: validated.value.clearPassword,
          fromAddress: validated.value.fromAddress,
          fromName: validated.value.fromName,
          tlsMode: validated.value.tlsMode,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        const msg = data.message || (isZh ? '保存 SMTP 配置失败' : 'Failed to save SMTP settings');
        setFormError(msg);
        toast.error(msg);
        return;
      }
      if (data.smtp) {
        hydrateFromDTO(data.smtp as SmtpConfigDTO);
      }
      toast.success(
        isZh
          ? 'SMTP 邮件服务器配置已加密保存并即时生效。'
          : 'SMTP server settings encrypted, saved, and applied live.'
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : isZh ? '保存 SMTP 配置失败' : 'Failed to save SMTP settings';
      setFormError(msg);
      toast.error(msg);
    } finally {
      setSaving(false);
    }
  }

  async function handleSendTestEmail() {
    setFormError(null);
    setTestFeedback(null);

    const recipient = testEmail.trim().toLowerCase();
    if (!isValidEmailAddress(recipient)) {
      setTestFeedback({
        ok: false,
        text: isZh ? '请输入有效的测试收件人邮箱地址。' : 'Please enter a valid recipient email address.',
      });
      return;
    }

    setTesting(true);
    try {
      const res = await fetch('/api/system/smtp/test', {
        method: 'POST',
        credentials: 'include',
        headers: buildHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({
          toEmail: recipient,
          host: host.trim(),
          port: Number(port) || defaultPortForTlsMode(tlsMode),
          username: username.trim(),
          password: password || '',
          fromAddress: fromAddress.trim(),
          fromName: fromName.trim(),
          tlsMode,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        const msg = data.message || (isZh ? '测试邮件发送失败，请检查 SMTP 主机、端口与凭据。' : 'Test email delivery failed.');
        setTestFeedback({ ok: false, text: msg });
        toast.error(msg);
        return;
      }
      const okMsg =
        data.message ||
        (isZh ? `测试邮件已发送至 ${recipient}。` : `Test email sent to ${recipient}.`);
      setTestFeedback({ ok: true, text: okMsg });
      toast.success(okMsg);
    } catch (err) {
      const msg = err instanceof Error ? err.message : isZh ? '测试发信请求失败' : 'SMTP test request failed';
      setTestFeedback({ ok: false, text: msg });
      toast.error(msg);
    } finally {
      setTesting(false);
    }
  }

  const statusText = serverState.configured
    ? serverState.source === 'env'
      ? isZh
        ? '已启用 · 环境变量 (WIMOTEK_SMTP_*)'
        : 'Active · Environment (WIMOTEK_SMTP_*)'
      : isZh
        ? '已启用 · 管理后台配置'
        : 'Active · Admin Console'
    : serverState.source === 'admin_console' && !serverState.enabled
      ? isZh
        ? '已停用'
        : 'Disabled'
      : isZh
        ? '未配置'
        : 'Not Configured';

  return (
    <section className="bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl divide-y divide-slate-100 dark:divide-slate-800 overflow-hidden">
      {/* Header */}
      <div className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <Mail className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
              {isZh ? 'SMTP 邮件服务器配置' : 'SMTP Mail Server Configuration'}
            </h2>
            <span className="text-xs text-slate-400" aria-hidden="true">·</span>
            <span
              className={`inline-flex items-center gap-1 text-xs font-medium ${
                serverState.configured
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {serverState.configured ? (
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <AlertCircle className="w-3.5 h-3.5 shrink-0" />
              )}
              <span>{loading ? (isZh ? '加载中...' : 'Loading...') : statusText}</span>
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            {isZh
              ? '用于发送用户邮箱认证验证码、一次性认证链接及无密码邮箱 OTP 邮件。保存后密码使用 AES-256-GCM 加密存储并覆盖 WIMOTEK_SMTP_* 环境变量。'
              : 'Delivers user email verification codes, one-time verification links, and passwordless Email OTP messages. Saved passwords are encrypted at rest with AES-256-GCM and override WIMOTEK_SMTP_* env vars.'}
          </p>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <span className="text-xs font-medium text-slate-700 dark:text-slate-300 whitespace-nowrap">
            {isZh ? '启用 SMTP 发信' : 'Enable SMTP'}
          </span>
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-label={isZh ? '启用 SMTP 发信' : 'Enable SMTP delivery'}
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
        {/* Quick Provider Presets */}
        <div className="space-y-1.5">
          <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
            {isZh ? '常见邮件服务商快捷填充' : 'Quick Provider Presets'}
          </span>
          <div className="flex flex-wrap items-center gap-2">
            {SMTP_PROVIDER_PRESETS.map((preset) => {
              const active = host.trim().toLowerCase() === preset.host;
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => handleApplyPreset(preset.host, preset.port, preset.tlsMode)}
                  className={`min-h-[34px] px-3 py-1 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'border-indigo-600 bg-indigo-50 text-indigo-700 dark:border-indigo-500 dark:bg-indigo-950/50 dark:text-indigo-300'
                      : 'border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
                  }`}
                >
                  {isZh ? preset.labelZh : preset.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Core Server Parameters */}
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
          <div className="md:col-span-6">
            <label htmlFor="smtp-host" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {isZh ? 'SMTP 服务器地址 (Host)' : 'SMTP Server Host'}
            </label>
            <input
              id="smtp-host"
              type="text"
              autoComplete="off"
              placeholder="smtp.resend.com"
              value={host}
              onChange={(e) => setHost(e.target.value)}
              className="w-full min-h-[38px] px-3 py-1.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
          </div>

          <div className="md:col-span-2">
            <label htmlFor="smtp-port" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {isZh ? '端口 (Port)' : 'Port'}
            </label>
            <input
              id="smtp-port"
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
              className="w-full min-h-[38px] px-3 py-1.5 text-sm font-mono tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
          </div>

          <div className="md:col-span-4">
            <label htmlFor="smtp-tls" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {isZh ? '加密传输方式 (TLS)' : 'Encryption Mode'}
            </label>
            <select
              id="smtp-tls"
              value={tlsMode}
              onChange={(e) => handleTlsModeChange(e.target.value as SmtpTlsMode)}
              className="w-full min-h-[38px] px-3 py-1.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            >
              <option value="starttls">STARTTLS (587)</option>
              <option value="tls">SSL / TLS (465)</option>
              <option value="none">{isZh ? '不加密 / 内网中继 (25)' : 'None / Internal Relay (25)'}</option>
            </select>
          </div>
        </div>

        {/* Auth Credentials & Sender Identity */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label htmlFor="smtp-user" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {isZh ? 'SMTP 账号 / 用户名 (Username)' : 'SMTP Username'}
            </label>
            <input
              id="smtp-user"
              type="text"
              autoComplete="off"
              placeholder={isZh ? '例如 resend 或 auth@yourdomain.com' : 'e.g. resend or auth@yourdomain.com'}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full min-h-[38px] px-3 py-1.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
          </div>

          <div>
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <label htmlFor="smtp-pass" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                {isZh ? 'SMTP 密码 / 授权码 / API Key' : 'SMTP Password / App Key'}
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
                  <span>{isZh ? '清除已存密码' : 'Clear saved'}</span>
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
                id="smtp-pass"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                placeholder={
                  clearPassword
                    ? isZh
                      ? '保存后将清空当前密码'
                      : 'Saved password will be cleared on save'
                    : serverState.hasPassword
                      ? isZh
                        ? '已加密存储（留空则保持不变）'
                        : 'Encrypted & saved (leave blank to keep)'
                      : isZh
                        ? '输入 SMTP 授权码或密钥'
                        : 'Enter SMTP password or API key'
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

          <div>
            <label htmlFor="smtp-from" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {isZh ? '发件人邮箱地址 (From Address)' : 'Sender Email Address (From)'}
            </label>
            <input
              id="smtp-from"
              type="email"
              autoComplete="off"
              placeholder="auth@yourdomain.com"
              value={fromAddress}
              onChange={(e) => setFromAddress(e.target.value)}
              className="w-full min-h-[38px] px-3 py-1.5 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
          </div>

          <div>
            <label htmlFor="smtp-from-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              {isZh ? '发件人显示名称 (From Name)' : 'Sender Display Name'}
            </label>
            <input
              id="smtp-from-name"
              type="text"
              autoComplete="off"
              placeholder="Wimotek OAuth"
              value={fromName}
              onChange={(e) => setFromName(e.target.value)}
              className="w-full min-h-[38px] px-3 py-1.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
          </div>
        </div>

        {formError && (
          <div className="flex items-start gap-2 text-xs text-rose-600 dark:text-rose-400">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{formError}</span>
          </div>
        )}

        {/* Test Email Strip + Save Action */}
        <div className="pt-4 border-t border-slate-100 dark:border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 flex-1 max-w-xl">
            <input
              type="email"
              aria-label={isZh ? '测试收件人邮箱' : 'Test recipient email'}
              placeholder={isZh ? '输入测试收件人邮箱（如 you@domain.com）' : 'Recipient email for test (e.g. you@domain.com)'}
              value={testEmail}
              onChange={(e) => setTestEmail(e.target.value)}
              className="flex-1 min-h-[38px] px-3 py-1.5 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
            />
            <button
              type="button"
              disabled={testing || loading}
              onClick={() => void handleSendTestEmail()}
              className="min-h-[38px] px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 text-xs font-medium text-slate-700 dark:text-slate-200 flex items-center justify-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
            >
              {testing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Send className="w-3.5 h-3.5" />}
              <span>{testing ? (isZh ? '发送中...' : 'Sending...') : (isZh ? '发送测试邮件' : 'Send Test Email')}</span>
            </button>
          </div>

          <button
            type="submit"
            disabled={saving || loading}
            className="min-h-[38px] px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-medium whitespace-nowrap shrink-0 transition-colors"
          >
            {saving ? (isZh ? '保存中...' : 'Saving...') : (isZh ? '保存 SMTP 配置' : 'Save SMTP Settings')}
          </button>
        </div>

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
      </form>
    </section>
  );
}
