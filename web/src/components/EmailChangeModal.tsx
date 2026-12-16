import React, { useEffect, useState } from 'react';
import {
  Mail,
  X,
  AlertCircle,
  CheckCircle2,
  Loader2,
  RefreshCw,
  ArrowRight,
} from 'lucide-react';
import type { AuthUser, Locale } from '../types';
import { isValidEmailAddress } from '../lib/emailVerification';
import { toast } from '../lib/toast';

interface EmailChangeModalProps {
  open: boolean;
  locale: Locale;
  currentEmail: string;
  sessionToken: string;
  smtpConfigured: boolean;
  isAdmin: boolean;
  onClose: () => void;
  onNavigateToSmtp?: () => void;
  onEmailUpdated: (updatedUser: AuthUser) => void;
}

export function EmailChangeModal({
  open,
  locale,
  currentEmail,
  sessionToken,
  smtpConfigured,
  isAdmin,
  onClose,
  onNavigateToSmtp,
  onEmailUpdated,
}: EmailChangeModalProps) {
  const isZh = locale === 'zh-CN' || locale === 'zh-TW';

  const [step, setStep] = useState<'request' | 'verify'>('request');
  const [newEmail, setNewEmail] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cooldownSec, setCooldownSec] = useState(0);

  useEffect(() => {
    if (!open) {
      setStep('request');
      setNewEmail('');
      setCode('');
      setError(null);
      setCooldownSec(0);
    }
  }, [open]);

  useEffect(() => {
    if (cooldownSec <= 0) return;
    const timer = window.setInterval(() => {
      setCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldownSec]);

  if (!open) return null;

  function buildHeaders(): Record<string, string> {
    const h: Record<string, string> = {
      'Content-Type': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
    };
    if (sessionToken && sessionToken !== 'cookie_session') {
      h.Authorization = `Bearer ${sessionToken}`;
    }
    return h;
  }

  async function handleRequestCode(e?: React.FormEvent) {
    if (e) e.preventDefault();
    setError(null);
    const trimmed = newEmail.trim().toLowerCase();
    if (!isValidEmailAddress(trimmed)) {
      setError(isZh ? '请输入有效的新邮箱地址。' : 'Please enter a valid new email address.');
      return;
    }
    if (trimmed === currentEmail.trim().toLowerCase()) {
      setError(isZh ? '新邮箱地址不能与当前邮箱相同。' : 'New email address must differ from your current email.');
      return;
    }

    setBusy(true);
    try {
      const res = await fetch('/api/auth/email-change/request', {
        method: 'POST',
        credentials: 'include',
        headers: buildHeaders(),
        body: JSON.stringify({ newEmail: trimmed }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (typeof data.retryAfterSec === 'number' && data.retryAfterSec > 0) {
          setCooldownSec(data.retryAfterSec);
        }
        setError(
          data.error === 'smtp_not_configured'
            ? isZh
              ? '尚未配置 SMTP 邮件服务器，无法发送邮箱修改验证码。请先前往「安全策略 → SMTP 邮件服务器」完成配置。'
              : data.message || 'SMTP mail server is not configured.'
            : data.message || (isZh ? '发送验证码失败。' : 'Failed to send verification code.')
        );
        return;
      }

      setStep('verify');
      setCooldownSec(data.cooldownSec || 60);
      toast.success(
        isZh
          ? `6 位验证码已发送至 ${trimmed}，请在 10 分钟内完成验证。`
          : `A 6-digit verification code has been sent to ${trimmed}.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : isZh ? '请求发送验证码失败' : 'Network error sending code');
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyCode(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const trimmedCode = code.trim();
    if (!/^\d{6}$/.test(trimmedCode)) {
      setError(isZh ? '请输入 6 位数字验证码。' : 'Please enter the 6-digit verification code.');
      return;
    }

    setBusy(true);
    try {
      const res = await fetch('/api/auth/email-change/verify', {
        method: 'POST',
        credentials: 'include',
        headers: buildHeaders(),
        body: JSON.stringify({ code: trimmedCode }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        setError(data.message || (isZh ? '验证码无效或已过期，请重试。' : 'Invalid or expired verification code.'));
        return;
      }
      if (data.user) {
        onEmailUpdated(data.user as AuthUser);
      }
      toast.success(
        isZh
          ? `邮箱已成功验证并修改为 ${data.email || newEmail.trim()}。`
          : `Email verified and updated to ${data.email || newEmail.trim()}.`
      );
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : isZh ? '邮箱验证失败' : 'Failed to verify email change');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/55 backdrop-blur-xs flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="email-change-modal-title"
    >
      <div className="w-full max-w-md bg-white dark:bg-[#111827] border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <Mail className="w-4 h-4 text-indigo-600 dark:text-indigo-400 shrink-0" />
            <h2
              id="email-change-modal-title"
              className="text-sm font-semibold text-slate-900 dark:text-white truncate"
            >
              {isZh ? '修改登录邮箱' : 'Change Account Email'}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={isZh ? '关闭弹窗' : 'Close dialog'}
            className="p-1 rounded-md text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <div className="px-3.5 py-2.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-slate-800 text-xs flex items-center justify-between gap-3">
            <span className="text-slate-500 dark:text-slate-400 shrink-0">
              {isZh ? '当前邮箱' : 'Current Email'}
            </span>
            <span className="font-mono font-medium text-slate-900 dark:text-white truncate">
              {currentEmail}
            </span>
          </div>

          {!smtpConfigured && (
            <div className="p-3.5 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/60 space-y-2 text-xs text-amber-800 dark:text-amber-300">
              <div className="flex items-start gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  {isZh
                    ? '修改邮箱需要通过 SMTP 邮件服务器发送 6 位验证码，当前尚未配置可用的 SMTP 服务。'
                    : 'Changing your email requires an active SMTP mail server to deliver a 6-digit verification code.'}
                </span>
              </div>
              {isAdmin && onNavigateToSmtp && (
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onNavigateToSmtp();
                  }}
                  className="inline-flex items-center gap-1 font-medium text-indigo-700 dark:text-indigo-300 hover:underline"
                >
                  <span>{isZh ? '前往安全策略配置 SMTP 服务器' : 'Go to Security Policy → SMTP Settings'}</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          )}

          {error && (
            <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-950/30 border border-rose-200 dark:border-rose-900/60 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {step === 'request' ? (
            <form onSubmit={handleRequestCode} className="space-y-4">
              <div>
                <label
                  htmlFor="change-email-input"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  {isZh ? '新邮箱地址' : 'New Email Address'}
                </label>
                <input
                  id="change-email-input"
                  type="email"
                  required
                  autoComplete="email"
                  placeholder="new-address@company.com"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  className="w-full min-h-[38px] px-3 py-2 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
                />
                <p className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                  {isZh
                    ? '系统将向新邮箱发送 6 位数字验证码，验证通过后才会正式生效。'
                    : 'We will send a 6-digit verification code to your new email before applying the change.'}
                </p>
              </div>

              <div className="flex items-center justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={onClose}
                  className="min-h-[38px] px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  {isZh ? '取消' : 'Cancel'}
                </button>
                <button
                  type="submit"
                  disabled={busy || !smtpConfigured}
                  className="min-h-[38px] px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-medium flex items-center gap-1.5 transition-colors"
                >
                  {busy && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>{busy ? (isZh ? '发送中...' : 'Sending...') : (isZh ? '发送验证码' : 'Send Verification Code')}</span>
                </button>
              </div>
            </form>
          ) : (
            <form onSubmit={handleVerifyCode} className="space-y-4">
              <div className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {isZh
                  ? `请输入发送至 ${newEmail.trim()} 的 6 位验证码以完成邮箱修改。`
                  : `Enter the 6-digit verification code sent to ${newEmail.trim()} to confirm your new email.`}
              </div>

              <div>
                <label
                  htmlFor="change-email-code"
                  className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                >
                  {isZh ? '6 位邮箱验证码' : '6-Digit Verification Code'}
                </label>
                <input
                  id="change-email-code"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  required
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000"
                  className="w-full min-h-[42px] px-3 py-2 text-base font-mono text-center tracking-[0.35em] tabular-nums rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-white"
                />
              </div>

              <div className="flex items-center justify-between gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setStep('request');
                    setCode('');
                    setError(null);
                  }}
                  className="text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
                >
                  {isZh ? '更换新邮箱' : 'Change Email'}
                </button>
                <button
                  type="button"
                  disabled={busy || cooldownSec > 0}
                  onClick={() => void handleRequestCode()}
                  className="inline-flex items-center gap-1 font-medium text-indigo-600 dark:text-indigo-400 hover:opacity-80 disabled:opacity-50 tabular-nums"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>
                    {cooldownSec > 0
                      ? isZh
                        ? `重新发送 (${cooldownSec}s)`
                        : `Resend (${cooldownSec}s)`
                      : isZh
                        ? '重新发送'
                        : 'Resend Code'}
                  </span>
                </button>
              </div>

              <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
                <button
                  type="button"
                  onClick={onClose}
                  className="min-h-[38px] px-3.5 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"
                >
                  {isZh ? '取消' : 'Cancel'}
                </button>
                <button
                  type="submit"
                  disabled={busy || code.trim().length !== 6}
                  className="min-h-[38px] px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-700 disabled:opacity-50 text-white text-xs font-medium flex items-center gap-1.5 transition-colors"
                >
                  {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
                  <span>{busy ? (isZh ? '验证中...' : 'Verifying...') : (isZh ? '确认修改邮箱' : 'Verify & Update Email')}</span>
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
