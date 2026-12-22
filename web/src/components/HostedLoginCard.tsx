import React, { useEffect, useId, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  KeyRound,
  AlertCircle,
  Mail,
  Fingerprint,
  Smartphone,
  ShieldCheck,
  CheckCircle2,
  Loader2,
  Eye,
  EyeOff,
  UserPlus,
  ArrowLeft,
  RefreshCw,
} from 'lucide-react';
import type { AuthPolicyConfig, Locale, LoginThemeConfig, OidcFlowTrace, SocialConnector } from '../types';
import { TRANSLATIONS, partitionConnectors } from '../lib/i18n';
import {
  DEFAULT_LOGIN_THEME,
  getFontFamilyClass,
  getRadiusClasses,
  normalizeLoginTheme,
} from '../lib/loginTheme';
import { type AuthModeTab, resolveActiveAuthMode } from '../lib/authPolicy';
import { type PasswordValidationField, validatePasswordSignInInput } from '../lib/consolePreload';
import {
  DEFAULT_EMAIL_VERIFICATION_COOLDOWN_SEC,
  isValidEmailAddress,
  isValidVerificationCodeFormat,
} from '../lib/emailVerification';
import { authenticateBrowserPasskey } from '../lib/webauthn';
import { BrandMark, ProviderIcon } from './ProviderIcons';

export interface EmailVerificationChallengeState {
  email: string;
  expiresInSec?: number;
  cooldownSec?: number;
  retryAfterSec?: number;
  message?: string;
}

interface HostedLoginCardProps {
  locale: Locale;
  connectors: SocialConnector[];
  authPolicy?: AuthPolicyConfig;
  smtpConfigured?: boolean;
  theme?: LoginThemeConfig;
  clientId?: string;
  rtl?: boolean;
  compact?: boolean;
  pendingEmailVerification?: EmailVerificationChallengeState | null;
  onClearPendingEmailVerification?: () => void;
  onEmailVerified?: (result: {
    email: string;
    user?: any;
    sessionToken?: string;
    trace?: OidcFlowTrace;
    requiresSignIn?: boolean;
  }) => void;
  onPasswordSignIn?: (email: string, password: string) => Promise<void>;
  onSocialSignIn: (provider: string) => Promise<void>;
  onAuthCompleted?: (result: { user: any; sessionToken: string; trace: OidcFlowTrace }) => void;
  busyProvider?: string | null;
  authPhase?: 'verifying' | 'loading_console' | null;
  errorMessage?: string | null;
  onClearExternalError?: () => void;
}

export function HostedLoginCard({
  locale,
  connectors,
  authPolicy,
  smtpConfigured,
  theme,
  clientId = 'wimotek_erp_portal',
  rtl = false,
  compact = false,
  pendingEmailVerification = null,
  onClearPendingEmailVerification,
  onEmailVerified,
  onPasswordSignIn,
  onSocialSignIn,
  onAuthCompleted,
  busyProvider = null,
  authPhase = null,
  errorMessage = null,
  onClearExternalError,
}: HostedLoginCardProps) {
  const t = TRANSLATIONS[locale];
  const isZh = locale === 'zh-CN' || locale === 'zh-TW';
  const scopeUid = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const scopeAttr = `wm-${scopeUid}`;
  const resolvedTheme = useMemo(() => normalizeLoginTheme(theme), [theme]);
  const radius = getRadiusClasses(resolvedTheme.borderRadius);
  const fontClass = getFontFamilyClass(resolvedTheme.fontFamily);

  const [mode, setMode] = useState<AuthModeTab>('password');
  const [passwordSubMode, setPasswordSubMode] = useState<'signin' | 'register' | 'forgot'>('signin');
  const [email, setEmail] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [localInfo, setLocalInfo] = useState<string | null>(null);
  const [fieldError, setFieldError] = useState<PasswordValidationField | null>(null);
  const [working, setWorking] = useState(false);
  const emailInputRef = useRef<HTMLInputElement | null>(null);
  const passwordInputRef = useRef<HTMLInputElement | null>(null);

  // Email Verification state (inline step for unverified accounts & newly registered users)
  const [localVerifyChallenge, setLocalVerifyChallenge] = useState<EmailVerificationChallengeState | null>(null);
  const [verifyCodeInput, setVerifyCodeInput] = useState('');
  const [resendCooldownSec, setResendCooldownSec] = useState(0);
  const activeVerifyChallenge = localVerifyChallenge || pendingEmailVerification;

  useEffect(() => {
    if (pendingEmailVerification?.email) {
      setEmail(pendingEmailVerification.email);
      setVerifyCodeInput('');
      setLocalError(null);
      setResendCooldownSec(
        typeof pendingEmailVerification.retryAfterSec === 'number' && pendingEmailVerification.retryAfterSec > 0
          ? pendingEmailVerification.retryAfterSec
          : pendingEmailVerification.cooldownSec || DEFAULT_EMAIL_VERIFICATION_COOLDOWN_SEC
      );
    }
  }, [pendingEmailVerification]);

  useEffect(() => {
    if (resendCooldownSec <= 0) return;
    const timer = window.setInterval(() => {
      setResendCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [resendCooldownSec]);

  // Email OTP state
  const [otpSent, setOtpSent] = useState(false);
  const [otpInput, setOtpInput] = useState('');
  const [otpCooldownSec, setOtpCooldownSec] = useState(0);

  // Forgot Password / Reset state
  const [resetSent, setResetSent] = useState(false);
  const [resetCodeInput, setResetCodeInput] = useState('');
  const [resetNewPassword, setResetNewPassword] = useState('');
  const [resetConfirmPassword, setResetConfirmPassword] = useState('');
  const [resetCooldownSec, setResetCooldownSec] = useState(0);

  useEffect(() => {
    if (otpCooldownSec <= 0) return;
    const timer = window.setInterval(() => {
      setOtpCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [otpCooldownSec]);

  useEffect(() => {
    if (resetCooldownSec <= 0) return;
    const timer = window.setInterval(() => {
      setResetCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [resetCooldownSec]);

  // Device Flow (RFC 8628) state
  const [deviceSession, setDeviceSession] = useState<{
    device_code: string;
    user_code: string;
    verification_uri: string;
    approved?: boolean;
  } | null>(null);

  const [captchaVerified, setCaptchaVerified] = useState(false);

  const policy: AuthPolicyConfig = authPolicy || {
    requireEmailVerification: true,
    enablePasswordArgon2id: true,
    enableEmailOtpMagicLink: true,
    enableTotp2fa: true,
    enablePasskeysWebAuthn: true,
    enableDeviceFlowRfc8628: true,
    jitVerifiedEmailAutoLink: true,
    ipRateLimitPerMin: 60,
    lockoutThreshold: 3,
    captchaProvider: 'turnstile',
    captchaSiteKey: '',
  };

  const effectiveConnectors = resolvedTheme.oauthIdpOnly ? [] : connectors;
  const { primary, overflow } = partitionConnectors(effectiveConnectors, 3);
  const enabledCount = primary.length + overflow.length;

  const availableTabs: { id: AuthModeTab; label: string }[] = [
    ...(policy.enablePasswordArgon2id ? [{ id: 'password' as const, label: t.tabPassword }] : []),
    ...(policy.enableEmailOtpMagicLink ? [{ id: 'email_otp' as const, label: t.tabEmailOtp }] : []),
    ...(policy.enablePasskeysWebAuthn ? [{ id: 'passkey' as const, label: t.tabPasskey }] : []),
    ...(policy.enableDeviceFlowRfc8628 ? [{ id: 'device' as const, label: t.tabDeviceFlow }] : []),
  ];
  const activeMode = resolveActiveAuthMode(policy, mode);

  const isSplit = !compact && (resolvedTheme.layout === 'split_left' || resolvedTheme.layout === 'split_right');
  const isMinimal = resolvedTheme.layout === 'minimal';
  const hasExplicitSurface =
    resolvedTheme.surfaceMode !== 'auto' ||
    resolvedTheme.cardColor.toLowerCase() !== DEFAULT_LOGIN_THEME.cardColor.toLowerCase() ||
    resolvedTheme.textColor.toLowerCase() !== DEFAULT_LOGIN_THEME.textColor.toLowerCase() ||
    resolvedTheme.backgroundColor.toLowerCase() !== DEFAULT_LOGIN_THEME.backgroundColor.toLowerCase();

  const isDarkSurface = resolvedTheme.surfaceMode === 'dark';

  const scopedThemeCss = useMemo(() => {
    const sel = `[data-wimotek-scope="${scopeAttr}"]`;
    const surfaceRules = hasExplicitSurface
      ? `
${sel} [data-wimotek-login-card] {
  background-color: ${isMinimal ? 'transparent' : resolvedTheme.cardColor};
  color: ${resolvedTheme.textColor};
}
${sel} .wm-divider-chip {
  background-color: ${isMinimal ? resolvedTheme.backgroundColor : resolvedTheme.cardColor};
}
`
      : '';

    return `
${sel} {
  --wm-primary: ${resolvedTheme.primaryColor};
  --wm-bg: ${resolvedTheme.backgroundColor};
  --wm-card: ${resolvedTheme.cardColor};
  --wm-text: ${resolvedTheme.textColor};
}
${sel} .wm-primary-btn {
  background-color: var(--wm-primary);
  color: #FFFFFF;
}
${sel} .wm-primary-btn:hover {
  filter: brightness(0.93);
}
${sel} .wm-accent-text {
  color: var(--wm-primary);
}
${sel} .wm-hero-panel {
  background: linear-gradient(145deg, ${resolvedTheme.primaryColor} 0%, #0F172A 100%);
}
${surfaceRules}
${resolvedTheme.customCss || ''}
`;
  }, [scopeAttr, resolvedTheme, hasExplicitSurface, isMinimal]);

  const headingText =
    resolvedTheme.brandTitle && resolvedTheme.brandTitle !== DEFAULT_LOGIN_THEME.brandTitle
      ? resolvedTheme.brandTitle
      : t.loginTitle;
  const subtitleText = resolvedTheme.brandSubtitle || t.loginSubtitle;

  const isAuthenticating = Boolean(busyProvider) || working;
  const isPasswordBusy = busyProvider === 'local_password' || (working && activeMode === 'password');

  const passwordBusyLabel =
    authPhase === 'loading_console'
      ? isZh
        ? '验证成功，正在进入控制台...'
        : locale === 'ja'
          ? '認証完了、コンソールを読み込み中...'
          : locale === 'de'
            ? 'Angemeldet, Konsole wird geöffnet...'
            : 'Signed in, opening console...'
      : isZh
        ? '正在验证身份...'
        : locale === 'ja'
          ? '認証を確認中...'
          : locale === 'de'
            ? 'Anmeldung wird geprüft...'
            : 'Signing in...';

  function clearErrors() {
    if (localError) setLocalError(null);
    if (localInfo) setLocalInfo(null);
    if (fieldError) setFieldError(null);
    if (errorMessage) onClearExternalError?.();
  }

  function exitEmailVerification() {
    setLocalVerifyChallenge(null);
    setVerifyCodeInput('');
    setLocalError(null);
    setLocalInfo(null);
    onClearPendingEmailVerification?.();
  }

  async function handleSubmitPassword(e: React.FormEvent) {
    e.preventDefault();
    if (isAuthenticating) return;
    setLocalError(null);
    setLocalInfo(null);
    setFieldError(null);
    onClearExternalError?.();

    const validation = validatePasswordSignInInput({
      email,
      password,
      captchaRequired: policy.captchaProvider !== 'none',
      captchaVerified,
      locale,
    });
    if (!validation.ok) {
      setLocalError(validation.message);
      setFieldError(validation.field);
      if (validation.field === 'email') {
        emailInputRef.current?.focus();
      } else if (validation.field === 'password') {
        passwordInputRef.current?.focus();
      }
      return;
    }

    if (passwordSubMode === 'register') {
      if (!isValidEmailAddress(email)) {
        setLocalError(isZh ? '请输入有效的邮箱地址。' : 'Please enter a valid email address.');
        setFieldError('email');
        emailInputRef.current?.focus();
        return;
      }
      if (password.length < 8) {
        setLocalError(isZh ? '密码长度至少需要 8 位。' : 'Password must be at least 8 characters.');
        setFieldError('password');
        passwordInputRef.current?.focus();
        return;
      }
      setWorking(true);
      try {
        const res = await fetch('/api/auth/register', {
          method: 'POST',
          credentials: 'include',
          headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
          body: JSON.stringify({
            email: email.trim(),
            password,
            displayName: displayName.trim(),
            captchaVerified,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.message || (isZh ? '注册账号失败。' : 'Registration failed.'));
        }
        if (data.requiresEmailVerification) {
          setLocalVerifyChallenge({
            email: data.email || email.trim(),
            expiresInSec: data.expiresInSec,
            cooldownSec: data.cooldownSec,
            message: data.message,
          });
          setVerifyCodeInput('');
          setResendCooldownSec(data.cooldownSec || DEFAULT_EMAIL_VERIFICATION_COOLDOWN_SEC);
          setPasswordSubMode('signin');
          return;
        }
        if (data.user && data.sessionToken) {
          onEmailVerified?.({
            email: data.user.email,
            user: data.user,
            sessionToken: data.sessionToken,
          });
          setLocalInfo(
            isZh
              ? `账号 ${data.user.email} 注册成功，现在可继续登录接入网站。`
              : `Account ${data.user.email} created successfully.`
          );
          setPasswordSubMode('signin');
        }
      } catch (err) {
        setLocalError(err instanceof Error ? err.message : isZh ? '注册失败' : 'Registration failed');
      } finally {
        setWorking(false);
      }
      return;
    }

    if (onPasswordSignIn) {
      await onPasswordSignIn(email.trim(), password);
    }
  }

  async function handleResendVerificationEmail() {
    if (!activeVerifyChallenge || resendCooldownSec > 0 || working) return;
    setLocalError(null);
    setLocalInfo(null);
    setWorking(true);
    try {
      const res = await fetch('/api/auth/email-verification/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        body: JSON.stringify({ email: activeVerifyChallenge.email }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (typeof data.retryAfterSec === 'number' && data.retryAfterSec > 0) {
          setResendCooldownSec(data.retryAfterSec);
        }
        throw new Error(data.message || (isZh ? '重发认证邮件失败。' : 'Failed to resend verification email.'));
      }
      setLocalVerifyChallenge({
        email: activeVerifyChallenge.email,
        expiresInSec: data.expiresInSec,
        cooldownSec: data.cooldownSec,
        message: data.message,
      });
      setResendCooldownSec(data.cooldownSec || DEFAULT_EMAIL_VERIFICATION_COOLDOWN_SEC);
      setLocalInfo(
        isZh
          ? '新的 6 位邮箱认证码已发送，请查收您的收件箱（10 分钟内有效）。'
          : 'A fresh 6-digit verification code has been sent to your inbox (valid for 10 minutes).'
      );
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : isZh ? '重发失败' : 'Resend failed');
    } finally {
      setWorking(false);
    }
  }

  async function handleVerifyEmailSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!activeVerifyChallenge || working) return;
    setLocalError(null);
    setLocalInfo(null);
    const trimmedCode = verifyCodeInput.trim();
    if (!isValidVerificationCodeFormat(trimmedCode)) {
      setLocalError(isZh ? '请输入邮件中的 6 位数字验证码。' : 'Please enter the 6-digit numeric verification code.');
      return;
    }
    setWorking(true);
    try {
      const res = await fetch('/api/auth/email-verification/verify', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        body: JSON.stringify({
          email: activeVerifyChallenge.email,
          code: trimmedCode,
          clientId,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.message || (isZh ? '邮箱验证码无效或已过期。' : 'Invalid or expired verification code.'));
      }
      setLocalVerifyChallenge(null);
      setVerifyCodeInput('');
      onClearPendingEmailVerification?.();
      if (data.requiresSignIn) {
        setLocalInfo(
          isZh
            ? '邮箱认证已完成，请使用密码登录控制台。'
            : data.message || 'Email verified successfully. Please sign in with your password.'
        );
        onEmailVerified?.({ email: data.email || activeVerifyChallenge.email, requiresSignIn: true });
        return;
      }
      onEmailVerified?.({
        email: data.email || activeVerifyChallenge.email,
        user: data.user,
        sessionToken: data.sessionToken,
        trace: data.trace,
      });
      if (data.user && data.sessionToken && data.trace) {
        onAuthCompleted?.(data);
      }
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : isZh ? '邮箱认证失败' : 'Email verification failed');
    } finally {
      setWorking(false);
    }
  }

  async function handleSendOtp(e: React.FormEvent) {
    e.preventDefault();
    clearErrors();
    const trimmedEmail = email.trim();
    if (!isValidEmailAddress(trimmedEmail)) {
      setFieldError('email');
      setLocalError(isZh ? '请输入有效的邮箱地址。' : 'Please enter a valid email address.');
      return;
    }
    if (policy.captchaProvider !== 'none' && !captchaVerified) {
      setFieldError('captcha');
      setLocalError(
        isZh
          ? '发送验证码前请先完成人机验证。'
          : 'Please complete human verification before requesting an OTP.'
      );
      return;
    }
    if (otpCooldownSec > 0) {
      setLocalError(
        isZh
          ? `发送过于频繁，请在 ${otpCooldownSec} 秒后重试。`
          : `Please wait ${otpCooldownSec}s before requesting another OTP.`
      );
      return;
    }
    setWorking(true);
    try {
      const res = await fetch('/api/auth/email-otp/send', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        body: JSON.stringify({ email: trimmedEmail, captchaVerified }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (typeof data.retryAfterSec === 'number' && data.retryAfterSec > 0 && data.retryAfterSec <= 300) {
          setOtpCooldownSec(data.retryAfterSec);
        }
        throw new Error(data.message || (isZh ? '发送验证码失败' : 'Failed to send OTP'));
      }
      setOtpSent(true);
      setOtpInput('');
      setOtpCooldownSec(typeof data.cooldownSec === 'number' ? data.cooldownSec : 60);
      setLocalInfo(
        isZh
          ? '如该邮箱允许免密登录，6 位验证码已发送（5 分钟内有效）。'
          : 'If eligible, a 6-digit OTP and magic link have been sent (valid for 5 minutes).'
      );
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'OTP failed');
    } finally {
      setWorking(false);
    }
  }

  async function handleRequestPasswordReset(e: React.FormEvent) {
    e.preventDefault();
    clearErrors();
    const trimmedEmail = email.trim();
    if (!isValidEmailAddress(trimmedEmail)) {
      setFieldError('email');
      setLocalError(isZh ? '请输入有效的注册邮箱地址。' : 'Please enter a valid email address.');
      emailInputRef.current?.focus();
      return;
    }
    if (policy.captchaProvider !== 'none' && !captchaVerified) {
      setFieldError('captcha');
      setLocalError(
        isZh
          ? '请先完成人机验证后再发送重置邮件。'
          : 'Please complete human verification before requesting a reset code.'
      );
      return;
    }
    if (resetCooldownSec > 0) {
      setLocalError(
        isZh
          ? `发送过于频繁，请在 ${resetCooldownSec} 秒后重试。`
          : `Please wait ${resetCooldownSec}s before requesting another reset code.`
      );
      return;
    }
    setWorking(true);
    try {
      const res = await fetch('/api/auth/password-reset/request', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        body: JSON.stringify({ email: trimmedEmail, captchaVerified }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (typeof data.retryAfterSec === 'number' && data.retryAfterSec > 0 && data.retryAfterSec <= 300) {
          setResetCooldownSec(data.retryAfterSec);
        }
        throw new Error(data.message || (isZh ? '发送重置验证码失败' : 'Failed to request password reset'));
      }
      setResetSent(true);
      setResetCodeInput('');
      setResetCooldownSec(typeof data.cooldownSec === 'number' ? data.cooldownSec : 60);
      setLocalInfo(
        isZh
          ? '若该邮箱对应有效账号，6 位密码重置码已发送（10 分钟内有效）。'
          : 'If an active account matches this email, a 6-digit reset code has been sent (valid for 10 minutes).'
      );
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Password reset request failed');
    } finally {
      setWorking(false);
    }
  }

  async function handleConfirmPasswordReset(e: React.FormEvent) {
    e.preventDefault();
    clearErrors();
    if (!isValidVerificationCodeFormat(resetCodeInput.trim())) {
      setLocalError(isZh ? '请输入 6 位数字重置验证码。' : 'Please enter the 6-digit reset code.');
      return;
    }
    if (resetNewPassword.length < 8) {
      setLocalError(isZh ? '新密码长度至少为 8 位。' : 'New password must be at least 8 characters.');
      return;
    }
    if (resetNewPassword !== resetConfirmPassword) {
      setLocalError(isZh ? '两次输入的新密码不一致。' : 'Passwords do not match.');
      return;
    }
    setWorking(true);
    try {
      const res = await fetch('/api/auth/password-reset/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        body: JSON.stringify({
          email: email.trim(),
          code: resetCodeInput.trim(),
          newPassword: resetNewPassword,
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.message || (isZh ? '密码重置失败，请核对验证码。' : 'Password reset failed.'));
      }
      setPasswordSubMode('signin');
      setPassword('');
      setResetSent(false);
      setResetCodeInput('');
      setResetNewPassword('');
      setResetConfirmPassword('');
      setLocalInfo(
        isZh ? '密码已重置成功，请使用新密码登录。' : 'Password reset successfully. You can now sign in.'
      );
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Password reset failed');
    } finally {
      setWorking(false);
    }
  }

  async function handleVerifyOtp() {
    setLocalError(null);
    setWorking(true);
    try {
      const res = await fetch('/api/auth/email-otp/verify', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
        body: JSON.stringify({ email: email.trim(), code: otpInput.trim(), clientId }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.message || 'Verification failed');
      setOtpSent(false);
      onAuthCompleted?.(data);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Verification failed');
    } finally {
      setWorking(false);
    }
  }

  async function handlePasskeySignIn() {
    setLocalError(null);
    setWorking(true);
    try {
      const chRes = await fetch('/api/auth/passkey/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        cache: 'no-store',
        body: JSON.stringify({ email: email.trim() }),
      });
      const ch = await chRes.json().catch(() => ({}));
      if (!chRes.ok) {
        throw new Error(
          ch.message ||
            (locale === 'zh-CN' || locale === 'zh-TW'
              ? '系统中尚未注册任何通行密钥（Passkey）。请先使用管理员邮箱与密码登录，在「用户与身份目录」中创建并绑定 Passkey。'
              : 'No Passkeys are registered yet. Sign in with your email and password first, then register a Passkey in Identity Directory.')
        );
      }

      const assertion = await authenticateBrowserPasskey(ch);
      const authRes = await fetch('/api/auth/passkey/authenticate', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        cache: 'no-store',
        body: JSON.stringify({
          ...assertion,
          clientId,
        }),
      });
      const data = await authRes.json().catch(() => ({}));
      if (!authRes.ok) {
        if (authRes.status === 403 && data.error === 'email_verification_required' && data.email) {
          setLocalVerifyChallenge({
            email: data.email,
            expiresInSec: data.expiresInSec,
            cooldownSec: data.cooldownSec,
            retryAfterSec: data.retryAfterSec,
            message: data.message,
          });
          setVerifyCodeInput('');
          setResendCooldownSec(
            typeof data.retryAfterSec === 'number' && data.retryAfterSec > 0
              ? data.retryAfterSec
              : data.cooldownSec || DEFAULT_EMAIL_VERIFICATION_COOLDOWN_SEC
          );
          return;
        }
        throw new Error(data.message || 'Passkey sign-in failed');
      }
      onAuthCompleted?.(data);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Passkey authentication failed');
    } finally {
      setWorking(false);
    }
  }

  async function handleStartDeviceFlow() {
    setLocalError(null);
    setWorking(true);
    try {
      const res = await fetch('/oauth/device_authorization', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        cache: 'no-store',
        body: JSON.stringify({ client_id: clientId }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Failed to start Device Flow');
      setDeviceSession(data);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Failed to start Device Flow');
    } finally {
      setWorking(false);
    }
  }

  async function handlePollDevice() {
    if (!deviceSession) return;
    setLocalError(null);
    setWorking(true);
    try {
      const pollRes = await fetch('/api/oauth/device/poll', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        cache: 'no-store',
        body: JSON.stringify({ deviceCode: deviceSession.device_code }),
      });
      const data = await pollRes.json().catch(() => ({}));
      if (!pollRes.ok) {
        throw new Error(
          data.message ||
            (locale === 'zh-CN' || locale === 'zh-TW'
              ? '设备码尚未被已登录账户批准，请先在已登录终端授权后再检查状态。'
              : 'Authorization is still pending. Approve this user code from an authenticated session first.')
        );
      }
      setDeviceSession({ ...deviceSession, approved: true });
      onAuthCompleted?.(data);
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Device authorization failed');
    } finally {
      setWorking(false);
    }
  }

  const inputClass = `w-full min-h-[40px] px-3 py-2 text-sm ${radius.control} border ${
    isDarkSurface
      ? 'border-slate-700 bg-slate-900/90 text-slate-100 placeholder:text-slate-500'
      : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100'
  }`;

  const mutedTextClass = isDarkSurface ? 'text-slate-400' : 'text-slate-600 dark:text-slate-400';
  const labelTextClass = isDarkSurface ? 'text-slate-300' : 'text-slate-700 dark:text-slate-300';
  const socialBtnClass = `w-full min-h-[40px] px-3 py-2 ${radius.control} border text-sm font-medium flex items-center justify-center gap-2 transition-colors disabled:opacity-50 ${
    isDarkSurface
      ? 'border-slate-700 bg-slate-900/70 hover:bg-slate-800 text-slate-100'
      : 'border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/70 hover:bg-slate-50 dark:hover:bg-slate-800/80 text-slate-800 dark:text-slate-100'
  }`;

  const heroPanel = (
    <div className="wm-hero-panel md:col-span-5 p-6 sm:p-7 text-white flex flex-col justify-between gap-6">
      <div className="space-y-4">
        <div className="inline-flex items-center gap-2.5">
          {resolvedTheme.logoUrl ? (
            <img
              src={resolvedTheme.logoUrl}
              alt={resolvedTheme.brandTitle}
              className="h-8 max-w-[140px] object-contain"
            />
          ) : (
            <BrandMark className="w-8 h-8" />
          )}
          <span className="font-display text-sm font-semibold tracking-tight text-white/95">
            {resolvedTheme.brandTitle || 'wimotek/Oauth'}
          </span>
        </div>

        <div className="space-y-2.5 pt-2">
          <h3 className="font-display text-xl font-bold tracking-tight leading-snug text-balance">
            {resolvedTheme.heroTitle}
          </h3>
          <p className="text-xs leading-relaxed text-white/80">
            {resolvedTheme.heroSubtitle}
          </p>
        </div>
      </div>

      <div className="pt-4 border-t border-white/15 flex items-center justify-between gap-2 flex-wrap text-[11px] font-mono text-white/75">
        <span>OIDC 1.0 · PKCE</span>
        <span>RS256</span>
      </div>
    </div>
  );

  const cardBody = (
    <div
      data-wimotek-login-card=""
      className={`relative overflow-hidden ${
        isSplit
          ? 'md:col-span-7 p-6 sm:p-7'
          : isMinimal
            ? `w-full ${compact ? 'max-w-sm' : 'max-w-[440px]'} mx-auto p-4 sm:p-6`
            : `w-full ${compact ? 'max-w-sm' : 'max-w-[440px]'} mx-auto bg-white dark:bg-[#111827] border ${
                isDarkSurface ? 'border-slate-800' : 'border-slate-200 dark:border-slate-800'
              } ${radius.card} shadow-sm p-6 sm:p-7`
      } transition-colors`}
    >
      {isAuthenticating && (
        <div
          aria-hidden="true"
          className="absolute inset-x-0 top-0 h-1 bg-indigo-100/80 dark:bg-indigo-950/60 overflow-hidden"
        >
          <div className="h-full w-1/2 bg-indigo-600 dark:bg-indigo-400 animate-[pulse_1.1s_ease-in-out_infinite] translate-x-1/2 rounded-full" />
        </div>
      )}

      {/* Header */}
      <div className="flex flex-col items-center text-center mb-5">
        {!isSplit &&
          (resolvedTheme.logoUrl ? (
            <img
              src={resolvedTheme.logoUrl}
              alt={resolvedTheme.brandTitle}
              className="h-10 max-w-[160px] object-contain mb-3.5"
            />
          ) : (
            <BrandMark className="w-10 h-10 mb-3.5" />
          ))}
        <h2 className="text-xl font-semibold tracking-tight i18n-safe text-balance leading-snug">
          {headingText}
        </h2>
        <p className={`mt-1 text-xs sm:text-sm ${mutedTextClass} i18n-safe leading-relaxed`}>
          {subtitleText}
        </p>
      </div>

      {/* Inline Email Verification Step */}
      {activeVerifyChallenge ? (
        <div className="mt-4 space-y-3.5">
          <div className="flex items-center justify-between gap-2">
            <button
              type="button"
              onClick={exitEmailVerification}
              className={`inline-flex items-center gap-1 text-xs font-medium ${mutedTextClass} hover:text-slate-900 dark:hover:text-white transition-colors`}
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>{isZh ? '返回登录' : 'Back to Sign In'}</span>
            </button>
            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-indigo-600 dark:text-indigo-400">
              <Mail className="w-3.5 h-3.5" />
              <span>{isZh ? '邮箱认证' : 'Email Verification'}</span>
            </span>
          </div>

          <div
            className={`p-3.5 ${radius.control} border text-xs space-y-1.5 ${
              isDarkSurface
                ? 'bg-slate-900/70 border-slate-800 text-slate-300'
                : 'bg-slate-50 dark:bg-[#0B0F19] border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300'
            }`}
          >
            <div className="font-semibold text-slate-900 dark:text-white">
              {isZh ? '请先完成邮箱认证后继续' : 'Verify your email to continue'}
            </div>
            <p className={`${mutedTextClass} leading-relaxed`}>
              {isZh ? (
                <>
                  我们已向 <span className="font-mono font-medium text-slate-900 dark:text-white">{activeVerifyChallenge.email}</span> 发送 6 位数字验证码与一次性认证链接（10 分钟内有效）。请检查收件箱或垃圾邮件箱。
                </>
              ) : (
                <>
                  We sent a 6-digit code and one-time verification link to{' '}
                  <span className="font-mono font-medium text-slate-900 dark:text-white">{activeVerifyChallenge.email}</span>{' '}
                  (valid for 10 minutes). Check your inbox or spam folder.
                </>
              )}
            </p>
          </div>

          <form onSubmit={handleVerifyEmailSubmit} className="space-y-3">
            <div>
              <label
                htmlFor={`verify-email-code-${scopeUid}`}
                className={`block text-xs font-medium ${labelTextClass} mb-1`}
              >
                {isZh ? '6 位邮箱认证码' : '6-Digit Verification Code'}
              </label>
              <input
                id={`verify-email-code-${scopeUid}`}
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={6}
                value={verifyCodeInput}
                disabled={working}
                onChange={(e) => {
                  setVerifyCodeInput(e.target.value.replace(/\D/g, '').slice(0, 6));
                  clearErrors();
                }}
                placeholder="000000"
                className={`${inputClass} font-mono text-center text-base tracking-[0.35em] tabular-nums focus:outline-none focus:border-indigo-500 dark:focus:border-indigo-400 focus:ring-2 focus:ring-indigo-500/20`}
              />
            </div>

            <button
              type="submit"
              disabled={working || verifyCodeInput.trim().length !== 6}
              className={`wm-primary-btn w-full min-h-[42px] px-4 py-2 ${radius.control} text-sm font-medium flex items-center justify-center gap-2 transition-all disabled:opacity-60`}
            >
              {working ? <Loader2 className="w-4 h-4 shrink-0 animate-spin" /> : <CheckCircle2 className="w-4 h-4 shrink-0" />}
              <span>
                {working
                  ? isZh
                    ? '正在校验邮箱认证码...'
                    : 'Verifying email...'
                  : isZh
                    ? '验证邮箱并继续'
                    : 'Verify Email & Continue'}
              </span>
            </button>
          </form>

          <div className="flex items-center justify-between gap-2 text-xs pt-1">
            <span className={mutedTextClass}>
              {isZh ? '没有收到认证邮件？' : "Didn't receive the email?"}
            </span>
            <button
              type="button"
              disabled={resendCooldownSec > 0 || working}
              onClick={() => void handleResendVerificationEmail()}
              className="inline-flex items-center gap-1 font-medium wm-accent-text hover:opacity-80 disabled:opacity-50 disabled:cursor-not-allowed tabular-nums"
            >
              <RefreshCw className="w-3 h-3" />
              <span>
                {resendCooldownSec > 0
                  ? isZh
                    ? `${resendCooldownSec}s 后可重发`
                    : `Resend in ${resendCooldownSec}s`
                  : isZh
                    ? '重新发送认证邮件'
                    : 'Resend Verification'}
              </span>
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* Multi-Auth Mode Switcher */}
          {availableTabs.length > 1 && (
            <div
              role="tablist"
              aria-label="Authentication methods"
              className={`mt-4 grid grid-cols-2 sm:grid-cols-4 gap-1 p-1 ${radius.control} ${
                isDarkSurface ? 'bg-slate-800/80' : 'bg-slate-100 dark:bg-slate-800/80'
              }`}
            >
              {availableTabs.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeMode === tab.id}
                  onClick={() => {
                    setMode(tab.id);
                    setLocalError(null);
                    setLocalInfo(null);
                  }}
                  className={`px-2 py-1.5 text-[11px] font-medium ${radius.control} transition-colors truncate ${
                    activeMode === tab.id
                      ? isDarkSurface
                        ? 'bg-slate-900 text-white shadow-xs'
                        : 'bg-white dark:bg-[#111827] text-slate-900 dark:text-white shadow-xs'
                      : isDarkSurface
                        ? 'text-slate-400 hover:text-white'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          )}

          {/* Mode 1: Argon2id Email + Password (Forgot Password Reset) */}
          {activeMode === 'password' && policy.enablePasswordArgon2id && passwordSubMode === 'forgot' && (
            <div className="mt-4 space-y-3">
              <div className={`text-xs leading-relaxed ${mutedTextClass}`}>
                {isZh
                  ? '输入注册邮箱完成人机验证后，我们会发送 6 位重置验证码（10 分钟有效，防恶意刷邮件保护已开启）。'
                  : 'Enter your account email and complete human verification to receive a 6-digit password reset code.'}
              </div>

              {smtpConfigured === false && (
                <div className="p-2.5 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/60 flex items-start gap-2 text-[11px] text-amber-800 dark:text-amber-300 leading-relaxed">
                  <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                  <span>
                    {isZh
                      ? '当前尚未配置 SMTP 邮件服务器，无法发送密码重置邮件。请管理员前往后台「风控与邮件服务 → SMTP 邮件服务器」完成配置。'
                      : 'SMTP mail server is not configured yet. An administrator must configure SMTP in Risk Control & SMTP before password reset emails can be sent.'}
                  </span>
                </div>
              )}

              <form onSubmit={handleRequestPasswordReset} noValidate className="space-y-3">
                <div>
                  <label htmlFor={`hosted-forgot-email-${scopeUid}`} className={`block text-xs font-medium ${labelTextClass} mb-1 i18n-safe`}>
                    {t.emailLabel}
                  </label>
                  <input
                    ref={emailInputRef}
                    id={`hosted-forgot-email-${scopeUid}`}
                    type="email"
                    value={email}
                    disabled={isAuthenticating}
                    onChange={(e) => {
                      setEmail(e.target.value);
                      clearErrors();
                    }}
                    placeholder="you@example.com"
                    autoComplete="email"
                    className={`${inputClass} focus:outline-none focus:border-indigo-500 dark:focus:border-indigo-400 focus:ring-2 focus:ring-indigo-500/20 transition-colors`}
                  />
                </div>

                {policy.captchaProvider !== 'none' && (
                  <label
                    className={`flex items-center justify-between gap-3 px-3 py-2 ${radius.control} border text-xs cursor-pointer transition-colors ${
                      fieldError === 'captcha'
                        ? 'border-red-400 dark:border-red-500 ring-2 ring-red-500/15 bg-red-50/40 dark:bg-red-950/20 text-red-700 dark:text-red-300'
                        : isDarkSurface
                          ? 'border-slate-700 bg-slate-900/60 text-slate-300'
                          : 'border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/60 text-slate-700 dark:text-slate-300'
                    }`}
                  >
                    <span className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={captchaVerified}
                        disabled={isAuthenticating}
                        onChange={(e) => {
                          setCaptchaVerified(e.target.checked);
                          clearErrors();
                        }}
                        className="w-4 h-4 rounded border-slate-300 text-indigo-600"
                      />
                      <span>
                        {captchaVerified
                          ? isZh ? '已完成人机验证' : 'Human verified'
                          : isZh ? '点击完成人机验证' : 'Verify you are human'}
                      </span>
                    </span>
                    <span className="text-[10px] font-mono text-slate-400">
                      {policy.captchaProvider === 'turnstile' ? 'Cloudflare Turnstile' : 'hCaptcha'}
                    </span>
                  </label>
                )}

                <button
                  type="submit"
                  disabled={isAuthenticating || resetCooldownSec > 0}
                  className={`wm-primary-btn w-full min-h-[40px] px-4 py-2 ${radius.control} text-sm font-medium flex items-center justify-center gap-2 disabled:opacity-65`}
                >
                  {working ? <Loader2 className="w-4 h-4 shrink-0 animate-spin" /> : <Mail className="w-4 h-4 shrink-0" />}
                  <span>
                    {resetCooldownSec > 0
                      ? isZh
                        ? `${resetCooldownSec}s 后可重新发送`
                        : `Resend in ${resetCooldownSec}s`
                      : resetSent
                        ? isZh
                          ? '重新发送重置码'
                          : 'Resend Reset Code'
                        : isZh
                          ? '发送 6 位重置验证码'
                          : 'Send 6-Digit Reset Code'}
                  </span>
                </button>
              </form>

              {resetSent && (
                <form
                  onSubmit={handleConfirmPasswordReset}
                  className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-slate-800 space-y-2.5 text-xs"
                >
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    value={resetCodeInput}
                    onChange={(e) => setResetCodeInput(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    placeholder={isZh ? '输入 6 位重置码' : '6-digit reset code'}
                    aria-label="6-digit reset code"
                    className={`w-full min-h-[38px] px-3 py-1.5 font-mono text-sm tabular-nums ${radius.control} border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900`}
                  />
                  <input
                    type="password"
                    value={resetNewPassword}
                    onChange={(e) => setResetNewPassword(e.target.value)}
                    placeholder={isZh ? '新密码（至少 8 位）' : 'New password (min 8 chars)'}
                    autoComplete="new-password"
                    className={`w-full min-h-[38px] px-3 py-1.5 text-sm ${radius.control} border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900`}
                  />
                  <input
                    type="password"
                    value={resetConfirmPassword}
                    onChange={(e) => setResetConfirmPassword(e.target.value)}
                    placeholder={isZh ? '确认新密码' : 'Confirm new password'}
                    autoComplete="new-password"
                    className={`w-full min-h-[38px] px-3 py-1.5 text-sm ${radius.control} border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900`}
                  />
                  <button
                    type="submit"
                    disabled={working}
                    className={`wm-primary-btn w-full min-h-[38px] px-3 py-1.5 ${radius.control} font-medium disabled:opacity-65`}
                  >
                    {isZh ? '确认重置密码' : 'Reset Password'}
                  </button>
                </form>
              )}

              <div className="flex items-center justify-between text-xs pt-1">
                <button
                  type="button"
                  onClick={() => {
                    setPasswordSubMode('signin');
                    setResetSent(false);
                    clearErrors();
                  }}
                  className="inline-flex items-center gap-1 font-medium wm-accent-text hover:opacity-80"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>{isZh ? '返回密码登录' : 'Back to Sign In'}</span>
                </button>
                <span className="text-[11px] text-slate-400">
                  {isZh ? '60s 冷却 · 每小时限 5 次' : '60s cooldown · max 5/hr'}
                </span>
              </div>
            </div>
          )}

          {/* Mode 1: Argon2id Email + Password (Sign In / Register) */}
          {activeMode === 'password' && policy.enablePasswordArgon2id && passwordSubMode !== 'forgot' && (
            <form onSubmit={handleSubmitPassword} noValidate className="mt-4 space-y-3">
              {passwordSubMode === 'register' && (
                <div>
                  <label htmlFor={`hosted-register-name-${scopeUid}`} className={`block text-xs font-medium ${labelTextClass} mb-1 i18n-safe`}>
                    {isZh ? '显示名称（可选）' : 'Display Name (Optional)'}
                  </label>
                  <input
                    id={`hosted-register-name-${scopeUid}`}
                    type="text"
                    value={displayName}
                    disabled={isAuthenticating}
                    onChange={(e) => {
                      setDisplayName(e.target.value);
                      clearErrors();
                    }}
                    placeholder={isZh ? '例如：张明' : 'e.g. Alex Chen'}
                    autoComplete="name"
                    className={`${inputClass} focus:outline-none focus:border-indigo-500 dark:focus:border-indigo-400 focus:ring-2 focus:ring-indigo-500/20 transition-colors`}
                  />
                </div>
              )}
          <div>
            <label htmlFor={`hosted-login-email-${scopeUid}`} className={`block text-xs font-medium ${labelTextClass} mb-1 i18n-safe`}>
              {t.emailLabel}
            </label>
            <input
              ref={emailInputRef}
              id={`hosted-login-email-${scopeUid}`}
              type="email"
              value={email}
              disabled={isAuthenticating}
              aria-invalid={fieldError === 'email' ? true : undefined}
              onChange={(e) => {
                setEmail(e.target.value);
                clearErrors();
              }}
              placeholder="you@example.com"
              autoComplete="username"
              className={`${inputClass} focus:outline-none transition-colors ${
                fieldError === 'email'
                  ? 'border-red-400 dark:border-red-500 ring-2 ring-red-500/20'
                  : 'focus:border-indigo-500 dark:focus:border-indigo-400 focus:ring-2 focus:ring-indigo-500/20'
              }`}
            />
          </div>

          <div>
            <label htmlFor={`hosted-login-password-${scopeUid}`} className={`block text-xs font-medium ${labelTextClass} mb-1 i18n-safe`}>
              {t.passwordLabel}
            </label>
            <div className="relative">
              <input
                ref={passwordInputRef}
                id={`hosted-login-password-${scopeUid}`}
                type={showPassword ? 'text' : 'password'}
                value={password}
                disabled={isAuthenticating}
                aria-invalid={fieldError === 'password' ? true : undefined}
                onChange={(e) => {
                  setPassword(e.target.value);
                  clearErrors();
                }}
                autoComplete="current-password"
                placeholder="••••••••••••"
                className={`${inputClass} pr-10 focus:outline-none transition-colors ${
                  fieldError === 'password'
                    ? 'border-red-400 dark:border-red-500 ring-2 ring-red-500/20'
                    : 'focus:border-indigo-500 dark:focus:border-indigo-400 focus:ring-2 focus:ring-indigo-500/20'
                }`}
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                disabled={isAuthenticating}
                aria-label={
                  showPassword
                    ? isZh
                      ? '隐藏密码'
                      : 'Hide password'
                    : isZh
                      ? '显示密码'
                      : 'Show password'
                }
                aria-pressed={showPassword}
                className="absolute right-2 top-1/2 -translate-y-1/2 p-1.5 rounded-md text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 transition-colors"
              >
                {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
              </button>
            </div>
          </div>

          {passwordSubMode === 'register' && policy.requireEmailVerification !== false && (
            smtpConfigured === false ? (
              <div className="p-2.5 rounded-lg bg-amber-50 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-900/60 flex items-start gap-2 text-[11px] text-amber-800 dark:text-amber-300 leading-relaxed">
                <AlertCircle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                <span>
                  {isZh
                    ? '当前尚未配置 SMTP 邮件服务器，无法发送注册邮箱验证码。请管理员前往后台「风控与邮件服务 → SMTP 邮件服务器」完成配置后再开放注册。'
                    : 'SMTP mail server is not configured yet. An administrator must configure SMTP in Risk Control & SMTP before new users can register.'}
                </span>
              </div>
            ) : (
              <p className={`text-[11px] leading-relaxed ${mutedTextClass}`}>
                {isZh
                  ? '注册后将向该邮箱发送 6 位认证码与验证链接，需完成邮箱认证后方可登录。'
                  : 'A 6-digit verification code and confirmation link will be sent to verify your email before sign-in.'}
              </p>
            )
          )}

          {policy.captchaProvider !== 'none' && (
            <label
              className={`flex items-center justify-between gap-3 px-3 py-2 ${radius.control} border text-xs cursor-pointer transition-colors ${
                fieldError === 'captcha'
                  ? 'border-red-400 dark:border-red-500 ring-2 ring-red-500/15 bg-red-50/40 dark:bg-red-950/20 text-red-700 dark:text-red-300'
                  : isDarkSurface
                    ? 'border-slate-700 bg-slate-900/60 text-slate-300'
                    : 'border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/60 text-slate-700 dark:text-slate-300'
              }`}
            >
              <span className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={captchaVerified}
                  disabled={isAuthenticating}
                  onChange={(e) => {
                    setCaptchaVerified(e.target.checked);
                    clearErrors();
                  }}
                  className="w-4 h-4 rounded border-slate-300 text-indigo-600"
                />
                <span>
                  {captchaVerified
                    ? isZh
                      ? '已完成人机验证'
                      : 'Human verified'
                    : isZh
                      ? '点击完成人机验证'
                      : 'Verify you are human'}
                </span>
              </span>
              <span className="text-[10px] font-mono text-slate-400">
                {policy.captchaProvider === 'turnstile' ? 'Cloudflare Turnstile' : 'hCaptcha'}
              </span>
            </label>
          )}

          <button
            type="submit"
            disabled={isAuthenticating}
            aria-busy={isPasswordBusy}
            className={`wm-primary-btn w-full min-h-[42px] px-4 py-2 ${radius.control} text-sm font-medium flex items-center justify-center gap-2 transition-all disabled:opacity-75 shadow-xs`}
          >
            {isPasswordBusy ? (
              <Loader2 className="w-4 h-4 shrink-0 animate-spin" />
            ) : passwordSubMode === 'register' ? (
              <UserPlus className="w-4 h-4 shrink-0" />
            ) : (
              <KeyRound className="w-4 h-4 shrink-0" />
            )}
            <span className="i18n-safe">
              {isPasswordBusy
                ? passwordSubMode === 'register'
                  ? isZh
                    ? '正在创建账号...'
                    : 'Creating account...'
                  : passwordBusyLabel
                : passwordSubMode === 'register'
                  ? policy.requireEmailVerification !== false
                    ? isZh
                      ? '注册并发送邮箱认证'
                      : 'Register & Verify Email'
                    : isZh
                      ? '注册账号'
                      : 'Create Account'
                  : t.signInButton}
            </span>
          </button>

          <div className="flex items-center justify-between gap-2 pt-1 text-xs">
            {passwordSubMode === 'register' ? (
              <>
                <span className={mutedTextClass}>
                  {isZh ? '已有账号？' : 'Already have an account?'}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setPasswordSubMode('signin');
                    clearErrors();
                  }}
                  className="font-medium wm-accent-text hover:opacity-80 transition-opacity"
                >
                  {isZh ? '返回登录' : 'Sign In'}
                </button>
              </>
            ) : (
              <>
                <button
                  type="button"
                  onClick={() => {
                    setPasswordSubMode('forgot');
                    setResetSent(false);
                    clearErrors();
                  }}
                  className="font-medium wm-accent-text hover:opacity-80 transition-opacity"
                >
                  {isZh ? '忘记密码？' : 'Forgot password?'}
                </button>
                <span className="text-[11px] text-slate-400">
                  {isZh ? '防暴力破解已开启' : 'Brute-force protected'}
                </span>
              </>
            )}
          </div>
        </form>
      )}

      {/* Mode 2: Passwordless Email OTP */}
      {activeMode === 'email_otp' && policy.enableEmailOtpMagicLink && (
        <div className="mt-4 space-y-3">
          <form onSubmit={handleSendOtp} className="space-y-2.5">
            <div>
              <label htmlFor={`otp-email-${scopeUid}`} className={`block text-xs font-medium ${labelTextClass} mb-1`}>
                {t.emailLabel}
              </label>
              <input
                id={`otp-email-${scopeUid}`}
                type="email"
                required
                value={email}
                onChange={(e) => {
                  setEmail(e.target.value);
                  clearErrors();
                }}
                placeholder="you@example.com"
                className={inputClass}
              />
            </div>

            {policy.captchaProvider !== 'none' && (
              <label
                className={`flex items-center justify-between gap-3 px-3 py-2 ${radius.control} border text-xs cursor-pointer transition-colors ${
                  fieldError === 'captcha'
                    ? 'border-red-400 dark:border-red-500 ring-2 ring-red-500/15 bg-red-50/40 dark:bg-red-950/20 text-red-700 dark:text-red-300'
                    : isDarkSurface
                      ? 'border-slate-700 bg-slate-900/60 text-slate-300'
                      : 'border-slate-200 dark:border-slate-700 bg-slate-50/70 dark:bg-slate-900/60 text-slate-700 dark:text-slate-300'
                }`}
              >
                <span className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={captchaVerified}
                    disabled={working}
                    onChange={(e) => {
                      setCaptchaVerified(e.target.checked);
                      clearErrors();
                    }}
                    className="w-4 h-4 rounded border-slate-300 text-indigo-600"
                  />
                  <span>
                    {captchaVerified
                      ? isZh ? '已完成人机验证' : 'Human verified'
                      : isZh ? '点击完成人机验证' : 'Verify you are human'}
                  </span>
                </span>
                <span className="text-[10px] font-mono text-slate-400">
                  {policy.captchaProvider === 'turnstile' ? 'Cloudflare Turnstile' : 'hCaptcha'}
                </span>
              </label>
            )}

            <button
              type="submit"
              disabled={working || otpCooldownSec > 0}
              aria-busy={working}
              className={`wm-primary-btn w-full min-h-[40px] px-4 py-2 ${radius.control} text-sm font-medium flex items-center justify-center gap-2 disabled:opacity-70`}
            >
              {working ? <Loader2 className="w-4 h-4 shrink-0 animate-spin" /> : <Mail className="w-4 h-4 shrink-0" />}
              <span>
                {otpCooldownSec > 0
                  ? isZh
                    ? `${otpCooldownSec}s 后可重新发送`
                    : `Resend in ${otpCooldownSec}s`
                  : working
                    ? isZh
                      ? '正在发送验证码...'
                      : 'Sending code...'
                    : isZh
                      ? '发送 6 位验证码与魔法链接'
                      : 'Send 6-Digit OTP & Magic Link'}
              </span>
            </button>
            <div className="text-[11px] text-slate-400 text-center">
              {isZh
                ? '已启用防刷保护：60s 冷却 · 单邮箱 5 次/小时 · 单 IP 10 次/小时'
                : 'Anti-abuse active: 60s cooldown · 5/hr per email · 10/hr per IP'}
            </div>
          </form>

          {otpSent && (
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#0B0F19] border border-slate-200 dark:border-slate-800 space-y-2.5 text-xs">
              <div className={mutedTextClass}>
                {isZh
                  ? '6 位验证码已发送至您的邮箱（5 分钟内有效，连续输错 5 次自动作废）。'
                  : 'A 6-digit verification code has been sent to your email (valid for 5 minutes; locked after 5 wrong attempts).'}
              </div>
              <div className="flex gap-2">
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  value={otpInput}
                  onChange={(e) => setOtpInput(e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="6-digit OTP"
                  aria-label="6-digit email OTP"
                  className={`flex-1 min-w-0 min-h-[36px] px-3 py-1 font-mono text-sm tabular-nums ${radius.control} border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900`}
                />
                <button
                  type="button"
                  onClick={handleVerifyOtp}
                  disabled={working}
                  className={`wm-primary-btn px-3 py-1.5 ${radius.control} font-medium whitespace-nowrap`}
                >
                  {isZh ? '验证并登录' : 'Verify OTP'}
                </button>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Mode 3: Passkeys (WebAuthn / FIDO2) */}
      {activeMode === 'passkey' && policy.enablePasskeysWebAuthn && (
        <div className="mt-4 space-y-3">
          <div className="text-left">
            <label htmlFor={`passkey-email-${scopeUid}`} className={`block text-xs font-medium ${labelTextClass} mb-1`}>
              {t.emailLabel} ({locale === 'zh-CN' || locale === 'zh-TW' ? '可选' : 'Optional'})
            </label>
            <input
              id={`passkey-email-${scopeUid}`}
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="admin@company.com"
              autoComplete="username webauthn"
              className={inputClass}
            />
          </div>
          <div
            className={`p-3.5 ${radius.control} border text-center space-y-1.5 ${
              isDarkSurface
                ? 'bg-slate-900/70 border-slate-800'
                : 'bg-slate-50 dark:bg-[#0B0F19] border-slate-200 dark:border-slate-800'
            }`}
          >
            <Fingerprint className="w-7 h-7 mx-auto wm-accent-text" />
            <div className="text-xs font-medium">
              {locale === 'zh-CN' || locale === 'zh-TW'
                ? 'WebAuthn / FIDO2 通行密钥认证'
                : 'Phishing-Resistant Passkey (WebAuthn / FIDO2)'}
            </div>
            <p className={`text-[11px] ${mutedTextClass} leading-relaxed`}>
              {locale === 'zh-CN' || locale === 'zh-TW'
                ? '仅支持已在后台「用户与身份目录」中注册并保存公钥的 Passkey，通过硬件签名校验身份。'
                : 'Requires a Passkey registered and saved in Identity Directory. Verified cryptographically via WebAuthn.'}
            </p>
          </div>
          <button
            type="button"
            onClick={handlePasskeySignIn}
            disabled={working}
            className={`wm-primary-btn w-full min-h-[42px] px-4 py-2 ${radius.control} text-sm font-medium flex items-center justify-center gap-2 disabled:opacity-60`}
          >
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>
              {working
                ? locale === 'zh-CN' || locale === 'zh-TW'
                  ? '正在校验 Passkey...'
                  : 'Verifying Passkey...'
                : locale === 'zh-CN' || locale === 'zh-TW'
                  ? '使用已注册 Passkey 登录'
                  : 'Sign in with Registered Passkey'}
            </span>
          </button>
        </div>
      )}

      {/* Mode 4: OAuth 2.0 Device Flow (RFC 8628) */}
      {activeMode === 'device' && policy.enableDeviceFlowRfc8628 && (
        <div className="mt-4 space-y-3">
          {!deviceSession ? (
            <button
              type="button"
              onClick={handleStartDeviceFlow}
              disabled={working}
              className={`wm-primary-btn w-full min-h-[42px] px-4 py-2 ${radius.control} text-sm font-medium flex items-center justify-center gap-2`}
            >
              <Smartphone className="w-4 h-4 shrink-0" />
              <span>Generate Device Code (RFC 8628)</span>
            </button>
          ) : (
            <div
              className={`p-4 ${radius.control} border text-center space-y-2.5 ${
                isDarkSurface
                  ? 'bg-slate-900/70 border-slate-800'
                  : 'bg-slate-50 dark:bg-[#0B0F19] border-slate-200 dark:border-slate-800'
              }`}
            >
              <div className="text-[11px] text-slate-500">
                {locale === 'zh-CN' || locale === 'zh-TW'
                  ? '请在已登录设备打开验证地址并输入下方授权码'
                  : 'Approve this code on an already signed-in device'}
              </div>
              <div className="font-mono text-2xl font-bold tracking-widest tabular-nums">
                {deviceSession.user_code}
              </div>
              <div className="text-[11px] font-mono text-slate-500 truncate">{deviceSession.verification_uri}</div>
              {deviceSession.approved ? (
                <div className="inline-flex items-center gap-1.5 text-xs text-emerald-600 dark:text-emerald-400 font-medium">
                  <CheckCircle2 className="w-4 h-4" /> Approved &amp; Tokens Issued
                </div>
              ) : (
                <button
                  type="button"
                  onClick={handlePollDevice}
                  disabled={working}
                  className={`wm-primary-btn w-full min-h-[38px] px-3 py-1.5 ${radius.control} text-xs font-medium`}
                >
                  {working
                    ? locale === 'zh-CN' || locale === 'zh-TW'
                      ? '检查授权状态...'
                      : 'Checking approval...'
                    : locale === 'zh-CN' || locale === 'zh-TW'
                      ? '检查设备授权状态'
                      : 'Check Approval Status'}
                </button>
              )}
            </div>
          )}
        </div>
      )}

        </>
      )}

      {localInfo && !localError && !errorMessage && (
        <div
          role="status"
          className={`mt-3 flex items-start gap-2 text-xs text-emerald-700 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-900/60 ${radius.control} px-3 py-2 leading-relaxed`}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
          <span className="i18n-safe">{localInfo}</span>
        </div>
      )}

      {(localError || errorMessage) && (
        <div
          role="alert"
          className={`mt-3 flex items-start gap-2 text-xs text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/60 ${radius.control} px-3 py-2 leading-relaxed`}
        >
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span className="i18n-safe">{localError || errorMessage}</span>
        </div>
      )}

      {/* Notice when all first-party auth methods and social connectors are disabled */}
      {!activeVerifyChallenge && activeMode === null && enabledCount === 0 && (
        <div
          className={`mt-4 p-3.5 ${radius.control} border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 text-xs text-amber-800 dark:text-amber-300 text-center leading-relaxed`}
        >
          {resolvedTheme.oauthIdpOnly
            ? locale === 'zh-CN' || locale === 'zh-TW'
              ? '当前应用已开启「仅 OAuth IdP 登录」，但所有第一方登录方式均已关闭。请在「认证与风控策略」中至少开启一种第一方登录方式（如密码、邮箱验证码或 Passkey）。'
              : 'OAuth IdP-Only mode is enabled for this application, but all first-party auth methods are disabled. Enable at least one method in Auth & Risk Policy.'
            : locale === 'zh-CN' || locale === 'zh-TW'
              ? '所有第一方登录方式与社交连接器均已关闭。请在「认证与风控策略」或「社交连接器」中至少开启一种登录方式。'
              : 'All first-party authentication methods and social connectors are disabled. Enable at least one method in Auth & Risk Policy or Social Connectors.'}
        </div>
      )}

      {/* Divider (only when both first-party auth and social connectors are active) */}
      {!activeVerifyChallenge && activeMode !== null && enabledCount > 0 && (
        <div className="relative my-5">
          <div className="absolute inset-0 flex items-center" aria-hidden="true">
            <div className={`w-full border-t ${isDarkSurface ? 'border-slate-800' : 'border-slate-200 dark:border-slate-800'}`} />
          </div>
          <div className="relative flex justify-center">
            <span className="wm-divider-chip bg-white dark:bg-[#111827] px-3 text-xs text-slate-500 dark:text-slate-400 i18n-safe">
              {t.orContinueWith}
            </span>
          </div>
        </div>
      )}

      {/* Adaptive Social Connectors Zone */}
      {activeVerifyChallenge ? null : enabledCount === 0 ? (
        activeMode !== null && !resolvedTheme.oauthIdpOnly ? (
          <p className={`text-xs text-center ${mutedTextClass} mt-4 py-2 i18n-safe leading-relaxed`}>
            {t.noConnectorsEnabled}
          </p>
        ) : null
      ) : (
        <div className="space-y-2">
          <div className={`grid ${resolvedTheme.socialLayout === 'grid' ? 'grid-cols-2' : 'grid-cols-1'} gap-2`}>
            {primary.map((conn) => {
              const targetKey = conn.provider === 'custom_oidc' ? conn.id : conn.provider;
              const isConnBusy = busyProvider === targetKey;
              return (
                <button
                  key={conn.id}
                  type="button"
                  onClick={() => onSocialSignIn(targetKey)}
                  disabled={isAuthenticating}
                  aria-busy={isConnBusy}
                  className={socialBtnClass}
                >
                  {isConnBusy ? (
                    <Loader2 className="w-4 h-4 shrink-0 animate-spin" />
                  ) : (
                    <ProviderIcon provider={conn.provider} className="w-4 h-4 shrink-0" />
                  )}
                  <span className="min-w-0 i18n-safe text-center leading-snug truncate">
                    {isConnBusy
                      ? isZh
                        ? `正在跳转至 ${conn.displayName}...`
                        : `Connecting ${conn.displayName}...`
                      : resolvedTheme.socialLayout === 'grid'
                        ? conn.displayName
                        : t.continueWithProvider.replace('{provider}', conn.displayName)}
                  </span>
                </button>
              );
            })}
          </div>

          {overflow.length > 0 && (
            <div className="pt-1">
              {expanded && (
                <div className="grid grid-cols-2 gap-2 mb-2">
                  {overflow.map((conn) => {
                    const targetKey = conn.provider === 'custom_oidc' ? conn.id : conn.provider;
                    const isConnBusy = busyProvider === targetKey;
                    return (
                      <button
                        key={conn.id}
                        type="button"
                        onClick={() => onSocialSignIn(targetKey)}
                        disabled={isAuthenticating}
                        aria-busy={isConnBusy}
                        className={`${socialBtnClass} text-xs`}
                      >
                        {isConnBusy ? (
                          <Loader2 className="w-4 h-4 shrink-0 animate-spin" />
                        ) : (
                          <ProviderIcon provider={conn.provider} className="w-4 h-4 shrink-0" />
                        )}
                        <span className="min-w-0 truncate">
                          {isConnBusy ? (isZh ? '跳转中...' : 'Connecting...') : conn.displayName}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}

              <button
                type="button"
                aria-expanded={expanded}
                onClick={() => setExpanded((v) => !v)}
                className="w-full py-1.5 text-xs font-medium wm-accent-text hover:opacity-80 flex items-center justify-center gap-1.5 transition-opacity"
              >
                <span className="i18n-safe">
                  {expanded ? t.fewerSignInMethods : `${t.moreSignInMethods} (${overflow.length})`}
                </span>
                {expanded ? <ChevronUp className="w-3.5 h-3.5 shrink-0" /> : <ChevronDown className="w-3.5 h-3.5 shrink-0" />}
              </button>
            </div>
          )}
        </div>
      )}

      {/* Quiet protocol footer */}
      <div
        className={`mt-5 pt-3.5 border-t ${
          isDarkSurface ? 'border-slate-800/80' : 'border-slate-100 dark:border-slate-800/80'
        } flex items-center justify-between text-[11px] text-slate-400 dark:text-slate-500 gap-2 flex-wrap`}
      >
        <span>{resolvedTheme.footerText || 'wimotek/Oauth'}</span>
        <span className="font-mono">OIDC · Passkey · OTP</span>
      </div>
    </div>
  );

  return (
    <div
      dir={rtl ? 'rtl' : 'ltr'}
      data-wimotek-login-root=""
      data-wimotek-scope={scopeAttr}
      data-layout={resolvedTheme.layout}
      data-surface={resolvedTheme.surfaceMode}
      className={`w-full ${fontClass} ${isDarkSurface ? 'dark' : ''}`}
    >
      <style>{scopedThemeCss}</style>

      {isSplit ? (
        <div
          className={`w-full max-w-[820px] mx-auto grid grid-cols-1 md:grid-cols-12 overflow-hidden border ${
            isDarkSurface ? 'border-slate-800 bg-[#111827]' : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-[#111827]'
          } ${radius.card} shadow-md`}
        >
          {resolvedTheme.layout === 'split_left' ? (
            <>
              {heroPanel}
              {cardBody}
            </>
          ) : (
            <>
              {cardBody}
              {heroPanel}
            </>
          )}
        </div>
      ) : (
        cardBody
      )}
    </div>
  );
}
