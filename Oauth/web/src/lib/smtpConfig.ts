import type { SmtpConfigDTO, SmtpTlsMode } from '../types';
import { isValidEmailAddress, normalizeEmailAddress } from './emailVerification';

export interface SmtpProviderPreset {
  id: string;
  label: string;
  labelZh: string;
  host: string;
  port: number;
  tlsMode: SmtpTlsMode;
}

export const SMTP_PROVIDER_PRESETS: SmtpProviderPreset[] = [
  { id: 'resend', label: 'Resend', labelZh: 'Resend', host: 'smtp.resend.com', port: 465, tlsMode: 'tls' },
  { id: 'gmail', label: 'Gmail / Workspace', labelZh: 'Gmail / Workspace', host: 'smtp.gmail.com', port: 587, tlsMode: 'starttls' },
  { id: 'qq', label: 'QQ / Exmail', labelZh: 'QQ / 腾讯企业邮', host: 'smtp.exmail.qq.com', port: 465, tlsMode: 'tls' },
  { id: 'aliyun', label: 'Aliyun DirectMail', labelZh: '阿里云邮件推送', host: 'smtpdm.aliyun.com', port: 465, tlsMode: 'tls' },
  { id: 'ses', label: 'AWS SES', labelZh: 'AWS SES', host: 'email-smtp.us-east-1.amazonaws.com', port: 587, tlsMode: 'starttls' },
];

export const DEFAULT_SMTP_CONFIG_DTO: SmtpConfigDTO = {
  enabled: false,
  host: '',
  port: 587,
  username: '',
  hasPassword: false,
  passwordMasked: '',
  fromAddress: '',
  fromName: 'Wimotek OAuth',
  tlsMode: 'starttls',
  source: 'unconfigured',
  configured: false,
  updatedAt: '',
};

const SAFE_SMTP_HOST_RE = /^[a-zA-Z0-9.-]+$/;

export function sanitizeSmtpHeaderValue(raw: unknown, maxLen = 120): string {
  return String(raw ?? '')
    .replace(/[\r\n\0<>]/g, '')
    .trim()
    .slice(0, maxLen);
}

export function normalizeSmtpTlsMode(raw: unknown, port?: number): SmtpTlsMode {
  const clean = String(raw ?? '').trim().toLowerCase();
  if (clean === 'tls' || clean === 'ssl' || clean === 'smtps') return 'tls';
  if (clean === 'none' || clean === 'plain') return 'none';
  if (clean === 'starttls') return 'starttls';
  return port === 465 ? 'tls' : 'starttls';
}

export function defaultPortForTlsMode(tlsMode: SmtpTlsMode): number {
  if (tlsMode === 'tls') return 465;
  if (tlsMode === 'none') return 25;
  return 587;
}

export function sanitizeSmtpPort(raw: unknown, tlsMode: SmtpTlsMode = 'starttls'): number {
  const num = typeof raw === 'number' ? raw : Number(String(raw ?? '').trim());
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < 1 || num > 65535) {
    return defaultPortForTlsMode(tlsMode);
  }
  return num;
}

export function validateSmtpHost(raw: unknown): { valid: boolean; host: string; reason?: string } {
  const host = String(raw ?? '').trim().toLowerCase();
  if (!host) {
    return { valid: false, host: '', reason: 'SMTP server host is required.' };
  }
  if (host.length > 253) {
    return { valid: false, host: '', reason: 'SMTP host exceeds maximum length (253 characters).' };
  }
  if (/[\r\n\0\s/\\:@]/.test(host) || host.includes('://')) {
    return {
      valid: false,
      host: '',
      reason: 'SMTP host must be a bare hostname or IP (e.g. smtp.resend.com) without protocol or port.',
    };
  }
  if (!SAFE_SMTP_HOST_RE.test(host)) {
    return { valid: false, host: '', reason: 'SMTP host contains invalid characters.' };
  }
  if (
    host === '169.254.169.254' ||
    host.startsWith('169.254.') ||
    host === 'metadata.google.internal' ||
    host === 'metadata.goog'
  ) {
    return { valid: false, host: '', reason: 'Cloud metadata addresses are blocked for security.' };
  }
  return { valid: true, host };
}

export interface SmtpUpdateInput {
  enabled?: unknown;
  host?: unknown;
  port?: unknown;
  username?: unknown;
  password?: unknown;
  clearPassword?: unknown;
  fromAddress?: unknown;
  fromName?: unknown;
  tlsMode?: unknown;
}

export interface NormalizedSmtpInput {
  enabled: boolean;
  host: string;
  port: number;
  username: string;
  password?: string;
  clearPassword: boolean;
  fromAddress: string;
  fromName: string;
  tlsMode: SmtpTlsMode;
}

export function validateSmtpConfigInput(
  input: SmtpUpdateInput
): { ok: true; value: NormalizedSmtpInput } | { ok: false; error: string; message: string } {
  const enabled = Boolean(input.enabled);
  const rawHost = String(input.host ?? '').trim();
  const rawFrom = normalizeEmailAddress(input.fromAddress ?? '');
  const rawPort = input.port;
  const parsedPortNum = typeof rawPort === 'number' ? rawPort : Number(String(rawPort ?? '').trim());
  const tlsMode = normalizeSmtpTlsMode(input.tlsMode, Number.isInteger(parsedPortNum) ? parsedPortNum : undefined);

  if (rawPort !== undefined && rawPort !== '' && rawPort !== null) {
    if (!Number.isInteger(parsedPortNum) || parsedPortNum < 1 || parsedPortNum > 65535) {
      return { ok: false, error: 'invalid_smtp_port', message: 'SMTP port must be an integer between 1 and 65535.' };
    }
  }
  const port = sanitizeSmtpPort(rawPort, tlsMode);

  let host = '';
  if (rawHost !== '' || enabled) {
    const hostCheck = validateSmtpHost(rawHost);
    if (!hostCheck.valid) {
      return { ok: false, error: 'invalid_smtp_host', message: hostCheck.reason || 'Invalid SMTP host.' };
    }
    host = hostCheck.host;
  }

  if (rawFrom !== '' || enabled) {
    if (!isValidEmailAddress(rawFrom)) {
      return {
        ok: false,
        error: 'invalid_smtp_from',
        message: 'Sender email address (From) must be a valid email (e.g. auth@yourdomain.com).',
      };
    }
  }

  const username = sanitizeSmtpHeaderValue(input.username ?? '', 254);
  const fromName = sanitizeSmtpHeaderValue(input.fromName ?? '', 80);
  const clearPassword = Boolean(input.clearPassword);
  const password =
    typeof input.password === 'string' && input.password.length > 0 ? input.password.slice(0, 512) : undefined;

  return {
    ok: true,
    value: {
      enabled,
      host,
      port,
      username,
      password,
      clearPassword,
      fromAddress: rawFrom,
      fromName,
      tlsMode,
    },
  };
}

export function maskSmtpPassword(hasPassword: boolean): string {
  return hasPassword ? '••••••••••••' : '';
}

export function formatSmtpFromHeader(fromAddress: string, fromName?: string): string {
  const cleanAddr = normalizeEmailAddress(fromAddress);
  const cleanName = sanitizeSmtpHeaderValue(fromName ?? '', 80).replace(/["\\]/g, '');
  if (!cleanAddr) return '';
  if (!cleanName) return cleanAddr;
  return `${cleanName} <${cleanAddr}>`;
}
