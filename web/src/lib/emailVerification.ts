import type { AuthPolicyConfig } from '../types';

export const DEFAULT_EMAIL_VERIFICATION_TTL_SEC = 600; // 10 minutes
export const DEFAULT_EMAIL_VERIFICATION_COOLDOWN_SEC = 60; // 60 seconds
export const MAX_EMAIL_VERIFICATION_ATTEMPTS = 5;

const SAFE_EMAIL_RE = /^[^\s@\r\n]+@[^\s@\r\n]+\.[^\s@\r\n]{2,}$/;

/**
 * Normalizes and validates an email address against RFC-safe length and header-injection bounds.
 */
export function normalizeEmailAddress(raw: unknown): string {
  return String(raw ?? '').trim().toLowerCase();
}

export function isValidEmailAddress(raw: unknown): boolean {
  const email = normalizeEmailAddress(raw);
  if (!email || email.length > 254) return false;
  if (email.includes('\r') || email.includes('\n')) return false;
  const atIndex = email.indexOf('@');
  if (atIndex <= 0 || atIndex !== email.lastIndexOf('@')) return false;
  if (atIndex > 64) return false;
  return SAFE_EMAIL_RE.test(email);
}

/**
 * Whether user email verification is enforced by AuthPolicyConfig.
 * Defaults to true when omitted so legacy policies stay secure-by-default.
 */
export function isEmailVerificationRequired(policy?: Partial<AuthPolicyConfig> | null): boolean {
  if (!policy || typeof policy.requireEmailVerification !== 'boolean') {
    return true;
  }
  return policy.requireEmailVerification;
}

/**
 * Determines whether an end-user should be blocked from completing sign-in / OAuth authorization
 * until their email address has been verified.
 */
export function shouldBlockUnverifiedUser(params: {
  policy?: Partial<AuthPolicyConfig> | null;
  emailVerified?: boolean | null;
}): boolean {
  if (!isEmailVerificationRequired(params.policy)) {
    return false;
  }
  return params.emailVerified !== true;
}

/**
 * Checks whether a new verification email can be sent for an account under resend cooldown rules.
 */
export function canSendVerificationAgain(
  lastSentAtMs: number | null | undefined,
  nowMs = Date.now(),
  cooldownSec = DEFAULT_EMAIL_VERIFICATION_COOLDOWN_SEC
): { allowed: boolean; retryAfterSec: number } {
  if (!lastSentAtMs || !Number.isFinite(lastSentAtMs) || lastSentAtMs <= 0) {
    return { allowed: true, retryAfterSec: 0 };
  }
  const elapsedSec = Math.floor((nowMs - lastSentAtMs) / 1000);
  if (elapsedSec >= cooldownSec) {
    return { allowed: true, retryAfterSec: 0 };
  }
  return {
    allowed: false,
    retryAfterSec: Math.max(1, cooldownSec - elapsedSec),
  };
}

/**
 * Validates 6-digit verification code format before submission.
 */
export function isValidVerificationCodeFormat(code: string): boolean {
  return /^\d{6}$/.test(String(code || '').trim());
}

/**
 * Masks an email address for safe status display (e.g. a***n@example.com).
 */
export function maskEmailForDisplay(raw: string): string {
  const email = normalizeEmailAddress(raw);
  const atIdx = email.indexOf('@');
  if (atIdx <= 0) return email;
  const local = email.slice(0, atIdx);
  const domain = email.slice(atIdx + 1);
  if (local.length <= 2) {
    return `${local[0] || '*'}*@${domain}`;
  }
  return `${local[0]}${'*'.repeat(Math.min(4, local.length - 2))}${local[local.length - 1]}@${domain}`;
}
