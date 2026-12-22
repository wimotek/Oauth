package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/oauth/internal/auth"
)

const (
	captchaSecretSettingKey = "captcha_secret_enc"

	emailSendCooldown           = 60 * time.Second
	maxEmailSendPerEmailPerHour = 5
	maxEmailSendPerIPPerHour    = 10
	maxCodeVerifyAttempts       = 5
	emailOTPTTL                 = 5 * time.Minute
	passwordResetTTL            = 10 * time.Minute
)

var officialTestCaptchaSecrets = map[string]struct{}{
	"1x0000000000000000000000000000000AA":        {},
	"2x0000000000000000000000000000000AA":        {},
	"3x0000000000000000000000000000000AA":        {},
	"0x0000000000000000000000000000000000000000": {},
}

type adminAuthPolicyDTO struct {
	authPolicyConfig
	HasCaptchaSecret    bool   `json:"hasCaptchaSecret"`
	CaptchaSecretMasked string `json:"captchaSecretMasked"`
}

type passwordResetRecord struct {
	Code     string `json:"code"`
	UserID   string `json:"userId"`
	Email    string `json:"email"`
	IssuedAt int64  `json:"issuedAt"`
}

type emailOTPRecord struct {
	Code       string `json:"code"`
	MagicToken string `json:"magicToken"`
}

func (s *appServer) loadCaptchaSecretFromDBLocked(ctx context.Context) {
	if s.repo != nil {
		if raw, ok, err := s.repo.GetSetting(ctx, captchaSecretSettingKey); err == nil && ok {
			s.captchaSecretEnc = strings.TrimSpace(raw)
			return
		}
	}
	envSecret := strings.TrimSpace(os.Getenv("TURNSTILE_SECRET_KEY"))
	if envSecret == "" {
		envSecret = strings.TrimSpace(os.Getenv("HCAPTCHA_SECRET_KEY"))
	}
	if envSecret != "" {
		if enc, err := s.keys.EncryptSecret(envSecret); err == nil {
			s.captchaSecretEnc = enc
		}
	}
}

func (s *appServer) persistCaptchaSecretLocked() {
	if s.repo == nil {
		return
	}
	_ = s.repo.SetSetting(context.Background(), captchaSecretSettingKey, s.captchaSecretEnc)
}

func (s *appServer) decryptCaptchaSecretLocked() string {
	if strings.TrimSpace(s.captchaSecretEnc) == "" {
		return ""
	}
	plain, err := s.keys.DecryptSecret(s.captchaSecretEnc)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(plain)
}

func (s *appServer) buildAdminPolicyDTOLocked() adminAuthPolicyDTO {
	pol := s.policy
	pol.SessionTtlHours = s.globalSessionTtlHoursLocked()
	hasSecret := strings.TrimSpace(s.captchaSecretEnc) != ""
	masked := ""
	if hasSecret {
		if plain := s.decryptCaptchaSecretLocked(); plain != "" {
			masked = maskSecret(plain)
		} else {
			masked = "••••••••"
		}
	}
	return adminAuthPolicyDTO{
		authPolicyConfig:    pol,
		HasCaptchaSecret:    hasSecret,
		CaptchaSecretMasked: masked,
	}
}

// verifyCaptchaSubmission checks client human-verification flags and performs real server-to-server
// verification against Cloudflare Turnstile or hCaptcha when a non-test Secret Key and client token are provided.
func (s *appServer) verifyCaptchaSubmission(
	ctx context.Context,
	provider string,
	captchaVerified bool,
	captchaToken string,
	secret string,
	remoteIP string,
) (bool, string) {
	if provider == "" || provider == "none" {
		return true, ""
	}
	token := strings.TrimSpace(captchaToken)
	if !captchaVerified && token == "" {
		return false, "Please complete the human verification check before continuing."
	}

	_, isTestSecret := officialTestCaptchaSecrets[secret]
	if secret != "" && !isTestSecret && token != "" {
		verifyURL := "https://api.hcaptcha.com/siteverify"
		if provider == "turnstile" {
			verifyURL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
		}
		form := url.Values{}
		form.Set("secret", secret)
		form.Set("response", token)
		form.Set("remoteip", remoteIP)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, verifyURL, strings.NewReader(form.Encode()))
		if err != nil {
			return false, "Unable to verify human check request."
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		client := &http.Client{Timeout: 6 * time.Second}
		resp, err := client.Do(req)
		if err != nil {
			return false, "Unable to reach human verification provider. Please try again."
		}
		defer resp.Body.Close()

		var result struct {
			Success bool `json:"success"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || resp.StatusCode != http.StatusOK || !result.Success {
			return false, "Human verification failed. Please retry the check."
		}
	}

	return true, ""
}

func (s *appServer) loadHourlyTimestampsLocked(key string, nowUnix int64) []int64 {
	raw, ok := s.cacheGetLocked(key)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil
	}
	var all []int64
	if json.Unmarshal([]byte(raw), &all) != nil {
		return nil
	}
	cutoff := nowUnix - 3600
	kept := make([]int64, 0, len(all))
	for _, ts := range all {
		if ts > cutoff {
			kept = append(kept, ts)
		}
	}
	return kept
}

func (s *appServer) checkEmailSendQuotaLocked(purpose, normEmail, ip string) (allowed bool, reason string, retryAfterSec int) {
	now := time.Now().UTC()
	nowUnix := now.Unix()

	cooldownKey := fmt.Sprintf("email_quota:cd:%s:%s", purpose, normEmail)
	if rawTs, ok := s.cacheGetLocked(cooldownKey); ok {
		if lastUnix, err := strconv.ParseInt(rawTs, 10, 64); err == nil {
			elapsed := time.Since(time.Unix(lastUnix, 0))
			if elapsed < emailSendCooldown {
				remain := int((emailSendCooldown - elapsed).Seconds()) + 1
				if remain < 1 {
					remain = 1
				}
				return false, "cooldown", remain
			}
		}
	}

	emailKey := fmt.Sprintf("email_quota:em:%s:%s", purpose, normEmail)
	emailHits := s.loadHourlyTimestampsLocked(emailKey, nowUnix)
	if len(emailHits) >= maxEmailSendPerEmailPerHour {
		remain := int(emailHits[0] + 3600 - nowUnix)
		if remain < 60 {
			remain = 60
		}
		return false, "email_hourly_limit", remain
	}

	if ip != "" {
		ipKey := fmt.Sprintf("email_quota:ip:%s:%s", purpose, ip)
		ipHits := s.loadHourlyTimestampsLocked(ipKey, nowUnix)
		if len(ipHits) >= maxEmailSendPerIPPerHour {
			remain := int(ipHits[0] + 3600 - nowUnix)
			if remain < 60 {
				remain = 60
			}
			return false, "ip_hourly_limit", remain
		}
	}

	return true, "", 0
}

func (s *appServer) recordEmailSentLocked(purpose, normEmail, ip string) {
	nowUnix := time.Now().UTC().Unix()
	cooldownKey := fmt.Sprintf("email_quota:cd:%s:%s", purpose, normEmail)
	s.cacheSetLocked(cooldownKey, strconv.FormatInt(nowUnix, 10), emailSendCooldown)

	emailKey := fmt.Sprintf("email_quota:em:%s:%s", purpose, normEmail)
	emailHits := append(s.loadHourlyTimestampsLocked(emailKey, nowUnix), nowUnix)
	if b, err := json.Marshal(emailHits); err == nil {
		s.cacheSetLocked(emailKey, string(b), time.Hour)
	}

	if ip != "" {
		ipKey := fmt.Sprintf("email_quota:ip:%s:%s", purpose, ip)
		ipHits := append(s.loadHourlyTimestampsLocked(ipKey, nowUnix), nowUnix)
		if b, err := json.Marshal(ipHits); err == nil {
			s.cacheSetLocked(ipKey, string(b), time.Hour)
		}
	}
}

func (s *appServer) recordCodeVerifyFailureLocked(purpose, normEmail string, ttl time.Duration) (locked bool, remaining int) {
	key := fmt.Sprintf("code_fail:%s:%s", purpose, normEmail)
	count := 0
	if raw, ok := s.cacheGetLocked(key); ok {
		if parsed, err := strconv.Atoi(raw); err == nil {
			count = parsed
		}
	}
	count++
	if count >= maxCodeVerifyAttempts {
		s.cacheDeleteLocked(key)
		return true, 0
	}
	s.cacheSetLocked(key, strconv.Itoa(count), ttl)
	return false, maxCodeVerifyAttempts - count
}

func (s *appServer) clearCodeVerifyFailuresLocked(purpose, normEmail string) {
	key := fmt.Sprintf("code_fail:%s:%s", purpose, normEmail)
	s.cacheDeleteLocked(key)
}

func emailQuotaErrorMessage(reason string, retryAfterSec int, label string) string {
	switch reason {
	case "cooldown":
		return fmt.Sprintf("Please wait %ds before requesting another %s.", retryAfterSec, label)
	case "email_hourly_limit":
		return fmt.Sprintf("Hourly limit reached for this email address (max %d/hour). Please try again later.", maxEmailSendPerEmailPerHour)
	default:
		return "Hourly email sending limit reached for your network. Please try again later."
	}
}

// POST /api/auth/password-reset/request — Anti-enumeration forgot password flow with CAPTCHA, 60s cooldown & hourly quotas.
func (s *appServer) handleRequestPasswordReset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email           string `json:"email"`
		CaptchaVerified bool   `json:"captchaVerified"`
		CaptchaToken    string `json:"captchaToken"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	clientIP := extractClientIP(r)

	s.mu.Lock()
	if allowed, retrySec := s.checkEmailVerifyIPRateLimitLocked(r); !allowed {
		s.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "rate_limited",
			"retryAfterSec": retrySec,
			"message":       fmt.Sprintf("Too many requests from this IP. Please wait %ds.", retrySec),
		})
		return
	}
	if !s.policy.EnablePasswordArgon2id {
		s.mu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "auth_method_disabled", "message": "Password sign-in is disabled by administrator policy."})
		return
	}
	provider := s.policy.CaptchaProvider
	captchaSecret := s.decryptCaptchaSecretLocked()
	s.mu.Unlock()

	if ok, msg := s.verifyCaptchaSubmission(r.Context(), provider, body.CaptchaVerified, body.CaptchaToken, captchaSecret, clientIP); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "captcha_required", "message": msg})
		return
	}

	normEmail := strings.ToLower(strings.TrimSpace(body.Email))
	if !isValidEmailAddr(normEmail) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_email", "message": "Please enter a valid email address."})
		return
	}

	s.mu.Lock()
	smtpCfg, _, smtpConfigured := s.resolveEffectiveSMTPConfigLocked()
	if !smtpConfigured {
		s.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":   "smtp_not_configured",
			"message": "SMTP mail server is not configured. Please configure and enable SMTP in Risk Control & SMTP first.",
		})
		return
	}
	if allowed, reason, retrySec := s.checkEmailSendQuotaLocked("password_reset", normEmail, clientIP); !allowed {
		s.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         reason,
			"retryAfterSec": retrySec,
			"message":       emailQuotaErrorMessage(reason, retrySec, "reset code"),
		})
		return
	}
	s.recordEmailSentLocked("password_reset", normEmail, clientIP)

	var matchedUser *identityUser
	for i := range s.users {
		if strings.EqualFold(s.users[i].Email, normEmail) && s.users[i].Status == "active" {
			uCopy := s.users[i]
			matchedUser = &uCopy
			break
		}
	}

	var resetCode string
	if matchedUser != nil {
		resetCode = randomDigits(6)
		rec := passwordResetRecord{
			Code:     resetCode,
			UserID:   matchedUser.ID,
			Email:    normEmail,
			IssuedAt: time.Now().UTC().Unix(),
		}
		if raw, err := json.Marshal(rec); err == nil {
			s.cacheSetLocked("pwd_reset:"+normEmail, string(raw), passwordResetTTL)
		}
		s.clearCodeVerifyFailuresLocked("password_reset", normEmail)
	}
	s.mu.Unlock()

	if matchedUser != nil && resetCode != "" {
		go func(cfg auth.SMTPConfig, recipient, code string, mins int) {
			if _, err := auth.SendPasswordResetEmailWithConfig(cfg, recipient, code, mins); err != nil {
				log.Printf("[WARN] password reset SMTP delivery failed for %s: %v", recipient, err)
			}
		}(smtpCfg, normEmail, resetCode, int(passwordResetTTL.Minutes()))
	}

	// Anti-enumeration: always return the same neutral response regardless of account existence.
	writeJSON(w, http.StatusOK, map[string]any{
		"sent":         true,
		"email":        normEmail,
		"expiresInSec": int(passwordResetTTL.Seconds()),
		"cooldownSec":  int(emailSendCooldown.Seconds()),
		"message":      "If an active account exists for this email, a 6-digit password reset code has been sent.",
	})
}

// POST /api/auth/password-reset/verify — Verifies 6-digit reset code (constant-time, 5-attempt lockout) and updates Argon2id hash.
func (s *appServer) handleVerifyPasswordReset(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email       string `json:"email"`
		Code        string `json:"code"`
		NewPassword string `json:"newPassword"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	normEmail := strings.ToLower(strings.TrimSpace(body.Email))
	code := strings.TrimSpace(body.Code)
	if !isValidEmailAddr(normEmail) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_email", "message": "Please enter a valid email address."})
		return
	}
	if !sixDigitVerifyCodeRe.MatchString(code) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_reset_code", "message": "Please enter the 6-digit reset code."})
		return
	}
	if len(body.NewPassword) < 8 || len(body.NewPassword) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "weak_password", "message": "New password must be between 8 and 128 characters."})
		return
	}

	s.mu.Lock()
	if allowed, retrySec := s.checkEmailVerifyIPRateLimitLocked(r); !allowed {
		s.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "rate_limited",
			"retryAfterSec": retrySec,
			"message":       fmt.Sprintf("Too many requests. Please wait %ds.", retrySec),
		})
		return
	}
	raw, ok := s.cacheGetLocked("pwd_reset:" + normEmail)
	if !ok {
		s.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "expired_reset_code", "message": "Reset code expired or not requested."})
		return
	}
	var rec passwordResetRecord
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		s.cacheDeleteLocked("pwd_reset:" + normEmail)
		s.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "expired_reset_code", "message": "Reset code expired or not requested."})
		return
	}
	if subtle.ConstantTimeCompare([]byte(rec.Code), []byte(code)) != 1 {
		locked, remaining := s.recordCodeVerifyFailureLocked("password_reset", normEmail, passwordResetTTL)
		if locked {
			s.cacheDeleteLocked("pwd_reset:" + normEmail)
			s.mu.Unlock()
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":   "reset_attempts_exceeded",
				"message": "Too many incorrect codes. This reset code has been invalidated — please request a new one.",
			})
			return
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_reset_code",
			"remainingAttempts": remaining,
			"message":           fmt.Sprintf("Incorrect 6-digit reset code (%d attempts remaining).", remaining),
		})
		return
	}
	s.mu.Unlock()

	// Hash outside global mutex to avoid blocking concurrent requests.
	pwHash, err := auth.HashPasswordArgon2id(body.NewPassword)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "hash_failed", "message": "Failed to secure new password."})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	// Re-check reset token to prevent double-consumption races.
	rawAgain, stillExists := s.cacheGetLocked("pwd_reset:" + normEmail)
	if !stillExists {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "expired_reset_code", "message": "Reset code expired or already used."})
		return
	}
	var recAgain passwordResetRecord
	if err := json.Unmarshal([]byte(rawAgain), &recAgain); err != nil || subtle.ConstantTimeCompare([]byte(recAgain.Code), []byte(code)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "expired_reset_code", "message": "Reset code expired or already used."})
		return
	}

	userIdx := -1
	for i := range s.users {
		if s.users[i].ID == recAgain.UserID && s.users[i].Status == "active" {
			userIdx = i
			break
		}
	}
	s.cacheDeleteLocked("pwd_reset:" + normEmail)
	s.clearCodeVerifyFailuresLocked("password_reset", normEmail)

	if userIdx < 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "account_not_found", "message": "Account not found or suspended."})
		return
	}

	s.users[userIdx].PasswordAlgo = "argon2id"
	s.users[userIdx].PasswordHash = pwHash
	s.users[userIdx].EmailVerified = true
	s.persistUserLocked(s.users[userIdx])

	cfg := s.cfgMgr.Get()
	if s.users[userIdx].Role == "super_admin" && (s.users[userIdx].ID == "usr_super_admin" || strings.EqualFold(cfg.AdminEmail, s.users[userIdx].Email)) {
		cfg.AdminPasswordHash = pwHash
		_ = s.cfgMgr.Update(cfg)
		s.syncSuperAdminPlatformUserLocked(s.users[userIdx].Email, pwHash)
	}

	delete(s.loginFails, normEmail)
	delete(s.lockUntil, normEmail)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "Your password has been reset. You can now sign in with your new password.",
	})
}
