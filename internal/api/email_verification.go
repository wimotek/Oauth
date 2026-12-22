package api

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/oauth/internal/auth"
)

const (
	emailVerificationTTL         = 10 * time.Minute
	emailVerificationCooldown    = 60 * time.Second
	maxEmailVerificationAttempts = 5
)

var (
	validEmailAddrRe     = regexp.MustCompile(`^[^\s@\r\n]+@[^\s@\r\n]+\.[^\s@\r\n]{2,}$`)
	sixDigitVerifyCodeRe = regexp.MustCompile(`^\d{6}$`)
)

type emailVerifyRecord struct {
	Code     string `json:"code"`
	Token    string `json:"token"`
	UserID   string `json:"userId"`
	Email    string `json:"email"`
	Attempts int    `json:"attempts"`
	IssuedAt int64  `json:"issuedAt"`
}

func isValidEmailAddr(raw string) bool {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" || len(norm) > 254 {
		return false
	}
	return validEmailAddrRe.MatchString(norm)
}

func (s *appServer) checkEmailVerifyIPRateLimitLocked(r *http.Request) (bool, int) {
	limit := s.policy.IpRateLimitPerMin
	if limit < 10 {
		limit = 10
	}
	ip := extractClientIP(r)
	key := "email_verify:ip:" + ip
	count := 0
	if raw, ok := s.cacheGetLocked(key); ok {
		if parsed, err := strconv.Atoi(raw); err == nil {
			count = parsed
		}
	}
	if count >= limit {
		return false, 60
	}
	s.cacheSetLocked(key, strconv.Itoa(count+1), time.Minute)
	return true, 0
}

func (s *appServer) isUserEmailUnverifiedLocked(userID string) (string, bool) {
	if !s.policy.RequireEmailVerification {
		return "", false
	}
	for _, u := range s.users {
		if u.ID == userID {
			if !u.EmailVerified {
				return u.Email, true
			}
			return u.Email, false
		}
	}
	return "", false
}

// issueEmailVerificationChallengeLocked generates a single-use 6-digit code & 192-bit token,
// persists them in ResilientCache (10m TTL) with a 60s resend cooldown, and dispatches SMTP delivery asynchronously.
func (s *appServer) issueEmailVerificationChallengeLocked(
	r *http.Request,
	user identityUser,
	bypassCooldown bool,
) (retryAfterSec int, rateLimited bool) {
	normEmail := strings.ToLower(strings.TrimSpace(user.Email))
	cooldownKey := "email_verify:cooldown:" + normEmail
	if !bypassCooldown {
		if rawTs, ok := s.cacheGetLocked(cooldownKey); ok {
			if lastUnix, err := strconv.ParseInt(rawTs, 10, 64); err == nil {
				elapsed := time.Since(time.Unix(lastUnix, 0))
				if elapsed < emailVerificationCooldown {
					remain := int((emailVerificationCooldown - elapsed).Seconds()) + 1
					if remain < 1 {
						remain = 1
					}
					return remain, true
				}
			}
		}
	}

	codeKey := "email_verify:code:" + normEmail
	if existingRaw, ok := s.cacheGetLocked(codeKey); ok {
		var oldRec emailVerifyRecord
		if json.Unmarshal([]byte(existingRaw), &oldRec) == nil && oldRec.Token != "" {
			s.cacheDeleteLocked("email_verify:token:" + oldRec.Token)
		}
	}

	code := randomDigits(6)
	token := "wm_ev_" + randomHex(24)
	rec := emailVerifyRecord{
		Code:     code,
		Token:    token,
		UserID:   user.ID,
		Email:    normEmail,
		Attempts: 0,
		IssuedAt: time.Now().UTC().Unix(),
	}
	recBytes, _ := json.Marshal(rec)
	s.cacheSetLocked(codeKey, string(recBytes), emailVerificationTTL)
	s.cacheSetLocked("email_verify:token:"+token, normEmail, emailVerificationTTL)
	s.cacheSetLocked(cooldownKey, strconv.FormatInt(time.Now().UTC().Unix(), 10), emailVerificationCooldown)

	verifyURL := strings.TrimRight(s.getIssuer(r), "/") + "/?verify_email_token=" + url.QueryEscape(token)
	displayName := defaultStr(user.DisplayName, normEmail)
	expiresMin := int(emailVerificationTTL.Minutes())
	smtpCfg, _, smtpConfigured := s.resolveEffectiveSMTPConfigLocked()

	go func(cfg auth.SMTPConfig, configured bool, recipient, name, c, link string, mins int) {
		if !configured {
			log.Printf("[WARN] SMTP not configured (Admin Console or WIMOTEK_SMTP_*); verification email not dispatched for %s", recipient)
			return
		}
		sent, err := auth.SendVerificationEmailWithConfig(cfg, recipient, name, c, link, mins)
		if err != nil {
			log.Printf("[WARN] email verification SMTP delivery failed for %s: %v", recipient, err)
			return
		}
		if !sent {
			log.Printf("[WARN] SMTP config incomplete; verification email not dispatched for %s", recipient)
		}
	}(smtpCfg, smtpConfigured, normEmail, displayName, code, verifyURL, expiresMin)

	return 0, false
}

// POST /api/auth/register — Self-service end-user registration with mandatory email verification when enabled.
func (s *appServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email           string `json:"email"`
		Password        string `json:"password"`
		DisplayName     string `json:"displayName"`
		CaptchaVerified bool   `json:"captchaVerified"`
		CaptchaToken    string `json:"captchaToken"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	normEmail := strings.ToLower(strings.TrimSpace(body.Email))
	if !isValidEmailAddr(normEmail) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_email", "message": "Please enter a valid email address."})
		return
	}
	if len(body.Password) < 8 || len(body.Password) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "weak_password", "message": "Password must be between 8 and 128 characters."})
		return
	}

	clientIP := extractClientIP(r)

	// Phase 1: check policy, rate limit, CAPTCHA, and existing email before Argon2id CPU work.
	s.mu.Lock()
	if !s.policy.EnablePasswordArgon2id {
		s.mu.Unlock()
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "auth_method_disabled", "message": "Email + Password registration is disabled by administrator Security Policy."})
		return
	}
	if s.policy.RequireEmailVerification {
		if _, _, smtpConfigured := s.resolveEffectiveSMTPConfigLocked(); !smtpConfigured {
			s.mu.Unlock()
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":   "smtp_not_configured",
				"message": "SMTP mail server is not configured. Please configure and enable SMTP in Risk Control & SMTP before registering new accounts.",
			})
			return
		}
	}
	if allowed, retrySec := s.checkEmailVerifyIPRateLimitLocked(r); !allowed {
		s.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "rate_limited",
			"retryAfterSec": retrySec,
			"message":       fmt.Sprintf("Too many requests. Please wait %ds before trying again.", retrySec),
		})
		return
	}
	captchaProvider := s.policy.CaptchaProvider
	captchaSecret := s.decryptCaptchaSecretLocked()
	s.mu.Unlock()

	if ok, msg := s.verifyCaptchaSubmission(r.Context(), captchaProvider, body.CaptchaVerified, body.CaptchaToken, captchaSecret, clientIP); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "captcha_required", "message": msg})
		return
	}

	s.mu.Lock()
	for _, u := range s.users {
		if strings.EqualFold(u.Email, normEmail) {
			s.mu.Unlock()
			writeJSON(w, http.StatusConflict, map[string]any{"error": "email_exists", "message": "An account with this email already exists. Please sign in instead."})
			return
		}
	}
	if s.policy.RequireEmailVerification {
		if allowed, reason, retrySec := s.checkEmailSendQuotaLocked("email_verify", normEmail, clientIP); !allowed {
			s.mu.Unlock()
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":         reason,
				"retryAfterSec": retrySec,
				"message":       emailQuotaErrorMessage(reason, retrySec, "verification email"),
			})
			return
		}
	}
	s.mu.Unlock()

	// Phase 2: Argon2id password hashing outside global mutex.
	pwHash, err := auth.HashPasswordArgon2id(body.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "hash_failed", "message": "Failed to secure password."})
		return
	}

	// Phase 3: create user and persist under write lock.
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, u := range s.users {
		if strings.EqualFold(u.Email, normEmail) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "email_exists", "message": "An account with this email already exists. Please sign in instead."})
			return
		}
	}

	nowISO := time.Now().UTC().Format(time.RFC3339)
	displayName := strings.TrimSpace(body.DisplayName)
	if displayName == "" {
		displayName = strings.Split(normEmail, "@")[0]
	}
	if len(displayName) > 80 {
		displayName = displayName[:80]
	}

	requireVerify := s.policy.RequireEmailVerification
	if requireVerify {
		if _, _, smtpConfigured := s.resolveEffectiveSMTPConfigLocked(); !smtpConfigured {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"error":   "smtp_not_configured",
				"message": "SMTP mail server is not configured. Please configure and enable SMTP in Risk Control & SMTP before registering new accounts.",
			})
			return
		}
	}
	methods := defaultUserAuthMethods()
	newUser := identityUser{
		ID:             "usr_" + randomHex(4),
		Email:          normEmail,
		EmailVerified:  !requireVerify,
		DisplayName:    displayName,
		Role:           "member",
		Status:         "active",
		PasswordAlgo:   "argon2id",
		PasswordHash:   pwHash,
		TotpEnabled:    false,
		PasskeyCount:   0,
		AllowedMethods: &methods,
		Identities:     []userIdentityLink{},
		CreatedAt:      nowISO,
		LastLoginAt:    nowISO,
	}
	s.users = append([]identityUser{newUser}, s.users...)
	s.persistUserLocked(newUser)
	s.persistUserAllowedMethodsLocked()

	if requireVerify {
		s.recordEmailSentLocked("email_verify", normEmail, clientIP)
		s.issueEmailVerificationChallengeLocked(r, newUser, true)
		writeJSON(w, http.StatusCreated, map[string]any{
			"ok":                        true,
			"requiresEmailVerification": true,
			"email":                     newUser.Email,
			"expiresInSec":              int(emailVerificationTTL.Seconds()),
			"cooldownSec":               int(emailVerificationCooldown.Seconds()),
			"cacheBackend":              s.activeCacheModeLocked(),
			"message":                   "Account created. Please verify your email address using the 6-digit code or verification link.",
		})
		return
	}

	sessUser := authUser{
		Sub:           newUser.ID,
		Email:         newUser.Email,
		EmailVerified: true,
		Name:          newUser.DisplayName,
		Role:          "member",
		Provider:      "argon2id_password",
	}
	sessTok := "wm_sess_" + randomHex(18)
	s.persistSessionLocked(sessTok, sessUser)
	s.setSessionCookie(w, r, sessTok)
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":                        true,
		"requiresEmailVerification": false,
		"user":                      sessUser,
		"sessionToken":              sessTok,
	})
}

// POST /api/auth/email-verification/send — Anti-enumeration verification send/resend with IP & 60s email cooldown.
func (s *appServer) handleSendEmailVerification(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	normEmail := strings.ToLower(strings.TrimSpace(body.Email))
	if !isValidEmailAddr(normEmail) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_email", "message": "Please enter a valid email address."})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if allowed, retrySec := s.checkEmailVerifyIPRateLimitLocked(r); !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "rate_limited",
			"retryAfterSec": retrySec,
			"message":       fmt.Sprintf("Too many requests. Please wait %ds before trying again.", retrySec),
		})
		return
	}
	if _, _, smtpConfigured := s.resolveEffectiveSMTPConfigLocked(); !smtpConfigured {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":   "smtp_not_configured",
			"message": "SMTP mail server is not configured. Please configure and enable SMTP in Risk Control & SMTP first.",
		})
		return
	}

	clientIP := extractClientIP(r)
	if allowed, reason, retrySec := s.checkEmailSendQuotaLocked("email_verify", normEmail, clientIP); !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         reason,
			"retryAfterSec": retrySec,
			"message":       emailQuotaErrorMessage(reason, retrySec, "verification email"),
		})
		return
	}
	s.recordEmailSentLocked("email_verify", normEmail, clientIP)

	matchedIdx := -1
	for i := range s.users {
		if strings.EqualFold(s.users[i].Email, normEmail) {
			matchedIdx = i
			break
		}
	}

	genericResp := map[string]any{
		"sent":         true,
		"email":        normEmail,
		"expiresInSec": int(emailVerificationTTL.Seconds()),
		"cooldownSec":  int(emailVerificationCooldown.Seconds()),
		"cacheBackend": s.activeCacheModeLocked(),
		"message":      "If an unverified account exists for this email, a verification code and link have been sent.",
	}

	// Anti-enumeration: identical 200 OK response when account does not exist, is banned, or is already verified.
	if matchedIdx < 0 || s.users[matchedIdx].Status != "active" || s.users[matchedIdx].EmailVerified {
		writeJSON(w, http.StatusOK, genericResp)
		return
	}

	retryAfterSec, rateLimited := s.issueEmailVerificationChallengeLocked(r, s.users[matchedIdx], true)
	if rateLimited {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "verification_cooldown",
			"retryAfterSec": retryAfterSec,
			"message":       fmt.Sprintf("Verification email was recently sent. Please wait %ds before requesting another.", retryAfterSec),
		})
		return
	}

	writeJSON(w, http.StatusOK, genericResp)
}

// POST /api/auth/email-verification/verify — Verifies 6-digit code (constant-time, max 5 attempts) or single-use link token.
func (s *appServer) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email    string `json:"email"`
		Code     string `json:"code"`
		Token    string `json:"token"`
		ClientID string `json:"clientId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if allowed, retrySec := s.checkEmailVerifyIPRateLimitLocked(r); !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "rate_limited",
			"retryAfterSec": retrySec,
			"message":       fmt.Sprintf("Too many verification attempts. Please wait %ds.", retrySec),
		})
		return
	}

	var verifiedEmail string
	tok := strings.TrimSpace(body.Token)
	if tok != "" {
		if !strings.HasPrefix(tok, "wm_ev_") {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   "invalid_verification_token",
				"message": "Invalid email verification link.",
			})
			return
		}
		foundEmail, ok := s.cacheGetLocked("email_verify:token:" + tok)
		if !ok || foundEmail == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":   "expired_verification_token",
				"message": "Verification link expired or already used. Please request a new verification email.",
			})
			return
		}
		verifiedEmail = strings.ToLower(strings.TrimSpace(foundEmail))
		s.cacheDeleteLocked("email_verify:token:" + tok)
		s.cacheDeleteLocked("email_verify:code:" + verifiedEmail)
	} else {
		normEmail := strings.ToLower(strings.TrimSpace(body.Email))
		code := strings.TrimSpace(body.Code)
		if !isValidEmailAddr(normEmail) || !sixDigitVerifyCodeRe.MatchString(code) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   "invalid_verification_code",
				"message": "Please provide your email and the 6-digit verification code.",
			})
			return
		}
		codeKey := "email_verify:code:" + normEmail
		rawRec, ok := s.cacheGetLocked(codeKey)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":   "expired_verification_code",
				"message": "Verification code expired or not requested. Please resend a new code.",
			})
			return
		}
		var rec emailVerifyRecord
		if err := json.Unmarshal([]byte(rawRec), &rec); err != nil {
			s.cacheDeleteLocked(codeKey)
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":   "expired_verification_code",
				"message": "Verification challenge expired. Please request a new code.",
			})
			return
		}

		if subtle.ConstantTimeCompare([]byte(rec.Code), []byte(code)) != 1 {
			rec.Attempts++
			if rec.Attempts >= maxEmailVerificationAttempts {
				s.cacheDeleteLocked(codeKey)
				if rec.Token != "" {
					s.cacheDeleteLocked("email_verify:token:" + rec.Token)
				}
				writeJSON(w, http.StatusTooManyRequests, map[string]any{
					"error":   "too_many_attempts",
					"message": "Too many incorrect attempts. This verification code has been invalidated; please request a new one.",
				})
				return
			}
			updatedBytes, _ := json.Marshal(rec)
			s.cacheSetLocked(codeKey, string(updatedBytes), emailVerificationTTL)
			remain := maxEmailVerificationAttempts - rec.Attempts
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error":             "invalid_verification_code",
				"attemptsRemaining": remain,
				"message":           fmt.Sprintf("Incorrect 6-digit verification code (%d attempt(s) remaining).", remain),
			})
			return
		}

		verifiedEmail = normEmail
		s.cacheDeleteLocked(codeKey)
		if rec.Token != "" {
			s.cacheDeleteLocked("email_verify:token:" + rec.Token)
		}
	}

	userIdx := -1
	for i := range s.users {
		if strings.EqualFold(s.users[i].Email, verifiedEmail) {
			userIdx = i
			break
		}
	}
	if userIdx < 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "user_not_found", "message": "Account not found."})
		return
	}
	if s.users[userIdx].Status != "active" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "account_banned", "message": "This account has been suspended by an administrator."})
		return
	}

	s.users[userIdx].EmailVerified = true
	s.users[userIdx].LastLoginAt = time.Now().UTC().Format(time.RFC3339)
	s.persistUserLocked(s.users[userIdx])

	// Security invariant: never let email verification alone mint a super_admin session.
	if s.users[userIdx].Role == "super_admin" {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"verified":       true,
			"email":          s.users[userIdx].Email,
			"requiresSignIn": true,
			"message":        "Email verified successfully. Please sign in with your password.",
		})
		return
	}

	issued := s.issueSessionForUserLocked(
		r,
		s.users[userIdx],
		body.ClientID,
		"Email Verified",
		"email_verified",
		"email_verified",
	)
	if tokStr, ok := issued["sessionToken"].(string); ok && tokStr != "" {
		s.setSessionCookie(w, r, tokStr)
	}
	issued["ok"] = true
	issued["verified"] = true
	issued["email"] = s.users[userIdx].Email
	writeJSON(w, http.StatusOK, issued)
}

// POST /api/users/{id}/verification/send — Admin endpoint to resend verification email for an unverified user.
func (s *appServer) handleAdminSendEmailVerification(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))

	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i := range s.users {
		if s.users[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not_found", "message": "User not found."})
		return
	}
	u := s.users[idx]
	if u.Status != "active" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "account_banned", "message": "Cannot send verification email to a suspended account."})
		return
	}
	if u.EmailVerified {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "already_verified", "message": "This user's email address is already verified."})
		return
	}
	if _, _, smtpConfigured := s.resolveEffectiveSMTPConfigLocked(); !smtpConfigured {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":   "smtp_not_configured",
			"message": "SMTP mail server is not configured. Please configure and enable SMTP in Risk Control & SMTP before sending verification emails.",
		})
		return
	}

	s.issueEmailVerificationChallengeLocked(r, u, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"sent":         true,
		"userId":       u.ID,
		"email":        u.Email,
		"expiresInSec": int(emailVerificationTTL.Seconds()),
		"cacheBackend": s.activeCacheModeLocked(),
		"message":      fmt.Sprintf("Verification email dispatched to %s.", u.Email),
	})
}

type emailChangeRecord struct {
	Code         string `json:"code"`
	UserID       string `json:"userId"`
	CurrentEmail string `json:"currentEmail"`
	NewEmail     string `json:"newEmail"`
	Attempts     int    `json:"attempts"`
	IssuedAt     int64  `json:"issuedAt"`
}

// POST /api/auth/email-change/request — Authenticated user requests email change; requires configured SMTP & sends 6-digit code.
func (s *appServer) handleRequestEmailChange(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NewEmail string `json:"newEmail"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	newEmail := strings.ToLower(strings.TrimSpace(body.NewEmail))
	if !isValidEmailAddr(newEmail) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_email", "message": "Please enter a valid new email address."})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	actor, ok, _ := s.resolveConsoleActorLocked(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Please sign in first."})
		return
	}

	if allowed, retrySec := s.checkEmailVerifyIPRateLimitLocked(r); !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "rate_limited",
			"retryAfterSec": retrySec,
			"message":       fmt.Sprintf("Too many requests. Please wait %ds before trying again.", retrySec),
		})
		return
	}

	if strings.EqualFold(actor.Email, newEmail) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "same_email", "message": "New email must be different from your current email."})
		return
	}

	for _, u := range s.users {
		if u.ID != actor.Sub && strings.EqualFold(u.Email, newEmail) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "email_exists", "message": "This email address is already registered to another account."})
			return
		}
	}
	for _, pu := range s.platformUsers {
		if pu.ID != actor.Sub && strings.EqualFold(pu.Email, newEmail) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "email_exists", "message": "This email address is already registered to another platform account."})
			return
		}
	}

	smtpCfg, _, smtpConfigured := s.resolveEffectiveSMTPConfigLocked()
	if !smtpConfigured {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error":   "smtp_not_configured",
			"message": "SMTP mail server is not configured. Please configure and enable SMTP in Risk Control & SMTP before changing your email.",
		})
		return
	}

	cooldownKey := "email_change:cooldown:" + actor.Sub
	if rawTs, found := s.cacheGetLocked(cooldownKey); found {
		if lastUnix, err := strconv.ParseInt(rawTs, 10, 64); err == nil {
			elapsed := time.Since(time.Unix(lastUnix, 0))
			if elapsed < emailVerificationCooldown {
				remain := int((emailVerificationCooldown - elapsed).Seconds()) + 1
				if remain < 1 {
					remain = 1
				}
				writeJSON(w, http.StatusTooManyRequests, map[string]any{
					"error":         "verification_cooldown",
					"retryAfterSec": remain,
					"message":       fmt.Sprintf("Verification code recently sent. Please wait %ds before requesting another.", remain),
				})
				return
			}
		}
	}

	code := randomDigits(6)
	rec := emailChangeRecord{
		Code:         code,
		UserID:       actor.Sub,
		CurrentEmail: actor.Email,
		NewEmail:     newEmail,
		Attempts:     0,
		IssuedAt:     time.Now().UTC().Unix(),
	}
	recBytes, _ := json.Marshal(rec)
	s.cacheSetLocked("email_change:code:"+actor.Sub, string(recBytes), emailVerificationTTL)
	s.cacheSetLocked(cooldownKey, strconv.FormatInt(time.Now().UTC().Unix(), 10), emailVerificationCooldown)

	displayName := defaultStr(actor.Name, actor.Email)
	expiresMin := int(emailVerificationTTL.Minutes())
	go func(cfg auth.SMTPConfig, recipient, name, c string, mins int) {
		if _, err := auth.SendEmailChangeVerificationWithConfig(cfg, recipient, name, c, mins); err != nil {
			log.Printf("[WARN] email change SMTP delivery failed for %s: %v", recipient, err)
		}
	}(smtpCfg, newEmail, displayName, code, expiresMin)

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"sent":         true,
		"newEmail":     newEmail,
		"expiresInSec": int(emailVerificationTTL.Seconds()),
		"cooldownSec":  int(emailVerificationCooldown.Seconds()),
		"message":      fmt.Sprintf("A 6-digit verification code has been sent to %s.", newEmail),
	})
}

// POST /api/auth/email-change/verify — Confirms 6-digit code (constant-time, max 5 attempts) and updates user email.
func (s *appServer) handleVerifyEmailChange(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}
	code := strings.TrimSpace(body.Code)
	if !sixDigitVerifyCodeRe.MatchString(code) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_verification_code", "message": "Please enter the 6-digit verification code."})
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	actor, ok, _ := s.resolveConsoleActorLocked(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized", "message": "Please sign in first."})
		return
	}
	if allowed, retrySec := s.checkEmailVerifyIPRateLimitLocked(r); !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":         "rate_limited",
			"retryAfterSec": retrySec,
			"message":       fmt.Sprintf("Too many verification attempts. Please wait %ds.", retrySec),
		})
		return
	}

	codeKey := "email_change:code:" + actor.Sub
	rawRec, found := s.cacheGetLocked(codeKey)
	if !found {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "expired_verification_code", "message": "Email change code expired or not requested."})
		return
	}
	var rec emailChangeRecord
	if err := json.Unmarshal([]byte(rawRec), &rec); err != nil || rec.UserID != actor.Sub {
		s.cacheDeleteLocked(codeKey)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "expired_verification_code", "message": "Invalid or expired email change challenge."})
		return
	}

	if subtle.ConstantTimeCompare([]byte(rec.Code), []byte(code)) != 1 {
		rec.Attempts++
		if rec.Attempts >= maxEmailVerificationAttempts {
			s.cacheDeleteLocked(codeKey)
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error":   "too_many_attempts",
				"message": "Too many incorrect attempts. Please request a new email change code.",
			})
			return
		}
		updatedBytes, _ := json.Marshal(rec)
		s.cacheSetLocked(codeKey, string(updatedBytes), emailVerificationTTL)
		remain := maxEmailVerificationAttempts - rec.Attempts
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"error":             "invalid_verification_code",
			"attemptsRemaining": remain,
			"message":           fmt.Sprintf("Incorrect 6-digit code (%d attempt(s) remaining).", remain),
		})
		return
	}

	// Re-verify uniqueness before mutating
	for _, u := range s.users {
		if u.ID != actor.Sub && strings.EqualFold(u.Email, rec.NewEmail) {
			s.cacheDeleteLocked(codeKey)
			writeJSON(w, http.StatusConflict, map[string]any{"error": "email_exists", "message": "This email address is already registered to another account."})
			return
		}
	}
	for _, pu := range s.platformUsers {
		if pu.ID != actor.Sub && strings.EqualFold(pu.Email, rec.NewEmail) {
			s.cacheDeleteLocked(codeKey)
			writeJSON(w, http.StatusConflict, map[string]any{"error": "email_exists", "message": "This email address is already registered to another platform account."})
			return
		}
	}

	s.cacheDeleteLocked(codeKey)
	prevEmail := actor.Email

	for i := range s.users {
		if s.users[i].ID == actor.Sub || strings.EqualFold(s.users[i].Email, prevEmail) {
			s.users[i].Email = rec.NewEmail
			s.users[i].EmailVerified = true
			s.persistUserLocked(s.users[i])
			break
		}
	}
	for i := range s.platformUsers {
		if s.platformUsers[i].ID == actor.Sub || strings.EqualFold(s.platformUsers[i].Email, prevEmail) {
			s.platformUsers[i].Email = rec.NewEmail
			_ = s.persistPlatformUserLocked(s.platformUsers[i])
			break
		}
	}

	cfg := s.cfgMgr.Get()
	if actor.Role == "super_admin" && (actor.Sub == "usr_super_admin" || strings.EqualFold(cfg.AdminEmail, prevEmail)) {
		cfg.AdminEmail = rec.NewEmail
		_ = s.cfgMgr.Update(cfg)
	}

	// Update active sessions for this user
	for tok, su := range s.sessions {
		if su.Sub == actor.Sub || strings.EqualFold(su.Email, prevEmail) {
			su.Email = rec.NewEmail
			su.EmailVerified = true
			s.sessions[tok] = su
			s.persistSessionLocked(tok, su)
		}
	}

	updatedUser := actor
	updatedUser.Email = rec.NewEmail
	updatedUser.EmailVerified = true

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"verified": true,
		"email":    rec.NewEmail,
		"user":     updatedUser,
		"message":  fmt.Sprintf("Email updated and verified as %s.", rec.NewEmail),
	})
}
