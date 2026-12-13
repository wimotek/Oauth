package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/wimotek/oauth/internal/auth"
)

var safeSMTPHostRe = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)

type storedSmtpConfig struct {
	Enabled     bool   `json:"enabled"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	Username    string `json:"username"`
	PasswordEnc string `json:"passwordEnc,omitempty"`
	FromAddress string `json:"fromAddress"`
	FromName    string `json:"fromName"`
	TLSMode     string `json:"tlsMode"`
	UpdatedAt   string `json:"updatedAt"`
}

type smtpConfigDTO struct {
	Enabled        bool   `json:"enabled"`
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Username       string `json:"username"`
	HasPassword    bool   `json:"hasPassword"`
	PasswordMasked string `json:"passwordMasked"`
	FromAddress    string `json:"fromAddress"`
	FromName       string `json:"fromName"`
	TLSMode        string `json:"tlsMode"`
	Source         string `json:"source"`
	Configured     bool   `json:"configured"`
	UpdatedAt      string `json:"updatedAt"`
}

func sanitizeSMTPField(raw string, maxLen int) string {
	cleaned := strings.NewReplacer("\r", "", "\n", "", "\x00", "", "<", "", ">", "").Replace(strings.TrimSpace(raw))
	if len(cleaned) > maxLen {
		cleaned = cleaned[:maxLen]
	}
	return cleaned
}

func normalizeSMTPTLSMode(raw string, port int) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "tls", "ssl", "smtps":
		return "tls"
	case "none", "plain":
		return "none"
	case "starttls":
		return "starttls"
	default:
		if port == 465 {
			return "tls"
		}
		return "starttls"
	}
}

func validateSMTPHostValue(raw string) (string, string) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if host == "" {
		return "", "SMTP server host is required."
	}
	if len(host) > 253 {
		return "", "SMTP host exceeds maximum length (253 characters)."
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, "\r\n\x00 \t/\\:@") {
		return "", "SMTP host must be a bare hostname or IP (e.g. smtp.resend.com) without protocol or port."
	}
	if !safeSMTPHostRe.MatchString(host) {
		return "", "SMTP host contains invalid characters."
	}
	if host == "169.254.169.254" || strings.HasPrefix(host, "169.254.") || host == "metadata.google.internal" || host == "metadata.goog" {
		return "", "Cloud metadata addresses are blocked for security."
	}
	return host, ""
}

func (s *appServer) loadSmtpConfigFromDBLocked(ctx context.Context) {
	if s.repo == nil {
		return
	}
	raw, ok, err := s.repo.GetSetting(ctx, "smtp_config")
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return
	}
	var parsed storedSmtpConfig
	if json.Unmarshal([]byte(raw), &parsed) == nil {
		if parsed.Port <= 0 || parsed.Port > 65535 {
			parsed.Port = 587
		}
		parsed.TLSMode = normalizeSMTPTLSMode(parsed.TLSMode, parsed.Port)
		s.smtpCfg = &parsed
	}
}

func (s *appServer) persistSmtpConfigLocked() {
	if s.repo == nil || s.smtpCfg == nil {
		return
	}
	if raw, err := json.Marshal(s.smtpCfg); err == nil {
		_ = s.repo.SetSetting(context.Background(), "smtp_config", string(raw))
	}
}

func (s *appServer) decryptStoredSmtpPasswordLocked() string {
	if s.smtpCfg == nil || strings.TrimSpace(s.smtpCfg.PasswordEnc) == "" {
		return ""
	}
	plain, err := s.keys.DecryptSecret(s.smtpCfg.PasswordEnc)
	if err != nil {
		return ""
	}
	return plain
}

// resolveEffectiveSMTPConfigLocked resolves the runtime SMTP server settings.
// Admin Console configuration takes precedence once saved; otherwise falls back to WIMOTEK_SMTP_* env vars.
func (s *appServer) resolveEffectiveSMTPConfigLocked() (auth.SMTPConfig, string, bool) {
	if s.smtpCfg != nil && s.smtpCfg.UpdatedAt != "" {
		if !s.smtpCfg.Enabled || strings.TrimSpace(s.smtpCfg.Host) == "" || strings.TrimSpace(s.smtpCfg.FromAddress) == "" {
			return auth.SMTPConfig{}, "admin_console", false
		}
		return auth.SMTPConfig{
			Host:     s.smtpCfg.Host,
			Port:     s.smtpCfg.Port,
			Username: s.smtpCfg.Username,
			Password: s.decryptStoredSmtpPasswordLocked(),
			From:     s.smtpCfg.FromAddress,
			FromName: s.smtpCfg.FromName,
			TLSMode:  normalizeSMTPTLSMode(s.smtpCfg.TLSMode, s.smtpCfg.Port),
		}, "admin_console", true
	}

	envCfg := auth.LoadSMTPConfigFromEnv()
	if envCfg.IsConfigured() {
		return envCfg, "env", true
	}
	return auth.SMTPConfig{}, "unconfigured", false
}

func (s *appServer) buildSMTPConfigDTOLocked() smtpConfigDTO {
	if s.smtpCfg != nil && s.smtpCfg.UpdatedAt != "" {
		hasPass := strings.TrimSpace(s.smtpCfg.PasswordEnc) != ""
		masked := ""
		if hasPass {
			masked = "••••••••••••"
		}
		configured := s.smtpCfg.Enabled && strings.TrimSpace(s.smtpCfg.Host) != "" && strings.TrimSpace(s.smtpCfg.FromAddress) != ""
		return smtpConfigDTO{
			Enabled:        s.smtpCfg.Enabled,
			Host:           s.smtpCfg.Host,
			Port:           s.smtpCfg.Port,
			Username:       s.smtpCfg.Username,
			HasPassword:    hasPass,
			PasswordMasked: masked,
			FromAddress:    s.smtpCfg.FromAddress,
			FromName:       s.smtpCfg.FromName,
			TLSMode:        normalizeSMTPTLSMode(s.smtpCfg.TLSMode, s.smtpCfg.Port),
			Source:         "admin_console",
			Configured:     configured,
			UpdatedAt:      s.smtpCfg.UpdatedAt,
		}
	}

	envCfg := auth.LoadSMTPConfigFromEnv()
	if envCfg.IsConfigured() {
		hasPass := envCfg.Password != ""
		masked := ""
		if hasPass {
			masked = "••••••••••••"
		}
		return smtpConfigDTO{
			Enabled:        true,
			Host:           envCfg.Host,
			Port:           envCfg.Port,
			Username:       envCfg.Username,
			HasPassword:    hasPass,
			PasswordMasked: masked,
			FromAddress:    envCfg.From,
			FromName:       defaultStr(envCfg.FromName, "Wimotek OAuth"),
			TLSMode:        normalizeSMTPTLSMode(envCfg.TLSMode, envCfg.Port),
			Source:         "env",
			Configured:     true,
			UpdatedAt:      "",
		}
	}

	return smtpConfigDTO{
		Enabled:        false,
		Host:           "",
		Port:           587,
		Username:       "",
		HasPassword:    false,
		PasswordMasked: "",
		FromAddress:    "",
		FromName:       "Wimotek OAuth",
		TLSMode:        "starttls",
		Source:         "unconfigured",
		Configured:     false,
		UpdatedAt:      "",
	}
}

// GET /api/system/smtp — Super Admin only. Never returns plaintext SMTP password.
func (s *appServer) handleGetSMTPConfig(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	dto := s.buildSMTPConfigDTOLocked()
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"smtp": dto})
}

// PUT /api/system/smtp — Super Admin only. Persists SMTP settings with AES-256-GCM encrypted password.
func (s *appServer) handleUpdateSMTPConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled       bool   `json:"enabled"`
		Host          string `json:"host"`
		Port          int    `json:"port"`
		Username      string `json:"username"`
		Password      string `json:"password"`
		ClearPassword bool   `json:"clearPassword"`
		FromAddress   string `json:"fromAddress"`
		FromName      string `json:"fromName"`
		TLSMode       string `json:"tlsMode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	tlsMode := normalizeSMTPTLSMode(body.TLSMode, body.Port)
	port := body.Port
	if port == 0 {
		switch tlsMode {
		case "tls":
			port = 465
		case "none":
			port = 25
		default:
			port = 587
		}
	}
	if port < 1 || port > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_smtp_port", "message": "SMTP port must be an integer between 1 and 65535."})
		return
	}

	host := ""
	if strings.TrimSpace(body.Host) != "" || body.Enabled {
		validatedHost, errMsg := validateSMTPHostValue(body.Host)
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_smtp_host", "message": errMsg})
			return
		}
		host = validatedHost
	}

	fromAddr := strings.ToLower(strings.TrimSpace(body.FromAddress))
	if fromAddr != "" || body.Enabled {
		if !isValidEmailAddr(fromAddr) {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   "invalid_smtp_from",
				"message": "Sender email address (From) must be a valid email (e.g. auth@yourdomain.com).",
			})
			return
		}
	}

	username := sanitizeSMTPField(body.Username, 254)
	fromName := sanitizeSMTPField(body.FromName, 80)

	s.mu.Lock()
	var nextPassEnc string
	if body.ClearPassword {
		nextPassEnc = ""
	} else if body.Password != "" {
		rawPass := body.Password
		if len(rawPass) > 512 {
			rawPass = rawPass[:512]
		}
		enc, err := s.keys.EncryptSecret(rawPass)
		if err != nil {
			s.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "encrypt_failed", "message": "Failed to encrypt SMTP password."})
			return
		}
		nextPassEnc = enc
	} else if s.smtpCfg != nil {
		nextPassEnc = s.smtpCfg.PasswordEnc
	} else {
		// If transitioning from env config without re-entering password, preserve env password encrypted in DB.
		envCfg := auth.LoadSMTPConfigFromEnv()
		if envCfg.Password != "" && strings.EqualFold(envCfg.Host, host) && strings.EqualFold(envCfg.Username, username) {
			if enc, err := s.keys.EncryptSecret(envCfg.Password); err == nil {
				nextPassEnc = enc
			}
		}
	}

	s.smtpCfg = &storedSmtpConfig{
		Enabled:     body.Enabled,
		Host:        host,
		Port:        port,
		Username:    username,
		PasswordEnc: nextPassEnc,
		FromAddress: fromAddr,
		FromName:    fromName,
		TLSMode:     tlsMode,
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	}
	s.persistSmtpConfigLocked()
	dto := s.buildSMTPConfigDTOLocked()
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "smtp": dto})
}

// POST /api/system/smtp/test — Super Admin only. Tests SMTP delivery using draft or saved settings.
func (s *appServer) handleTestSMTPConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ToEmail     string `json:"toEmail"`
		Host        string `json:"host"`
		Port        int    `json:"port"`
		Username    string `json:"username"`
		Password    string `json:"password"`
		FromAddress string `json:"fromAddress"`
		FromName    string `json:"fromName"`
		TLSMode     string `json:"tlsMode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	toEmail := strings.ToLower(strings.TrimSpace(body.ToEmail))
	if !isValidEmailAddr(toEmail) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_recipient", "message": "Please enter a valid recipient email address for the test email."})
		return
	}

	s.mu.RLock()
	savedCfg, _, savedConfigured := s.resolveEffectiveSMTPConfigLocked()
	savedPass := s.decryptStoredSmtpPasswordLocked()
	if savedPass == "" && savedConfigured {
		savedPass = savedCfg.Password
	}
	issuerURL := s.getIssuer(r)
	s.mu.RUnlock()

	testCfg := savedCfg
	if strings.TrimSpace(body.Host) != "" || strings.TrimSpace(body.FromAddress) != "" {
		validatedHost, errMsg := validateSMTPHostValue(body.Host)
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_smtp_host", "message": errMsg})
			return
		}
		fromAddr := strings.ToLower(strings.TrimSpace(body.FromAddress))
		if !isValidEmailAddr(fromAddr) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_smtp_from", "message": "Sender email address (From) must be a valid email."})
			return
		}
		tlsMode := normalizeSMTPTLSMode(body.TLSMode, body.Port)
		port := body.Port
		if port < 1 || port > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_smtp_port", "message": "SMTP port must be between 1 and 65535."})
			return
		}
		pass := body.Password
		if pass == "" {
			pass = savedPass
		}
		testCfg = auth.SMTPConfig{
			Host:     validatedHost,
			Port:     port,
			Username: sanitizeSMTPField(body.Username, 254),
			Password: pass,
			From:     fromAddr,
			FromName: sanitizeSMTPField(body.FromName, 80),
			TLSMode:  tlsMode,
		}
	}

	if !testCfg.IsConfigured() {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":   "smtp_not_configured",
			"message": "SMTP host and sender address must be configured before sending a test email.",
		})
		return
	}

	if err := auth.SendTestEmail(testCfg, toEmail, issuerURL); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":      false,
			"error":   "smtp_test_failed",
			"message": fmt.Sprintf("SMTP delivery failed: %v", err),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"delivered": true,
		"toEmail":   toEmail,
		"message":   fmt.Sprintf("Test email sent successfully to %s via %s:%d.", toEmail, testCfg.Host, testCfg.Port),
	})
}
