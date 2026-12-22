package auth

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// SMTPConfig holds runtime SMTP settings loaded from Admin Console DB config or WIMOTEK_SMTP_* environment variables.
type SMTPConfig struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	FromName string
	TLSMode  string // "starttls" | "tls" | "none"
}

// LoadSMTPConfigFromEnv reads SMTP configuration from standard WIMOTEK_SMTP_* environment variables.
func LoadSMTPConfigFromEnv() SMTPConfig {
	host := strings.TrimSpace(os.Getenv("WIMOTEK_SMTP_HOST"))
	port := 587
	if rawPort := strings.TrimSpace(os.Getenv("WIMOTEK_SMTP_PORT")); rawPort != "" {
		if parsed, err := strconv.Atoi(rawPort); err == nil && parsed > 0 && parsed <= 65535 {
			port = parsed
		}
	}
	user := strings.TrimSpace(os.Getenv("WIMOTEK_SMTP_USER"))
	pass := os.Getenv("WIMOTEK_SMTP_PASS")
	from := strings.TrimSpace(os.Getenv("WIMOTEK_SMTP_FROM"))
	if from == "" && strings.Contains(user, "@") {
		from = user
	}
	tlsMode := strings.ToLower(strings.TrimSpace(os.Getenv("WIMOTEK_SMTP_TLS")))
	if tlsMode == "" {
		if port == 465 {
			tlsMode = "tls"
		} else {
			tlsMode = "starttls"
		}
	}
	return SMTPConfig{
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
		From:     from,
		TLSMode:  tlsMode,
	}
}

// IsConfigured reports whether minimum SMTP host and sender address are present.
func (c SMTPConfig) IsConfigured() bool {
	return strings.TrimSpace(c.Host) != "" && strings.TrimSpace(c.From) != ""
}

func sanitizeSMTPHeader(v string) string {
	r := strings.NewReplacer("\r", "", "\n", "", "\x00", "")
	return strings.TrimSpace(r.Replace(v))
}

func extractEnvelopeAddr(raw string) string {
	clean := sanitizeSMTPHeader(raw)
	if start := strings.Index(clean, "<"); start >= 0 {
		if end := strings.Index(clean[start+1:], ">"); end >= 0 {
			return strings.TrimSpace(clean[start+1 : start+1+end])
		}
	}
	return clean
}

func buildFromHeader(cfg SMTPConfig) (fromHeader string, envelopeAddr string, err error) {
	rawFrom := sanitizeSMTPHeader(cfg.From)
	envelopeAddr = extractEnvelopeAddr(rawFrom)
	if envelopeAddr == "" || !strings.Contains(envelopeAddr, "@") {
		return "", "", errors.New("invalid sender email address")
	}
	if strings.Contains(rawFrom, "<") && strings.Contains(rawFrom, ">") {
		return rawFrom, envelopeAddr, nil
	}
	displayName := strings.NewReplacer("\r", "", "\n", "", "\x00", "", "<", "", ">", "", "\"", "", "\\", "").Replace(strings.TrimSpace(cfg.FromName))
	if displayName != "" {
		return fmt.Sprintf("%s <%s>", displayName, envelopeAddr), envelopeAddr, nil
	}
	return envelopeAddr, envelopeAddr, nil
}

func isBlockedSMTPHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "" ||
		h == "169.254.169.254" ||
		strings.HasPrefix(h, "169.254.") ||
		h == "metadata.google.internal" ||
		h == "metadata.goog"
}

// SendVerificationEmail sends a verification email using environment SMTP settings.
// Returns (false, nil) when SMTP is not configured.
func SendVerificationEmail(toEmail, displayName, code, verifyURL string, expiresMinutes int) (bool, error) {
	return SendVerificationEmailWithConfig(LoadSMTPConfigFromEnv(), toEmail, displayName, code, verifyURL, expiresMinutes)
}

// SendVerificationEmailWithConfig sends a verification email containing the 6-digit code and single-use link.
// Returns (false, nil) when cfg is not configured.
func SendVerificationEmailWithConfig(cfg SMTPConfig, toEmail, displayName, code, verifyURL string, expiresMinutes int) (bool, error) {
	if !cfg.IsConfigured() {
		return false, nil
	}

	recipient := sanitizeSMTPHeader(toEmail)
	if recipient == "" || !strings.Contains(recipient, "@") {
		return false, errors.New("invalid recipient email address")
	}
	fromHeader, fromAddr, err := buildFromHeader(cfg)
	if err != nil {
		return false, err
	}

	if expiresMinutes <= 0 {
		expiresMinutes = 10
	}
	safeName := sanitizeSMTPHeader(displayName)
	if safeName == "" {
		safeName = recipient
	}

	subject := "Verify your email address / 请验证您的邮箱"
	body := fmt.Sprintf(
		"Hello %s,\r\n\r\n"+
			"Your email verification code is: %s\r\n"+
			"This code expires in %d minutes.\r\n\r\n"+
			"Or open this one-time verification link:\r\n%s\r\n\r\n"+
			"----------------------------------------\r\n"+
			"您好 %s：\r\n\r\n"+
			"您的邮箱认证验证码为：%s（%d 分钟内有效）。\r\n"+
			"您也可以点击以下一次性链接完成邮箱认证：\r\n%s\r\n\r\n"+
			"If you did not request this, you can safely ignore this email.\r\n",
		safeName, code, expiresMinutes, verifyURL,
		safeName, code, expiresMinutes, verifyURL,
	)

	msg := buildPlainTextMIME(fromHeader, recipient, subject, body)
	if err := sendSMTPMessage(cfg, fromAddr, recipient, []byte(msg)); err != nil {
		return false, err
	}
	return true, nil
}

// SendEmailOTPWithConfig sends a passwordless 6-digit login code and optional magic link via SMTP.
// Returns (false, nil) when cfg is not configured.
func SendEmailOTPWithConfig(cfg SMTPConfig, toEmail, code, magicURL string, expiresMinutes int) (bool, error) {
	if !cfg.IsConfigured() {
		return false, nil
	}

	recipient := sanitizeSMTPHeader(toEmail)
	if recipient == "" || !strings.Contains(recipient, "@") {
		return false, errors.New("invalid recipient email address")
	}
	fromHeader, fromAddr, err := buildFromHeader(cfg)
	if err != nil {
		return false, err
	}
	if expiresMinutes <= 0 {
		expiresMinutes = 5
	}

	subject := "Your one-time sign-in code / 您的一次性登录验证码"
	body := fmt.Sprintf(
		"Your one-time sign-in code is: %s\r\n"+
			"This code expires in %d minutes.\r\n\r\n"+
			"Magic sign-in link:\r\n%s\r\n\r\n"+
			"----------------------------------------\r\n"+
			"您的邮箱一次性登录验证码为：%s（%d 分钟内有效）。\r\n"+
			"您也可以点击以下链接直接登录：\r\n%s\r\n",
		code, expiresMinutes, magicURL,
		code, expiresMinutes, magicURL,
	)

	msg := buildPlainTextMIME(fromHeader, recipient, subject, body)
	if err := sendSMTPMessage(cfg, fromAddr, recipient, []byte(msg)); err != nil {
		return false, err
	}
	return true, nil
}

// SendEmailChangeVerificationWithConfig sends a 6-digit verification code to confirm changing a user's email address.
// Returns (false, nil) when cfg is not configured.
func SendEmailChangeVerificationWithConfig(cfg SMTPConfig, newEmail, displayName, code string, expiresMinutes int) (bool, error) {
	if !cfg.IsConfigured() {
		return false, nil
	}

	recipient := sanitizeSMTPHeader(newEmail)
	if recipient == "" || !strings.Contains(recipient, "@") {
		return false, errors.New("invalid recipient email address")
	}
	fromHeader, fromAddr, err := buildFromHeader(cfg)
	if err != nil {
		return false, err
	}
	if expiresMinutes <= 0 {
		expiresMinutes = 10
	}
	safeName := sanitizeSMTPHeader(displayName)
	if safeName == "" {
		safeName = recipient
	}

	subject := "Confirm your new email address / 请验证您的新邮箱地址"
	body := fmt.Sprintf(
		"Hello %s,\r\n\r\n"+
			"We received a request to change your account email to %s.\r\n"+
			"Your verification code is: %s\r\n"+
			"This code expires in %d minutes.\r\n\r\n"+
			"----------------------------------------\r\n"+
			"您好 %s：\r\n\r\n"+
			"您正在申请将账号邮箱修改为 %s。\r\n"+
			"您的邮箱修改验证码为：%s（%d 分钟内有效）。\r\n\r\n"+
			"If you did not request this change, please ignore this email.\r\n",
		safeName, recipient, code, expiresMinutes,
		safeName, recipient, code, expiresMinutes,
	)

	msg := buildPlainTextMIME(fromHeader, recipient, subject, body)
	if err := sendSMTPMessage(cfg, fromAddr, recipient, []byte(msg)); err != nil {
		return false, err
	}
	return true, nil
}

// SendPasswordResetEmailWithConfig sends a 6-digit password reset verification code via SMTP.
// Returns (false, nil) when cfg is not configured.
func SendPasswordResetEmailWithConfig(cfg SMTPConfig, toEmail, code string, expiresMinutes int) (bool, error) {
	if !cfg.IsConfigured() {
		return false, nil
	}

	recipient := sanitizeSMTPHeader(toEmail)
	if recipient == "" || !strings.Contains(recipient, "@") {
		return false, errors.New("invalid recipient email address")
	}
	fromHeader, fromAddr, err := buildFromHeader(cfg)
	if err != nil {
		return false, err
	}
	if expiresMinutes <= 0 {
		expiresMinutes = 10
	}

	subject := "Password reset code / 密码重置验证码"
	body := fmt.Sprintf(
		"We received a request to reset your account password.\r\n\r\n"+
			"Your 6-digit password reset code is: %s\r\n"+
			"This code expires in %d minutes.\r\n\r\n"+
			"----------------------------------------\r\n"+
			"我们收到了您的密码重置请求。\r\n\r\n"+
			"您的 6 位密码重置验证码为：%s（%d 分钟内有效）。\r\n\r\n"+
			"If you did not request a password reset, please ignore this email.\r\n",
		code, expiresMinutes,
		code, expiresMinutes,
	)

	msg := buildPlainTextMIME(fromHeader, recipient, subject, body)
	if err := sendSMTPMessage(cfg, fromAddr, recipient, []byte(msg)); err != nil {
		return false, err
	}
	return true, nil
}

// SendTestEmail verifies the SMTP connection and delivers a diagnostic test email to toEmail.
func SendTestEmail(cfg SMTPConfig, toEmail, issuerURL string) error {
	if !cfg.IsConfigured() {
		return errors.New("SMTP host and sender address are required")
	}
	recipient := sanitizeSMTPHeader(toEmail)
	if recipient == "" || !strings.Contains(recipient, "@") {
		return errors.New("invalid recipient email address")
	}
	fromHeader, fromAddr, err := buildFromHeader(cfg)
	if err != nil {
		return err
	}
	safeIssuer := sanitizeSMTPHeader(issuerURL)
	if safeIssuer == "" {
		safeIssuer = "Wimotek OAuth"
	}

	subject := "SMTP configuration test / SMTP 邮件服务器配置测试"
	body := fmt.Sprintf(
		"Your SMTP mail server configuration on %s is working properly.\r\n\r\n"+
			"Sent at (UTC): %s\r\n"+
			"SMTP Host: %s:%d (%s)\r\n\r\n"+
			"----------------------------------------\r\n"+
			"您在 %s 配置的 SMTP 邮件服务器测试发信成功，现已可用于用户邮箱认证与一次性登录验证码。\r\n",
		safeIssuer,
		time.Now().UTC().Format(time.RFC3339),
		sanitizeSMTPHeader(cfg.Host),
		cfg.Port,
		sanitizeSMTPHeader(cfg.TLSMode),
		safeIssuer,
	)

	msg := buildPlainTextMIME(fromHeader, recipient, subject, body)
	return sendSMTPMessage(cfg, fromAddr, recipient, []byte(msg))
}

func buildPlainTextMIME(fromHeader, recipient, subject, body string) string {
	return strings.Join([]string{
		"Date: " + time.Now().UTC().Format(time.RFC1123Z),
		"From: " + fromHeader,
		"To: " + recipient,
		"Subject: " + sanitizeSMTPHeader(subject),
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"Auto-Submitted: auto-generated",
		"",
		body,
	}, "\r\n")
}

func sendSMTPMessage(cfg SMTPConfig, fromAddr, toAddr string, payload []byte) error {
	host := sanitizeSMTPHeader(cfg.Host)
	if isBlockedSMTPHost(host) {
		return errors.New("SMTP host is empty or blocked for security")
	}
	port := cfg.Port
	if port <= 0 || port > 65535 {
		port = 587
	}
	tlsMode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if tlsMode == "" {
		if port == 465 {
			tlsMode = "tls"
		} else {
			tlsMode = "starttls"
		}
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}

	var client *smtp.Client
	if tlsMode == "tls" || tlsMode == "ssl" || tlsMode == "smtps" {
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if err != nil {
			return fmt.Errorf("smtp tls dial failed: %w", err)
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("smtp client init failed: %w", err)
		}
		client = c
	} else {
		conn, err := dialer.Dial("tcp", addr)
		if err != nil {
			return fmt.Errorf("smtp dial failed: %w", err)
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		c, err := smtp.NewClient(conn, host)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("smtp client init failed: %w", err)
		}
		client = c
		if tlsMode != "none" {
			if ok, _ := client.Extension("STARTTLS"); ok {
				if err := client.StartTLS(tlsCfg); err != nil {
					_ = client.Close()
					return fmt.Errorf("smtp starttls failed: %w", err)
				}
			}
		}
	}
	defer func() {
		_ = client.Close()
	}()

	if cfg.Username != "" {
		authMech := smtp.PlainAuth("", cfg.Username, cfg.Password, host)
		if err := client.Auth(authMech); err != nil {
			return fmt.Errorf("smtp auth failed: %w", err)
		}
	}
	if err := client.Mail(fromAddr); err != nil {
		return fmt.Errorf("smtp MAIL FROM failed: %w", err)
	}
	if err := client.Rcpt(toAddr); err != nil {
		return fmt.Errorf("smtp RCPT TO failed: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA failed: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		_ = w.Close()
		return fmt.Errorf("smtp write failed: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp close data failed: %w", err)
	}
	_ = client.Quit()
	return nil
}
