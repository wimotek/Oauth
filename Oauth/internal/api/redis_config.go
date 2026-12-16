package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/wimotek/oauth/internal/config"
)

var safeRedisHostRe = regexp.MustCompile(`^[a-zA-Z0-9.:-]+$`)

type redisConfigDTO struct {
	Enabled        bool   `json:"enabled"`
	Addr           string `json:"addr"`
	DB             int    `json:"db"`
	TLSEnabled     bool   `json:"tlsEnabled"`
	HasPassword    bool   `json:"hasPassword"`
	PasswordMasked string `json:"passwordMasked"`
	SimulatedDown  bool   `json:"simulatedDown"`
	ActiveMode     string `json:"activeMode"`
	Source         string `json:"source"`
	UpdatedAt      string `json:"updatedAt"`
}

func validateRedisAddrValue(raw string) (string, string, string) {
	addr := strings.TrimSpace(raw)
	if addr == "" {
		return "", "", "Redis server address (host:port) is required."
	}
	if len(addr) > 260 {
		return "", "", "Redis address exceeds maximum length."
	}
	if strings.Contains(addr, "://") || strings.ContainsAny(addr, "\r\n\x00 \t/\\@") {
		return "", "", "Provide bare host:port (e.g. 127.0.0.1:6379) without redis:// scheme."
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", "", "Redis address must include host and port (e.g. 127.0.0.1:6379)."
	}
	host = strings.ToLower(strings.TrimSpace(host))
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", "Redis port must be an integer between 1 and 65535."
	}
	if !safeRedisHostRe.MatchString(host) {
		return "", "", "Redis host contains invalid characters."
	}
	if host == "169.254.169.254" || strings.HasPrefix(host, "169.254.") || host == "metadata.google.internal" || host == "metadata.goog" {
		return "", "", "Cloud metadata addresses are blocked for security."
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), host, ""
}

func (s *appServer) resolveRedisPasswordLocked(rc config.RedisConfig) string {
	if strings.TrimSpace(rc.PasswordEnc) != "" {
		if plain, err := s.keys.DecryptSecret(rc.PasswordEnc); err == nil {
			return plain
		}
	}
	return rc.Password
}

func buildRedisClient(addr, host, password string, db int, tlsEnabled bool) *redis.Client {
	opts := &redis.Options{
		Addr:        addr,
		Password:    password,
		DB:          db,
		DialTimeout: 3 * time.Second,
		ReadTimeout: 2 * time.Second,
	}
	if tlsEnabled {
		opts.TLSConfig = &tls.Config{
			ServerName: host,
			MinVersion: tls.VersionTLS12,
		}
	}
	return redis.NewClient(opts)
}

func (s *appServer) reconfigureLiveRedisLocked(rc config.RedisConfig) {
	if s.resilient == nil {
		return
	}
	if !rc.Enabled || rc.SimulatedDown || strings.TrimSpace(rc.Addr) == "" {
		s.resilient.Reconfigure(nil)
		return
	}
	cleanAddr, host, errMsg := validateRedisAddrValue(rc.Addr)
	if errMsg != "" {
		s.resilient.Reconfigure(nil)
		return
	}
	pass := s.resolveRedisPasswordLocked(rc)
	rdb := buildRedisClient(cleanAddr, host, pass, rc.DB, rc.TLSEnabled)
	s.resilient.Reconfigure(rdb)
}

func (s *appServer) buildRedisConfigDTOLocked() redisConfigDTO {
	cfg := s.cfgMgr.Get()
	rc := cfg.Redis
	hasPass := strings.TrimSpace(rc.PasswordEnc) != "" || rc.Password != ""
	masked := ""
	if hasPass {
		masked = "••••••••••••"
	}
	src := "config"
	if rc.UpdatedAt != "" {
		src = "admin_console"
	}
	return redisConfigDTO{
		Enabled:        rc.Enabled,
		Addr:           defaultStr(rc.Addr, "127.0.0.1:6379"),
		DB:             rc.DB,
		TLSEnabled:     rc.TLSEnabled,
		HasPassword:    hasPass,
		PasswordMasked: masked,
		SimulatedDown:  rc.SimulatedDown,
		ActiveMode:     s.activeCacheModeLocked(),
		Source:         src,
		UpdatedAt:      rc.UpdatedAt,
	}
}

// GET /api/system/redis — Super Admin only. Never returns plaintext Redis password.
func (s *appServer) handleGetRedisConfig(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	dto := s.buildRedisConfigDTOLocked()
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"redis": dto})
}

// PUT /api/system/redis — Super Admin only. Encrypts Redis password, persists config, and hot-reloads ResilientCache.
func (s *appServer) handleUpdateRedisConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled       bool   `json:"enabled"`
		Addr          string `json:"addr"`
		Password      string `json:"password"`
		ClearPassword bool   `json:"clearPassword"`
		DB            int    `json:"db"`
		TLSEnabled    bool   `json:"tlsEnabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}
	if body.DB < 0 || body.DB > 15 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_redis_db", "message": "Redis DB index must be between 0 and 15."})
		return
	}

	cleanAddr := strings.TrimSpace(body.Addr)
	if cleanAddr != "" || body.Enabled {
		validated, _, errMsg := validateRedisAddrValue(cleanAddr)
		if errMsg != "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_redis_addr", "message": errMsg})
			return
		}
		cleanAddr = validated
	}

	s.mu.Lock()
	cfg := s.cfgMgr.Get()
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
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "encrypt_failed", "message": "Failed to encrypt Redis password."})
			return
		}
		nextPassEnc = enc
	} else if strings.TrimSpace(cfg.Redis.PasswordEnc) != "" {
		nextPassEnc = cfg.Redis.PasswordEnc
	} else if cfg.Redis.Password != "" {
		if enc, err := s.keys.EncryptSecret(cfg.Redis.Password); err == nil {
			nextPassEnc = enc
		}
	}

	cfg.Redis = config.RedisConfig{
		Enabled:       body.Enabled,
		Addr:          cleanAddr,
		Password:      "", // Never persist plaintext password once managed via Admin Console
		PasswordEnc:   nextPassEnc,
		DB:            body.DB,
		TLSEnabled:    body.TLSEnabled,
		SimulatedDown: false,
		UpdatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.cfgMgr.Update(cfg); err != nil {
		s.mu.Unlock()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "save_failed", "message": "Failed to persist Redis configuration."})
		return
	}

	s.reconfigureLiveRedisLocked(cfg.Redis)
	dto := s.buildRedisConfigDTOLocked()
	cfgPayload := s.buildConfigPayloadLocked(r)
	stats := s.cacheStatsLocked()
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"redis":      dto,
		"config":     cfgPayload,
		"cacheStats": stats,
	})
}

// POST /api/system/redis/test — Super Admin only. Tests Redis connectivity using draft or saved settings.
func (s *appServer) handleTestAdminRedis(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Addr          string `json:"addr"`
		Password      string `json:"password"`
		ClearPassword bool   `json:"clearPassword"`
		DB            int    `json:"db"`
		TLSEnabled    bool   `json:"tlsEnabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": "Invalid JSON payload."})
		return
	}

	s.mu.RLock()
	cfg := s.cfgMgr.Get()
	savedPass := s.resolveRedisPasswordLocked(cfg.Redis)
	s.mu.RUnlock()

	addrInput := strings.TrimSpace(body.Addr)
	if addrInput == "" {
		addrInput = cfg.Redis.Addr
	}
	cleanAddr, host, errMsg := validateRedisAddrValue(addrInput)
	if errMsg != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_redis_addr", "message": errMsg})
		return
	}
	if body.DB < 0 || body.DB > 15 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid_redis_db", "message": "Redis DB index must be between 0 and 15."})
		return
	}
	pass := body.Password
	if body.ClearPassword {
		pass = ""
	} else if pass == "" {
		pass = savedPass
	}

	start := time.Now()
	rdb := buildRedisClient(cleanAddr, host, pass, body.DB, body.TLSEnabled)
	defer func() {
		_ = rdb.Close()
	}()
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := rdb.Ping(ctx).Err(); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"ok":      false,
			"error":   "redis_unreachable",
			"message": fmt.Sprintf("Redis connection failed (%s): %v", cleanAddr, err),
		})
		return
	}
	latencyMs := time.Since(start).Milliseconds()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"latencyMs": latencyMs,
		"addr":      cleanAddr,
		"db":        body.DB,
		"message":   fmt.Sprintf("Redis PONG from %s (DB %d) in %dms.", cleanAddr, body.DB, latencyMs),
	})
}
