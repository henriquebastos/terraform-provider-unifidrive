package testnas

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

func (s *Server) handleLoginLocked(w http.ResponseWriter, r *http.Request) {
	if s.failLoginWithMFA {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(499)
		_, _ = io.WriteString(w, `{"code":"MFA_REQUIRED","message":"MFA required"}`)
		return
	}
	if s.failLoginWithRateLimit {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"code":"RATE_LIMITED","message":"Too many login attempts"}`)
		return
	}
	var creds map[string]any
	_ = json.NewDecoder(r.Body).Decode(&creds)
	user, _ := creds["username"].(string)
	pass, _ := creds["password"].(string)
	if r.Method != http.MethodPost || user != s.username || pass != s.password {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"code":"AUTHENTICATION_FAILED_INVALID_CREDENTIALS"}`)
		return
	}

	s.logins++
	s.token++
	s.session = "session-" + s.csrfLocked()
	http.SetCookie(w, &http.Cookie{
		Name:     "TOKEN",
		Value:    s.session,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-CSRF-Token", s.csrfLocked())
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"username": s.username})
}

func (s *Server) authenticateLocked(w http.ResponseWriter, r *http.Request) (string, bool) {
	cookie, _ := r.Cookie("TOKEN")
	if cookie != nil {
		if s.expireNextSession {
			s.expireNextSession = false
			writeRawError(w, http.StatusUnauthorized, "UNAUTHORIZED", "session expired")
			return "session", false
		}
		if s.session != "" && cookie.Value == s.session {
			if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				if r.Header.Get("X-CSRF-Token") != s.csrfLocked() {
					writeEnvelope(w, http.StatusForbidden, nil, map[string]string{
						"code": "ErrCSRF",
						"msg":  "CSRF",
					})
					return "session", false
				}
			}
			// A real NAS rotates the CSRF token on every authenticated response.
			s.token++
			w.Header().Set("X-Updated-Csrf-Token", s.csrfLocked())
			return "session", true
		}
		if r.Header.Get("X-API-KEY") == "" {
			writeRawError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid session")
			return "session", false
		}
	}

	if apiKey := r.Header.Get("X-API-KEY"); apiKey != "" {
		if s.apiKey == "" || apiKey != s.apiKey {
			writeRawError(w, http.StatusUnauthorized, "UNAUTHORIZED", "invalid api key")
			return "api_key", false
		}
		if r.Method == http.MethodGet && r.URL.Path == v1Prefix+"/blacklist" {
			return "api_key", true
		}
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, usersV2Prefix+"/") {
			return "api_key", true
		}
		if r.Method == http.MethodGet && r.URL.Path == systemPath {
			return "api_key", true
		}
		if strings.HasPrefix(r.URL.Path, v1Prefix) {
			if s.apiKeyV1Drives500 && r.URL.Path == v1Prefix+"/drives" {
				writeRawError(w, http.StatusInternalServerError, "INTERNAL_SERVER_ERROR", "internal server error")
				return "api_key", false
			}
			writeRawError(w, http.StatusForbidden, "FORBIDDEN", "invalid auth user ID")
			return "api_key", false
		}
		if r.Method == http.MethodGet && (r.URL.Path == v2Prefix+"/systems/device-info" || r.URL.Path == v2Prefix+"/storage") {
			return "api_key", true
		}
		if _, ok := s.lookupPathFaultLocked(r.Method, r.URL.Path); ok {
			return "api_key", true
		}
		writeRawError(w, http.StatusForbidden, "FORBIDDEN", "invalid auth user ID")
		return "api_key", false
	}

	if s.expireNextSession {
		s.expireNextSession = false
	}
	writeRawError(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required")
	return "none", false
}
