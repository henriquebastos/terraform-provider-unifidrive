package client

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
)

const (
	redactedValue        = "[REDACTED]"
	redactedIPValue      = "[REDACTED_IP]"
	maxSanitizedErrorLen = 300
)

// RedactOptions controls optional redaction behavior in RedactJSONWithOptions.
type RedactOptions struct {
	// RedactIPs replaces IP addresses (both under IP-like keys and embedded in
	// string values) with [REDACTED_IP].
	RedactIPs bool
}

var (
	reJWT           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reBearer        = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reAuthHeader    = regexp.MustCompile(`(?i)\b(authorization|x-api-key|x-csrf-token|x-updated-csrf-token|set-cookie|cookie)\s*[:=]\s*[^\s,;]+`)
	reKVSecret      = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|token|secret|api[_-]?key|recovery[_-]?key|session(?:[_-]?id)?|csrf)\s*[:=]\s*["']?[^\s"',;}{]+["']?`)
	rePEMBlock      = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reEmail         = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	reMAC           = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)
	reLongHex       = regexp.MustCompile(`\b[0-9a-fA-F]{40,}\b`)
	reLongToken     = regexp.MustCompile(`\b[A-Za-z0-9+/=_-]{48,}\b`)
	reUUID          = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reIPv4          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	reIPv6Candidate = regexp.MustCompile(`\b[0-9A-Fa-f:]{4,39}(?:/\d{1,3})?\b`)
)

// sensitiveKeyWords are normalized key tokens whose values are always redacted.
var sensitiveKeyWords = map[string]bool{
	"password":      true,
	"passwd":        true,
	"passphrase":    true,
	"pwd":           true,
	"token":         true,
	"tokens":        true,
	"csrf":          true,
	"jwt":           true,
	"bearer":        true,
	"secret":        true,
	"secrets":       true,
	"credential":    true,
	"credentials":   true,
	"cookie":        true,
	"cookies":       true,
	"session":       true,
	"key":           true,
	"keys":          true,
	"apikey":        true,
	"recovery":      true,
	"email":         true,
	"emails":        true,
	"mail":          true,
	"mac":           true,
	"hwaddr":        true,
	"bssid":         true,
	"serial":        true,
	"authorization": true,
	"totp":          true,
	"otp":           true,
	"shadow":        true,
}

// ipKeyWords are normalized key tokens redacted when RedactOptions.RedactIPs is set.
var ipKeyWords = map[string]bool{
	"ip":      true,
	"ips":     true,
	"ipv4":    true,
	"ipv6":    true,
	"gateway": true,
	"subnet":  true,
	"cidr":    true,
}

// SanitizeErrorBody extracts ONLY safe allow-listed error fields (err.code,
// err.msg, code, message, msg, error) from an error response body and redacts
// any sensitive values embedded in them. Unrecognized or non-JSON bodies
// produce empty strings rather than leaking arbitrary payload excerpts.
func SanitizeErrorBody(raw []byte) (code, msg string) {
	if len(raw) == 0 {
		return "", ""
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return "", ""
	}

	// Prefer the Drive envelope {"err":{"code":"...","msg":"..."}}.
	if errRaw, ok := top["err"]; ok && len(errRaw) > 0 && string(errRaw) != "null" {
		var nested struct {
			Code    string `json:"code"`
			Msg     string `json:"msg"`
			Message string `json:"message"`
		}
		if json.Unmarshal(errRaw, &nested) == nil {
			code = nested.Code
			msg = nested.Msg
			if msg == "" {
				msg = nested.Message
			}
		} else {
			var s string
			if json.Unmarshal(errRaw, &s) == nil {
				msg = s
			}
		}
	}

	if code == "" {
		code = unmarshalString(top["code"])
	}
	if msg == "" {
		for _, k := range []string{"message", "msg"} {
			if s := unmarshalString(top[k]); s != "" {
				msg = s
				break
			}
		}
	}
	if msg == "" {
		if errField, ok := top["error"]; ok && len(errField) > 0 && string(errField) != "null" {
			if s := unmarshalString(errField); s != "" {
				msg = s
			} else {
				var nested struct {
					Code    string `json:"code"`
					Msg     string `json:"msg"`
					Message string `json:"message"`
				}
				if json.Unmarshal(errField, &nested) == nil {
					if code == "" {
						code = nested.Code
					}
					msg = nested.Message
					if msg == "" {
						msg = nested.Msg
					}
				}
			}
		}
	}

	return sanitizeErrorField(code), sanitizeErrorField(msg)
}

func unmarshalString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

func sanitizeErrorField(s string) string {
	if s == "" {
		return ""
	}
	s = redactStringValue(s, RedactOptions{})
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxSanitizedErrorLen {
		s = s[:maxSanitizedErrorLen]
	}
	return s
}

// RedactJSON parses raw JSON, recursively redacts sensitive keys and secret
// string values, and returns pretty-printed deterministic JSON.
func RedactJSON(raw []byte) ([]byte, error) {
	return RedactJSONWithOptions(raw, RedactOptions{})
}

// RedactJSONWithOptions parses raw JSON and recursively redacts sensitive
// keys and secret values according to opts.
func RedactJSONWithOptions(raw []byte, opts RedactOptions) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	cleaned := redactValue("", v, opts)
	return json.MarshalIndent(cleaned, "", "  ")
}

func redactValue(key string, v any, opts RedactOptions) any {
	if key != "" {
		if isSensitiveKey(key) {
			return redactedValue
		}
		if opts.RedactIPs && isIPKey(key) {
			return redactedIPValue
		}
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = redactValue(k, val, opts)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactValue("", item, opts)
		}
		return out
	case string:
		return redactStringValue(x, opts)
	default:
		return v
	}
}

func isSensitiveKey(key string) bool {
	for _, w := range splitKeyWords(key) {
		if sensitiveKeyWords[w] {
			return true
		}
	}
	return false
}

func isIPKey(key string) bool {
	for _, w := range splitKeyWords(key) {
		if ipKeyWords[w] {
			return true
		}
	}
	return false
}

// splitKeyWords splits snake_case, kebab-case, and camelCase JSON keys into
// lowercase word tokens so e.g. "apiKey" -> ["api", "key"] while
// "encryptionStatus" -> ["encryption", "status"].
func splitKeyWords(key string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(key)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return words
}

func redactStringValue(s string, opts RedactOptions) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return s
	}
	if rePEMBlock.MatchString(s) {
		s = rePEMBlock.ReplaceAllString(s, redactedValue)
	}
	s = reJWT.ReplaceAllString(s, redactedValue)
	s = reBearer.ReplaceAllString(s, "$1 "+redactedValue)
	s = reAuthHeader.ReplaceAllString(s, "$1="+redactedValue)
	s = reKVSecret.ReplaceAllString(s, "$1="+redactedValue)
	s = reEmail.ReplaceAllString(s, redactedValue)
	s = reMAC.ReplaceAllString(s, redactedValue)
	s = reLongHex.ReplaceAllString(s, redactedValue)

	// Redact long opaque base64/URL-safe tokens without clobbering UUIDs or paths.
	if !reUUID.MatchString(trimmed) && !strings.Contains(trimmed, "/") {
		s = reLongToken.ReplaceAllStringFunc(s, func(m string) string {
			if reUUID.MatchString(m) {
				return m
			}
			return redactedValue
		})
	}

	if opts.RedactIPs {
		s = redactIPsInString(s)
	}
	return s
}

func redactIPsInString(s string) string {
	s = reIPv4.ReplaceAllStringFunc(s, func(m string) string {
		if isValidIPOrPrefix(m) {
			return redactedIPValue
		}
		return m
	})
	s = reIPv6Candidate.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Count(m, ":") >= 2 && isValidIPOrPrefix(m) {
			return redactedIPValue
		}
		return m
	})
	return s
}

func isValidIPOrPrefix(s string) bool {
	if _, err := netip.ParseAddr(s); err == nil {
		return true
	}
	if _, err := netip.ParsePrefix(s); err == nil {
		return true
	}
	return false
}
