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

// RedactOptions controls optional redaction behavior in RedactJSONWithOptions,
// SanitizeErrorBodyWithOptions, and RedactStringWithOptions.
type RedactOptions struct {
	// RedactIPs replaces IP addresses (both under IP-like keys and embedded in
	// string values) with [REDACTED_IP].
	RedactIPs bool
}

var (
	rePEMBlock      = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reJWT           = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reCookieHeader  = regexp.MustCompile(`(?i)\b(set-cookie|cookie)\s*[:=]\s*[^\r\n]+`)
	reAuthHeader    = regexp.MustCompile(`(?i)\b(authorization|x-api-key|x-csrf-token|x-updated-csrf-token)\s*[:=]\s*(?:(?:bearer|basic|token|digest)\s+)?[^\s,;]+`)
	reBearer        = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	reKVSecret      = regexp.MustCompile(`(?i)\b(password|passwd|passphrase|token|secret|api[_-]?key|recovery[_-]?key|session(?:[_-]?id)?|csrf)\s*[:=]\s*["']?[^\s"',;}{]+["']?`)
	reEmail         = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	reMAC           = regexp.MustCompile(`\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b`)
	reLongHex       = regexp.MustCompile(`\b[0-9a-fA-F]{40,}\b`)
	reOpaqueSegment = regexp.MustCompile(`[A-Za-z0-9+/_=-]{48,}`)
	reUUID          = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reIPv4          = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	reIPv6          = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4})(?:/\d{1,3})?`)
)

// sensitiveKeyWords are normalized single-word tokens whose values are always
// redacted. Chosen carefully to avoid structural Drive keys (id, name, role,
// permission, type, status, raid, quota, storagePoolId, encryptionStatus).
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
	"username":      true,
	"fullname":      true,
	"firstname":     true,
	"lastname":      true,
	"phone":         true,
	"mobile":        true,
	"cert":          true,
	"certificate":   true,
	"private":       true,
	"salt":          true,
	"hash":          true,
	"pin":           true,
	"seed":          true,
	"signature":     true,
	"oauth":         true,
	"refresh":       true,
}

// sensitiveCompoundKeys matches compound PII names even when split across
// camelCase/snake_case boundaries (e.g. "fullName" -> ["full", "name"]).
var sensitiveCompoundKeys = []string{
	"username",
	"fullname",
	"firstname",
	"lastname",
	"displayname",
	"apikey",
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
	return SanitizeErrorBodyWithOptions(raw, RedactOptions{})
}

// SanitizeErrorBodyWithOptions behaves like SanitizeErrorBody while honoring
// opts (such as RedactIPs).
func SanitizeErrorBodyWithOptions(raw []byte, opts RedactOptions) (code, msg string) {
	rawCode, rawMsg := extractRawErrorFields(raw)
	return sanitizeErrorField(rawCode, opts), sanitizeErrorField(rawMsg, opts)
}

func extractRawErrorFields(raw []byte) (code, msg string) {
	if len(raw) == 0 {
		return "", ""
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return "", ""
	}

	// Prefer the Drive envelope {"err":{"code":"...","msg":"..."}}.
	if errRaw, ok := top["err"]; ok && hasNonNullJSONValue(errRaw) {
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
		} else if s := unmarshalString(errRaw); s != "" {
			msg = s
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
		if errField, ok := top["error"]; ok && hasNonNullJSONValue(errField) {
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

	return code, msg
}

// RedactStringWithOptions redacts sensitive values (and IPs when opts.RedactIPs
// is true) in an arbitrary string.
func RedactStringWithOptions(s string, opts RedactOptions) string {
	return redactStringValue(s, opts)
}

func hasNonNullJSONValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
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

func sanitizeErrorField(s string, opts RedactOptions) string {
	if s == "" {
		return ""
	}
	s = redactStringValue(s, opts)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > maxSanitizedErrorLen {
		s = s[:maxSanitizedErrorLen]
	}
	return s
}

const maxDiagIdentLen = 64

// sanitizeDiagIdent redacts secrets, PII, emails, MACs, and IPs from an
// external identifier before embedding it in a client diagnostic message and
// bounds its length.
func sanitizeDiagIdent(s string) string {
	cleaned := sanitizeErrorField(s, RedactOptions{RedactIPs: true})
	if len(cleaned) > maxDiagIdentLen {
		return cleaned[:maxDiagIdentLen] + "..."
	}
	return cleaned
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
	cleaned := redactValueWithParent("", "", v, opts)
	return json.MarshalIndent(cleaned, "", "  ")
}

func redactValueWithParent(parentKey, key string, v any, opts RedactOptions) any {
	if key != "" {
		if isSensitiveKey(key) || isSensitiveChildKey(parentKey, key) {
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
			out[k] = redactValueWithParent(key, k, val, opts)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactValueWithParent(key, "", item, opts)
		}
		return out
	case string:
		return redactStringValue(x, opts)
	default:
		return v
	}
}

// isSensitiveChildKey matches contextual PII fields whose bare key name (such
// as "name" or "label") is structural elsewhere (shared drives, storage pools,
// groups) but holds user display-name PII under specific parent objects such
// as appliedStorageProfile / storageProfile.
func isSensitiveChildKey(parentKey, key string) bool {
	if parentKey == "" || key == "" {
		return false
	}
	parentJoined := strings.Join(splitKeyWords(parentKey), "")
	switch parentJoined {
	case "appliedstorageprofile", "storageprofile":
		childJoined := strings.Join(splitKeyWords(key), "")
		switch childJoined {
		case "name", "displayname", "profilename", "label", "nickname":
			return true
		}
	}
	return false
}

func isSensitiveKey(key string) bool {
	words := splitKeyWords(key)
	for _, w := range words {
		if sensitiveKeyWords[w] {
			return true
		}
	}
	joined := strings.Join(words, "")
	for _, compound := range sensitiveCompoundKeys {
		if strings.Contains(joined, compound) {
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
	if strings.TrimSpace(s) == "" {
		return s
	}
	if rePEMBlock.MatchString(s) {
		s = rePEMBlock.ReplaceAllString(s, redactedValue)
	}
	s = reJWT.ReplaceAllString(s, redactedValue)
	s = reCookieHeader.ReplaceAllString(s, "$1="+redactedValue)
	s = reAuthHeader.ReplaceAllString(s, "$1="+redactedValue)
	s = reBearer.ReplaceAllString(s, "$1 "+redactedValue)
	s = reKVSecret.ReplaceAllString(s, "$1="+redactedValue)
	s = reEmail.ReplaceAllString(s, redactedValue)
	s = reMAC.ReplaceAllString(s, redactedValue)
	s = reLongHex.ReplaceAllString(s, redactedValue)
	s = redactOpaqueTokens(s)

	if opts.RedactIPs {
		s = redactIPsInString(s)
	}
	return s
}

// redactOpaqueTokens redacts long opaque/base64 secrets per token so a slash
// elsewhere in the string never disables redaction, while filesystem/API paths
// with short human-readable segments are preserved.
func redactOpaqueTokens(s string) string {
	return reOpaqueSegment.ReplaceAllStringFunc(s, func(tok string) string {
		if reUUID.MatchString(tok) {
			return tok
		}
		if !strings.Contains(tok, "/") {
			return redactedValue
		}
		// Base64-like tokens with '+' or '=' (not starting with '/') are secrets.
		if !strings.HasPrefix(tok, "/") && (strings.Contains(tok, "+") || strings.Contains(tok, "=")) {
			return redactedValue
		}
		// Preserve path structure, redacting any individual segment >= 40 chars
		// that is not a UUID.
		parts := strings.Split(tok, "/")
		changed := false
		for i, p := range parts {
			if len(p) >= 40 && !reUUID.MatchString(p) {
				parts[i] = redactedValue
				changed = true
			}
		}
		if changed {
			return strings.Join(parts, "/")
		}
		// Non-rooted slash-bearing opaque blob without short path-like segments.
		if !strings.HasPrefix(tok, "/") && len(parts) <= 2 {
			return redactedValue
		}
		return tok
	})
}

func redactIPsInString(s string) string {
	s = reIPv4.ReplaceAllStringFunc(s, func(m string) string {
		if isValidIPOrPrefix(m) {
			return redactedIPValue
		}
		return m
	})
	idxs := reIPv6.FindAllStringIndex(s, -1)
	if len(idxs) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, pair := range idxs {
		start, end := pair[0], pair[1]
		cand := s[start:end]
		if !hasWordAdjacent(s, start, end) && isValidIPOrPrefix(cand) {
			b.WriteString(s[last:start])
			b.WriteString(redactedIPValue)
			last = end
		}
	}
	b.WriteString(s[last:])
	return b.String()
}

func hasWordAdjacent(s string, start, end int) bool {
	if start > 0 && isIdentByte(s[start-1]) {
		return true
	}
	if end < len(s) && isIdentByte(s[end]) {
		return true
	}
	return false
}

func isIdentByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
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
