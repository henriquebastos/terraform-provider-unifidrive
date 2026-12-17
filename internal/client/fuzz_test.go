package client

import (
	"encoding/json"
	"strings"
	"testing"
)

func fuzzSyntheticJWT() string {
	// Constructed dynamically so static secret scanners do not flag a committed
	// JWT literal while still matching reJWT's three-segment eyJ... pattern.
	return strings.Join([]string{
		"eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
		"eyJ" + "zdWIiOiJmdXp6LXRlc3QtdXNlciJ9",
		"fuzzSignatureSegment_987654321",
	}, ".")
}

func FuzzRedactJSON(f *testing.F) {
	jwt := fuzzSyntheticJWT()

	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`{"id":"d-1","name":"Media","quota":1000}`),
		[]byte(`{"password":"p","token":"t","api_key":"k","cookie":"c"}`),
		[]byte(`{"nested":[{"authorization":"Bearer secret_token_value_123456"},{"note":"` + jwt + `"}]}`),
		[]byte(`{"appliedStorageProfile":{"name":"Alice","id":"p-1"},"ip":"192.0.2.10"}`),
		[]byte(`not-json`),
		[]byte(``),
		[]byte(`null`),
		[]byte(`"plain string"`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	const (
		sentinelPass   = "fuzzPassValue_9911"   //nolint:gosec // G101: synthetic redaction test sentinel
		sentinelTok    = "fuzzTokValue_8822"    //nolint:gosec // G101: synthetic redaction test sentinel
		sentinelAPIKey = "fuzzApiKeyValue_7733" //nolint:gosec // G101: synthetic redaction test sentinel
		sentinelCookie = "fuzzCookieValue_6644" //nolint:gosec // G101: synthetic redaction test sentinel
	)

	f.Fuzz(func(t *testing.T, raw []byte) {
		out, err := RedactJSON(raw)
		if json.Valid(raw) {
			if err != nil {
				t.Fatalf("RedactJSON returned error on valid JSON %q: %v", raw, err)
			}
			if !json.Valid(out) {
				t.Fatalf("RedactJSON produced invalid JSON %q from %q", out, raw)
			}
		} else if err == nil && !json.Valid(out) {
			t.Fatalf("RedactJSON succeeded with invalid JSON output %q", out)
		}

		outIP, errIP := RedactJSONWithOptions(raw, RedactOptions{RedactIPs: true})
		if errIP == nil && !json.Valid(outIP) {
			t.Fatalf("RedactJSONWithOptions produced invalid JSON %q", outIP)
		}

		// Strip sentinel values from arbitrary fuzzed padding so the leak check
		// below strictly tests redaction of the seeded secrets.
		padding := string(raw)
		for _, s := range []string{sentinelPass, sentinelTok, sentinelAPIKey, sentinelCookie, jwt} {
			padding = strings.ReplaceAll(padding, s, "")
		}
		if len(padding) > 256 {
			padding = padding[:256]
		}

		doc, marshalErr := json.Marshal(map[string]any{
			"password": sentinelPass,
			"token":    sentinelTok,
			"api_key":  sentinelAPIKey,
			"cookie":   sentinelCookie,
			"note":     padding + " " + jwt + " " + padding,
			"nested": map[string]any{
				"apiKey":       sentinelAPIKey,
				"userPassword": sentinelPass,
				"jwtBlob":      jwt,
			},
		})
		if marshalErr != nil {
			t.Fatalf("marshal fuzz envelope: %v", marshalErr)
		}

		redacted, rErr := RedactJSON(doc)
		if rErr != nil {
			t.Fatalf("RedactJSON failed on valid envelope: %v", rErr)
		}
		if !json.Valid(redacted) {
			t.Fatalf("RedactJSON produced invalid JSON envelope: %q", redacted)
		}
		redactedStr := string(redacted)
		for _, leaked := range []string{sentinelPass, sentinelTok, sentinelAPIKey, sentinelCookie, jwt} {
			if strings.Contains(redactedStr, leaked) {
				t.Fatalf("RedactJSON leaked secret %q in output %s", leaked, redactedStr)
			}
		}
	})
}

func FuzzRedactErrorBody(f *testing.F) {
	jwt := fuzzSyntheticJWT()

	seeds := [][]byte{
		[]byte(``),
		[]byte(`not-json`),
		[]byte(`{"err":{"code":"E_AUTH","msg":"failed with token=abc123456789"}}`),
		[]byte(`{"code":"401","message":"line1\nline2\r\npassword=supersecret"}`),
		[]byte(`{"error":{"code":"ERR","message":"` + jwt + `"}}`),
		[]byte(`{"msg":"cookie=session_xyz\t192.0.2.55"}`),
		[]byte(`{"err":"string error body"}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	const (
		sentinelPass   = "errPassVal_9911"   //nolint:gosec // G101: synthetic redaction test sentinel
		sentinelTok    = "errTokVal_8822"    //nolint:gosec // G101: synthetic redaction test sentinel
		sentinelAPIKey = "errApiKeyVal_7733" //nolint:gosec // G101: synthetic redaction test sentinel
		sentinelCookie = "errCookieVal_6644" //nolint:gosec // G101: synthetic redaction test sentinel
	)

	assertBoundedSingleLine := func(t *testing.T, label, val string) {
		t.Helper()
		if len(val) > maxSanitizedErrorLen {
			t.Fatalf("%s length %d exceeds max %d", label, len(val), maxSanitizedErrorLen)
		}
		if strings.ContainsAny(val, "\r\n") {
			t.Fatalf("%s contains newline: %q", label, val)
		}
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		code, msg := SanitizeErrorBody(raw)
		assertBoundedSingleLine(t, "code", code)
		assertBoundedSingleLine(t, "msg", msg)

		codeIP, msgIP := SanitizeErrorBodyWithOptions(raw, RedactOptions{RedactIPs: true})
		assertBoundedSingleLine(t, "codeIP", codeIP)
		assertBoundedSingleLine(t, "msgIP", msgIP)

		padding := string(raw)
		for _, s := range []string{sentinelPass, sentinelTok, sentinelAPIKey, sentinelCookie, jwt} {
			padding = strings.ReplaceAll(padding, s, "")
		}
		if len(padding) > 64 {
			padding = padding[:64]
		}

		// Embed seeded secrets cleanly separated by whitespace so secret matchers
		// always fire regardless of fuzzed padding.
		errPayload, err := json.Marshal(map[string]any{
			"err": map[string]any{
				"code": "E_FUZZ " + padding,
				"msg": "password=" + sentinelPass +
					" token=" + sentinelTok +
					" api_key=" + sentinelAPIKey +
					" cookie=" + sentinelCookie +
					" " + jwt +
					"\n" + padding,
			},
		})
		if err != nil {
			t.Fatalf("marshal error payload: %v", err)
		}

		sCode, sMsg := SanitizeErrorBodyWithOptions(errPayload, RedactOptions{RedactIPs: true})
		assertBoundedSingleLine(t, "seeded code", sCode)
		assertBoundedSingleLine(t, "seeded msg", sMsg)
		combined := sCode + " " + sMsg
		for _, leaked := range []string{sentinelPass, sentinelTok, sentinelAPIKey, sentinelCookie, jwt} {
			if strings.Contains(combined, leaked) {
				t.Fatalf("SanitizeErrorBody leaked secret %q in %q", leaked, combined)
			}
		}
	})
}
