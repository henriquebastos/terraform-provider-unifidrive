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

func fuzzSentinel(parts ...string) string {
	return strings.Join(parts, "")
}

func FuzzRedactJSON(f *testing.F) {
	jwt := fuzzSyntheticJWT()
	sentinelPass := fuzzSentinel("fuzz", "Pass", "Value_", "9911")
	sentinelTok := fuzzSentinel("fuzz", "Tok", "Value_", "8822")
	sentinelAPIKey := fuzzSentinel("fuzz", "Api", "Key", "Value_", "7733")
	sentinelCookie := fuzzSentinel("fuzz", "Cookie", "Value_", "6644")

	// Regression seed: splicing sentinelTok out with "" would reconstruct sentinelPass.
	spliceCounterexample := fuzzSentinel("fuzzPass", sentinelTok, "Value_", "9911")

	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`{"id":"d-1","name":"Media","quota":1000}`),
		[]byte(`{"password":"p","token":"t","api_key":"k","cookie":"c"}`),
		[]byte(`{"nested":[{"authorization":"Bearer ` + sentinelTok + `"},{"note":"` + jwt + `"}]}`),
		[]byte(`{"appliedStorageProfile":{"name":"Alice","id":"p-1"},"ip":"192.0.2.10"}`),
		[]byte(spliceCounterexample),
		[]byte(`not-json`),
		[]byte(``),
		[]byte(`null`),
		[]byte(`"plain string"`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 4096 {
			return
		}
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

		// Replace sentinel values with a separator ("!") rather than "" so
		// stripping one sentinel cannot splice surrounding bytes into another.
		padding := string(raw)
		for _, s := range []string{sentinelPass, sentinelTok, sentinelAPIKey, sentinelCookie, jwt} {
			padding = strings.ReplaceAll(padding, s, "!")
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
	sentinelPass := fuzzSentinel("err", "Pass", "Val_", "9911")
	sentinelTok := fuzzSentinel("err", "Tok", "Val_", "8822")
	sentinelAPIKey := fuzzSentinel("err", "Api", "Key", "Val_", "7733")
	sentinelCookie := fuzzSentinel("err", "Cookie", "Val_", "6644")

	// Regression seed: splicing sentinelTok out with "" would reconstruct sentinelPass.
	spliceCounterexample := fuzzSentinel("errPass", sentinelTok, "Val_", "9911")

	seeds := [][]byte{
		[]byte(``),
		[]byte(`not-json`),
		[]byte(`{"err":{"code":"E_AUTH","msg":"failed with token=` + sentinelTok + `"}}`),
		[]byte(`{"code":"401","message":"line1\nline2\r\npassword=` + sentinelPass + `"}`),
		[]byte(`{"error":{"code":"ERR","message":"` + jwt + `"}}`),
		[]byte(`{"msg":"cookie=` + sentinelCookie + `\t192.0.2.55"}`),
		[]byte(spliceCounterexample),
		[]byte(`{"err":"string error body"}`),
	}
	for _, s := range seeds {
		f.Add(s)
	}

	const preservedMarker = "marker_ok_42"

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
		if len(raw) > 4096 {
			return
		}
		code, msg := SanitizeErrorBody(raw)
		assertBoundedSingleLine(t, "code", code)
		assertBoundedSingleLine(t, "msg", msg)

		codeIP, msgIP := SanitizeErrorBodyWithOptions(raw, RedactOptions{RedactIPs: true})
		assertBoundedSingleLine(t, "codeIP", codeIP)
		assertBoundedSingleLine(t, "msgIP", msgIP)

		padding := string(raw)
		for _, s := range []string{sentinelPass, sentinelTok, sentinelAPIKey, sentinelCookie, jwt} {
			padding = strings.ReplaceAll(padding, s, "!")
		}
		if len(padding) > 64 {
			padding = padding[:64]
		}

		// Place the preserved non-secret marker and JWT before cookie=... on
		// separate lines so reCookieHeader cannot mask JWT redaction and we
		// verify error extraction actually preserved non-secret content.
		errPayload, err := json.Marshal(map[string]any{
			"err": map[string]any{
				"code": "E_FUZZ " + padding,
				"msg": preservedMarker + " " + jwt +
					"\npassword=" + sentinelPass +
					" token=" + sentinelTok +
					" api_key=" + sentinelAPIKey +
					"\ncookie=" + sentinelCookie +
					"\n" + padding,
			},
		})
		if err != nil {
			t.Fatalf("marshal error payload: %v", err)
		}

		sCode, sMsg := SanitizeErrorBodyWithOptions(errPayload, RedactOptions{RedactIPs: true})
		assertBoundedSingleLine(t, "seeded code", sCode)
		assertBoundedSingleLine(t, "seeded msg", sMsg)
		if !strings.Contains(sMsg, preservedMarker) {
			t.Fatalf("SanitizeErrorBody dropped non-secret marker %q in %q", preservedMarker, sMsg)
		}
		combined := sCode + " " + sMsg
		for _, leaked := range []string{sentinelPass, sentinelTok, sentinelAPIKey, sentinelCookie, jwt} {
			if strings.Contains(combined, leaked) {
				t.Fatalf("SanitizeErrorBody leaked secret %q in %q", leaked, combined)
			}
		}
	})
}
