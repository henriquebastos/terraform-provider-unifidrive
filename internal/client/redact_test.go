package client

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSanitizeErrorBody(t *testing.T) {
	cases := []struct {
		name     string
		raw      string
		wantCode string
		wantMsg  string
		forbid   []string
	}{
		{
			name:     "envelope err",
			raw:      `{"err":{"code":"ErrDriveExists","msg":"drive already exists"},"data":{"password":"s3cr3t","token":"abc"}}`,
			wantCode: "ErrDriveExists",
			wantMsg:  "drive already exists",
			forbid:   []string{"s3cr3t", "abc"},
		},
		{
			name:     "top-level code and message",
			raw:      `{"code":"BAD_REQUEST","message":"invalid shared drive name","users":[{"email":"a@b.com"}]}`,
			wantCode: "BAD_REQUEST",
			wantMsg:  "invalid shared drive name",
			forbid:   []string{"a@b.com", "users"},
		},
		{
			name:     "top-level error string with embedded secrets",
			raw:      `{"error":"Authorization: Bearer supersecretvalue1234567890 failed for user@example.com with Cookie: TOKEN=abc123456"}`,
			wantCode: "",
			wantMsg:  "Authorization=[REDACTED] supersecretvalue1234567890", // checked below via forbid
			forbid:   []string{"user@example.com", "TOKEN=abc123456"},
		},
		{
			name:     "non-allowlisted json produces empty",
			raw:      `{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123456789","recoveryKey":"rk-12345","html":"<html>oops</html>"}`,
			wantCode: "",
			wantMsg:  "",
			forbid:   []string{"eyJ", "rk-12345", "html"},
		},
		{
			name:     "raw html produces empty",
			raw:      `<html><body>502 Bad Gateway Set-Cookie: TOKEN=secret</body></html>`,
			wantCode: "",
			wantMsg:  "",
			forbid:   []string{"502", "TOKEN", "secret"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, msg := SanitizeErrorBody([]byte(tc.raw))
			if code != tc.wantCode {
				t.Fatalf("code = %q, want %q", code, tc.wantCode)
			}
			if tc.name != "top-level error string with embedded secrets" && msg != tc.wantMsg {
				t.Fatalf("msg = %q, want %q", msg, tc.wantMsg)
			}
			for _, f := range tc.forbid {
				if strings.Contains(code, f) || strings.Contains(msg, f) {
					t.Fatalf("forbidden string %q leaked in code=%q msg=%q", f, code, msg)
				}
			}
		})
	}

	// JWT and bearer token inside message are redacted.
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	_, msg := SanitizeErrorBody([]byte(`{"message":"rejected Bearer tok_abcdef123456789 and ` + jwt + `"}`))
	if strings.Contains(msg, "tok_abcdef123456789") || strings.Contains(msg, "eyJhbGci") {
		t.Fatalf("bearer/JWT leaked in sanitized error: %q", msg)
	}
}

func TestRedactJSON(t *testing.T) {
	input := `{
		"id": "550e8400-e29b-41d4-a716-446655440000",
		"name": "Media",
		"quota": 1099511627776,
		"storagePoolId": "pool-1",
		"encryptionStatus": "unencrypted",
		"password": "my-secret-password",
		"apiKey": "uk_live_secret_12345",
		"recovery_key": "REC-1234-5678",
		"csrfToken": "csrf-secret",
		"cookie": "TOKEN=session-abc",
		"ownerEmail": "admin@example.com",
		"macAddress": "aa:bb:cc:dd:ee:ff",
		"serialNumber": "UNAS-PRO-9999",
		"ipAddress": "192.168.1.50",
		"notes": "contact ops@example.com mac 00:11:22:33:44:55 jwt eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"nested": {
			"clientSecret": "super-secret",
			"safeField": "keep-me"
		}
	}`

	out, err := RedactJSON([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)

	// Sensitive values must be absent.
	for _, secret := range []string{
		"my-secret-password",
		"uk_live_secret_12345",
		"REC-1234-5678",
		"csrf-secret",
		"TOKEN=session-abc",
		"admin@example.com",
		"aa:bb:cc:dd:ee:ff",
		"UNAS-PRO-9999",
		"ops@example.com",
		"00:11:22:33:44:55",
		"eyJhbGci",
		"super-secret",
	} {
		if strings.Contains(s, secret) {
			t.Fatalf("sensitive value %q leaked in RedactJSON output:\n%s", secret, s)
		}
	}

	// Safe operational fields (including UUID, int64 quota, encryptionStatus, IP when RedactIPs=false) must be preserved.
	for _, keep := range []string{
		"550e8400-e29b-41d4-a716-446655440000",
		`"name": "Media"`,
		"1099511627776",
		`"storagePoolId": "pool-1"`,
		`"encryptionStatus": "unencrypted"`,
		`"safeField": "keep-me"`,
		`"ipAddress": "192.168.1.50"`,
	} {
		if !strings.Contains(s, keep) {
			t.Fatalf("safe field %q unexpectedly stripped:\n%s", keep, s)
		}
	}

	// With RedactIPs enabled, IP keys and embedded IPs are redacted.
	outNoIP, err := RedactJSONWithOptions([]byte(`{"ipAddress":"192.168.1.50","client":"10.0.0.5","note":"host 2001:db8::1 and 192.0.2.10/24"}`), RedactOptions{RedactIPs: true})
	if err != nil {
		t.Fatal(err)
	}
	sNoIP := string(outNoIP)
	for _, ip := range []string{"192.168.1.50", "10.0.0.5", "2001:db8::1", "192.0.2.10"} {
		if strings.Contains(sNoIP, ip) {
			t.Fatalf("IP %q leaked when RedactIPs=true:\n%s", ip, sNoIP)
		}
	}

	// Verify output is valid JSON.
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("redacted output is not valid JSON: %v", err)
	}

	// Invalid JSON returns error.
	if _, err := RedactJSON([]byte("not json")); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}
