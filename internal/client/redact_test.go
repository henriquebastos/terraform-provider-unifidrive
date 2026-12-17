package client

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSanitizeErrorBody(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		raw      string
		opts     RedactOptions
		wantCode string
		wantMsg  string
		exactMsg bool
		forbid   []string
		mustKeep []string
	}{
		{
			name:     "envelope err",
			raw:      `{"err":{"code":"ErrDriveExists","msg":"drive already exists"},"data":{"password":"s3cr3t","token":"abc"}}`,
			wantCode: "ErrDriveExists",
			wantMsg:  "drive already exists",
			exactMsg: true,
			forbid:   []string{"s3cr3t", "abc"},
		},
		{
			name:     "top-level code and message",
			raw:      `{"code":"BAD_REQUEST","message":"invalid shared drive name","users":[{"email":"a@b.com"}]}`,
			wantCode: "BAD_REQUEST",
			wantMsg:  "invalid shared drive name",
			exactMsg: true,
			forbid:   []string{"a@b.com", "users"},
		},
		{
			name:     "top-level error string with embedded secrets and multi-pair cookie",
			raw:      `{"error":"Authorization: Bearer supersecretvalue1234567890 failed for user@example.com with Cookie: TOKEN=abc123456; session=sess_xyz987; extra=priv42"}`,
			wantCode: "",
			forbid:   []string{"supersecretvalue1234567890", "user@example.com", "TOKEN=abc123456", "sess_xyz987", "priv42"},
			mustKeep: []string{redactedValue},
		},
		{
			name:     "sanitize error body with RedactIPs enabled",
			raw:      `{"code":"DENIED","message":"client 192.0.2.55 and ::1 and 2001:db8:: and fe80::1 blocked"}`,
			opts:     RedactOptions{RedactIPs: true},
			wantCode: "DENIED",
			forbid:   []string{"192.0.2.55", "::1", "2001:db8::", "fe80::1"},
			mustKeep: []string{redactedIPValue, "blocked"},
		},
		{
			name:     "non-allowlisted json produces empty",
			raw:      `{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123456789","recoveryKey":"rk-12345","html":"<html>oops</html>"}`,
			wantCode: "",
			wantMsg:  "",
			exactMsg: true,
			forbid:   []string{"eyJ", "rk-12345", "html"},
		},
		{
			name:     "raw html produces empty",
			raw:      `<html><body>502 Bad Gateway Set-Cookie: TOKEN=secret; Path=/</body></html>`,
			wantCode: "",
			wantMsg:  "",
			exactMsg: true,
			forbid:   []string{"502", "TOKEN", "secret"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, msg := SanitizeErrorBodyWithOptions([]byte(tc.raw), tc.opts)
			if code != tc.wantCode {
				t.Fatalf("code = %q, want %q", code, tc.wantCode)
			}
			if tc.exactMsg && msg != tc.wantMsg {
				t.Fatalf("msg = %q, want %q", msg, tc.wantMsg)
			}
			for _, f := range tc.forbid {
				if strings.Contains(code, f) || strings.Contains(msg, f) {
					t.Fatalf("forbidden string %q leaked in code=%q msg=%q", f, code, msg)
				}
			}
			for _, k := range tc.mustKeep {
				if !strings.Contains(msg, k) {
					t.Fatalf("expected %q in msg=%q", k, msg)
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
	t.Parallel()
	opaqueWithSlash := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+AbCdEf/GhIjKlMnOp=="
	opaqueAlongsidePath := "secretToken0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	input := `{
		"id": "550e8400-e29b-41d4-a716-446655440000",
		"name": "Media",
		"role": "admin",
		"permission": "rw",
		"type": "shared",
		"status": "active",
		"raid": "raid1",
		"quota": 1099511627776,
		"storage_pool_id": "pool-1",
		"storagePoolId": "pool-1",
		"encryptionStatus": "unencrypted",
		"username": "jdoe",
		"fullName": "Jane Doe",
		"first_name": "Jane",
		"lastName": "Doe",
		"phone": "+1-555-0100",
		"mobile": "+1-555-0199",
		"cert": "CERT-DATA",
		"certificate": "PEM-CERT-DATA",
		"privateInfo": "private-val",
		"salt": "random-salt",
		"passwordHash": "$2a$10$hash",
		"pin": "123456",
		"seed": "totp-seed",
		"signature": "sig-abc",
		"oauthState": "oauth-val",
		"refreshToken": "refresh-val",
		"password": "my-secret-password",
		"apiKey": "uk_live_secret_12345",
		"recovery_key": "REC-1234-5678",
		"csrfToken": "csrf-secret",
		"cookie": "TOKEN=session-abc; other=def",
		"ownerEmail": "admin@example.com",
		"macAddress": "aa:bb:cc:dd:ee:ff",
		"serialNumber": "UNAS-PRO-9999",
		"ipAddress": "192.168.1.50",
		"logLine": "/var/nfs/shared/media failed with ` + opaqueAlongsidePath + `",
		"blobLine": "` + opaqueWithSlash + `",
		"headerLine": "Set-Cookie: TOKEN=aaa111; session=bbb222; Path=/; HttpOnly",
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
		"jdoe",
		"Jane Doe",
		"Jane",
		"Doe",
		"+1-555-0100",
		"+1-555-0199",
		"CERT-DATA",
		"PEM-CERT-DATA",
		"private-val",
		"random-salt",
		"$2a$10$hash",
		"123456",
		"totp-seed",
		"sig-abc",
		"oauth-val",
		"refresh-val",
		"my-secret-password",
		"uk_live_secret_12345",
		"REC-1234-5678",
		"csrf-secret",
		"TOKEN=session-abc",
		"admin@example.com",
		"aa:bb:cc:dd:ee:ff",
		"UNAS-PRO-9999",
		opaqueAlongsidePath,
		opaqueWithSlash,
		"aaa111",
		"bbb222",
		"ops@example.com",
		"00:11:22:33:44:55",
		"eyJhbGci",
		"super-secret",
	} {
		if strings.Contains(s, secret) {
			t.Fatalf("sensitive value %q leaked in RedactJSON output:\n%s", secret, s)
		}
	}

	// Safe structural Drive fields & path prefix must be preserved.
	for _, keep := range []string{
		"550e8400-e29b-41d4-a716-446655440000",
		`"name": "Media"`,
		`"role": "admin"`,
		`"permission": "rw"`,
		`"type": "shared"`,
		`"status": "active"`,
		`"raid": "raid1"`,
		"1099511627776",
		`"storage_pool_id": "pool-1"`,
		`"storagePoolId": "pool-1"`,
		`"encryptionStatus": "unencrypted"`,
		`"safeField": "keep-me"`,
		`/var/nfs/shared/media`,
		`"ipAddress": "192.168.1.50"`,
	} {
		if !strings.Contains(s, keep) {
			t.Fatalf("safe field %q unexpectedly stripped:\n%s", keep, s)
		}
	}

	// With RedactIPs enabled, IPv4 and compressed IPv6 forms are all redacted.
	outNoIP, err := RedactJSONWithOptions([]byte(`{"ipAddress":"192.168.1.50","client":"10.0.0.5","note":"hosts ::1 [::1] 2001:db8:: fe80::1 2001:db8::1/64 and 192.0.2.10/24 time 12:34:56"}`), RedactOptions{RedactIPs: true})
	if err != nil {
		t.Fatal(err)
	}
	sNoIP := string(outNoIP)
	for _, ip := range []string{"192.168.1.50", "10.0.0.5", "::1", "2001:db8::", "fe80::1", "192.0.2.10"} {
		if strings.Contains(sNoIP, ip) {
			t.Fatalf("IP %q leaked when RedactIPs=true:\n%s", ip, sNoIP)
		}
	}
	if !strings.Contains(sNoIP, "12:34:56") {
		t.Fatalf("timestamp 12:34:56 was falsely redacted:\n%s", sNoIP)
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

func TestRedactJSONAppliedStorageProfileDisplayNamePII(t *testing.T) {
	t.Parallel()
	input := `{
		"data": [
			{
				"id": "44444444-4444-4444-8444-444444444444",
				"status": "active",
				"role": "admin",
				"appliedStorageProfile": {
					"enable": true,
					"id": "88888888-8888-4888-8888-888888888888",
					"name": "Alice Personal Drive",
					"displayName": "Alice Example",
					"label": "Alice Home",
					"quota": -1,
					"storagePoolId": "11111111-1111-4111-8111-111111111111"
				},
				"storageProfile": {
					"id": "99999999-9999-4999-8999-999999999999",
					"name": "Bob Private Profile"
				},
				"sharedDrive": {
					"id": "77777777-7777-4777-8777-777777777777",
					"name": "Shared_Drive_Example",
					"status": "active"
				},
				"pool": {
					"id": "11111111-1111-4111-8111-111111111111",
					"name": "Storage Pool 1"
				}
			}
		]
	}`

	out, err := RedactJSON([]byte(input))
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	s := string(out)

	for _, pii := range []string{
		"Alice Personal Drive",
		"Alice Example",
		"Alice Home",
		"Bob Private Profile",
	} {
		if strings.Contains(s, pii) {
			t.Fatalf("storage profile display-name PII %q leaked:\n%s", pii, s)
		}
	}

	for _, keep := range []string{
		`"id": "44444444-4444-4444-8444-444444444444"`,
		`"id": "88888888-8888-4888-8888-888888888888"`,
		`"storagePoolId": "11111111-1111-4111-8111-111111111111"`,
		`"role": "admin"`,
		`"status": "active"`,
		`"name": "Shared_Drive_Example"`,
		`"name": "Storage Pool 1"`,
	} {
		if !strings.Contains(s, keep) {
			t.Fatalf("structural key %q was unexpectedly stripped:\n%s", keep, s)
		}
	}
}
