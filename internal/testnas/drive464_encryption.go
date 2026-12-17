package testnas

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

func (s *Server) handlePoolEncryptionAuthLocked(w http.ResponseWriter, r *http.Request, poolID string) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrReadBody", "msg": "failed to read body"})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		writeEnvelope(w, http.StatusBadRequest, nil, map[string]string{"code": "ErrJSON", "msg": "invalid json"})
		return
	}
	s.poolAuthRequests = append(s.poolAuthRequests, poolID)
	expected, ok := s.poolPasswords[poolID]
	if !ok || expected == "" || req.Password != expected {
		writeEnvelope(w, http.StatusUnauthorized, nil, map[string]string{
			"code": "ErrInvalidEncryptionPassword",
			"msg":  "invalid storage pool encryption password",
		})
		return
	}
	s.nextPoolAuthSeq++
	tok := fmt.Sprintf("enc-tok-%d", s.nextPoolAuthSeq)
	if s.poolAuthTokens == nil {
		s.poolAuthTokens = make(map[string]string)
	}
	s.poolAuthTokens[tok] = poolID
	writeEnvelope(w, http.StatusOK, map[string]string{"accessToken": tok}, nil)
}
