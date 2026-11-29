package session

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// HashToken returns hex(sha256(raw)) for Redis key material.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func tokenKey(prefix, subjectType, tokenHash string) string {
	return fmt.Sprintf("%stoken:%s:%s", prefix, subjectType, tokenHash)
}

func indexKey(prefix, subjectType string, subjectID int64) string {
	return fmt.Sprintf("%ssession_zidx:%s:%d", prefix, subjectType, subjectID)
}
