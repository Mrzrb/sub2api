package claude

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/cespare/xxhash/v2"
)

const (
	// FingerprintSalt must stay in sync with Claude Code's attribution logic.
	FingerprintSalt = "59cf53e54c78"
	// AttestationSeed mirrors Claude Code's xxHash64 seed for cch signing.
	AttestationSeed uint64 = 0x6E52736AC806831E
	// AttestationMask truncates the hash to the 5-hex-digit token sent as cch.
	AttestationMask uint64 = 0xFFFFF
	// AttestationPlaceholder is injected into the billing header before signing.
	AttestationPlaceholder = "cch=00000"
)

// ComputeMessageFingerprint mirrors Claude Code's attribution fingerprint:
// SHA256(salt + msg[4] + msg[7] + msg[20] + version)[:3], where msg indexing
// follows JavaScript string semantics (Unicode code points, not UTF-8 bytes).
func ComputeMessageFingerprint(messageText, version string) string {
	indices := []int{4, 7, 20}
	var chars strings.Builder
	chars.Grow(len(indices))
	runes := []rune(messageText)
	for _, idx := range indices {
		if idx >= 0 && idx < len(runes) {
			chars.WriteRune(runes[idx])
		} else {
			chars.WriteByte('0')
		}
	}

	sum := sha256.Sum256([]byte(FingerprintSalt + chars.String() + version))
	return hex.EncodeToString(sum[:])[:3]
}

// BuildBillingHeader builds the Claude Code attribution system block text.
func BuildBillingHeader(version, entrypoint, fingerprint, attestationToken, workload string) string {
	if version == "" || fingerprint == "" {
		return ""
	}
	if entrypoint == "" {
		entrypoint = "cli"
	}

	var b strings.Builder
	b.WriteString("x-anthropic-billing-header: cc_version=")
	b.WriteString(version)
	b.WriteByte('.')
	b.WriteString(fingerprint)
	b.WriteString("; cc_entrypoint=")
	b.WriteString(entrypoint)
	b.WriteByte(';')
	if attestationToken != "" {
		b.WriteString(" cch=")
		b.WriteString(attestationToken)
		b.WriteByte(';')
	}
	if workload != "" {
		b.WriteString(" cc_workload=")
		b.WriteString(workload)
		b.WriteByte(';')
	}
	return b.String()
}

// HasAttestationPlaceholder reports whether the given text still contains the
// unsigned cch placeholder.
func HasAttestationPlaceholder(text string) bool {
	return strings.Contains(text, AttestationPlaceholder)
}

// ComputeAttestationToken mirrors Claude Code's cch algorithm:
// xxHash64(body, seed) truncated to 5 lowercase hex digits.
func ComputeAttestationToken(body []byte) string {
	d := xxhash.NewWithSeed(AttestationSeed)
	_, _ = d.Write(body)
	return fmt.Sprintf("%05x", d.Sum64()&AttestationMask)
}

// ReplaceAttestationPlaceholder replaces the first cch placeholder in a billing
// header text block with the computed token.
func ReplaceAttestationPlaceholder(text, token string) string {
	if token == "" || !HasAttestationPlaceholder(text) {
		return text
	}
	return strings.Replace(text, AttestationPlaceholder, "cch="+token, 1)
}
