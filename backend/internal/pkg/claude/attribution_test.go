package claude

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/cespare/xxhash/v2"
	"github.com/stretchr/testify/require"
)

func TestReplaceAttestationPlaceholder_ReplacesPlaceholderWithSeededXXHash(t *testing.T) {
	body := []byte(`{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.81.abc; cc_entrypoint=cli; cch=00000;"}],"messages":[{"role":"user","content":[{"type":"text","text":"hello"}]}]}`)
	text := "x-anthropic-billing-header: cc_version=2.1.81.abc; cc_entrypoint=cli; cch=00000;"

	d := xxhash.NewWithSeed(AttestationSeed)
	_, err := d.Write(body)
	require.NoError(t, err)
	want := fmt.Sprintf("%05x", d.Sum64()&AttestationMask)

	signed := ReplaceAttestationPlaceholder(text, want)
	require.Contains(t, signed, "cch="+want)
	require.NotContains(t, signed, AttestationPlaceholder)
}

func TestReplaceAttestationPlaceholder_NoPlaceholderReturnsOriginalText(t *testing.T) {
	text := "x-anthropic-billing-header: cc_version=2.1.81.abc; cc_entrypoint=cli;"

	signed := ReplaceAttestationPlaceholder(text, "abcde")
	require.Equal(t, text, signed)
}

func TestComputeMessageFingerprint_UsesUnicodeCodePoints(t *testing.T) {
	message := "你a好b世c界d🙂e日本語fghijklmnop"
	version := "2.1.81"
	runes := []rune(message)
	selected := string([]rune{runes[4], runes[7], runes[20]})
	sum := sha256.Sum256([]byte(FingerprintSalt + selected + version))
	want := hex.EncodeToString(sum[:])[:3]

	require.Equal(t, want, ComputeMessageFingerprint(message, version))
}
