package crypto

import (
	"testing"
)

// FuzzEnvelopeDecrypt verifies that arbitrary untrusted bytes never panic
// DecryptEnvelope and cannot silently authenticate without the original key.
func FuzzEnvelopeDecrypt(f *testing.F) {
	valid, err := EncryptEnvelope([]byte("seed payload"), "seed-pass", MinPBKDF2Iterations)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid, "wrong-pass")
	f.Add([]byte{}, "pw")
	f.Add([]byte(EnvelopeMagic), "pw")
	f.Add(valid[:len(valid)/2], "seed-pass")

	f.Fuzz(func(t *testing.T, data []byte, pass string) {
		if len(data) > 4096 || len(pass) > 128 {
			return
		}
		if pass == "seed-pass" {
			return
		}
		if _, err := DecryptEnvelope(data, pass); err == nil {
			t.Fatalf("unexpectedly authenticated fuzz payload (%d bytes) with non-matching passphrase", len(data))
		}
	})
}
