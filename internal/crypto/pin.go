package crypto

import (
	"fmt"
	"os"
	"strings"
)

// TrustedKeyEnv allows pinning the expected Ed25519 key fingerprint outside $DEADBOLT_HOME
// (for example in shell profile or CI env) to detect full home/keyring replacement.
const TrustedKeyEnv = "DEADBOLT_TRUSTED_KEY_ID"

// CheckTrustedKeyPin verifies kr.KeyID matches DEADBOLT_TRUSTED_KEY_ID when set.
func CheckTrustedKeyPin(kr *Keyring) error {
	expected := strings.TrimSpace(os.Getenv(TrustedKeyEnv))
	if expected == "" {
		return nil
	}
	if kr == nil {
		return fmt.Errorf("%s=%s is set, but no keyring is loaded", TrustedKeyEnv, expected)
	}
	if kr.KeyID != expected {
		return fmt.Errorf("keyring key_id mismatch: got %q, %s pins %q (possible home/keyring replacement)", kr.KeyID, TrustedKeyEnv, expected)
	}
	return nil
}
