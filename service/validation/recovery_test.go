package validation

import "testing"

func TestRecoveryCode(t *testing.T) {
	for _, ok := range []string{"abcde-12345", "ABCDE12345", "abcde 12345"} {
		if RecoveryCode(ok) != nil {
			t.Errorf("%q rejected", ok)
		}
	}
	for _, bad := range []string{"", "abcde-1234", "abcde-123456", "abcde_12345", "' OR 1=1 --", "abcde-1234<"} {
		if RecoveryCode(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
