package abi_tests

import "testing"

func TestABIVersion(t *testing.T) {
	if got := ABIVersion(); got != 1 {
		t.Fatalf("ABIVersion() = %d, want 1", got)
	}
}
