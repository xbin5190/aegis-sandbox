package isolation

import (
	"encoding/binary"
	"testing"
)

func TestBuildSeccompBPFStructure(t *testing.T) {
	raw, err := BuildSeccompBPF()
	if err != nil {
		t.Fatalf("BuildSeccompBPF failed: %v", err)
	}
	// Each struct sock_filter is 8 bytes
	if len(raw)%8 != 0 {
		t.Fatalf("expected BPF byte length multiple of 8, got %d", len(raw))
	}
	count := len(raw) / 8
	expectedCount := len(DefaultBlockedSyscallsX86_64) + 6
	if count != expectedCount {
		t.Fatalf("expected %d instructions, got %d", expectedCount, count)
	}

	// Verify last two instructions are ALLOW then ERRNO|EPERM
	allowOff := (count - 2) * 8
	epermOff := (count - 1) * 8
	allowK := binary.LittleEndian.Uint32(raw[allowOff+4 : allowOff+8])
	epermK := binary.LittleEndian.Uint32(raw[epermOff+4 : epermOff+8])
	if allowK != seccompRetAllow {
		t.Fatalf("expected second-to-last K=SECCOMP_RET_ALLOW, got 0x%x", allowK)
	}
	if epermK != (seccompRetErrno | errnoEPERM) {
		t.Fatalf("expected last K=SECCOMP_RET_ERRNO|EPERM, got 0x%x", epermK)
	}

	// Verify first blocked syscall check jumps directly to eperm instruction
	firstCheckIdx := 4
	firstCheckJT := raw[firstCheckIdx*8+2]
	if firstCheckIdx+1+int(firstCheckJT) != count-1 {
		t.Fatalf("first jump target mismatch: %d != %d", firstCheckIdx+1+int(firstCheckJT), count-1)
	}
}
