package isolation

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

// Classic BPF (cBPF) constants from linux/filter.h and linux/seccomp.h (x86_64).
const (
	bpfLD  uint16 = 0x00
	bpfW   uint16 = 0x00
	bpfABS uint16 = 0x20
	bpfJMP uint16 = 0x05
	bpfJEQ uint16 = 0x10
	bpfK   uint16 = 0x00
	bpfRET uint16 = 0x06

	seccompDataOffsetNR   uint32 = 0
	seccompDataOffsetArch uint32 = 4

	auditArchX86_64 uint32 = 0xc000003e

	seccompRetKillProcess uint32 = 0x80000000
	seccompRetErrno       uint32 = 0x00050000
	seccompRetAllow       uint32 = 0x7fff0000

	errnoEPERM uint32 = 1
)

// High-risk Linux x86_64 syscall numbers blocked inside the sandbox.
// Returning EPERM prevents privilege escalation, namespace/mount escape,
// ptrace injection, kernel module loading, eBPF, keyring, and io_uring attacks.
var DefaultBlockedSyscallsX86_64 = []uint32{
	// Process tracing, cross-process memory, personality
	101, // ptrace
	135, // personality
	298, // perf_event_open
	310, // process_vm_readv
	311, // process_vm_writev
	312, // kcmp
	321, // bpf
	323, // userfaultfd

	// Filesystem mount, namespace, chroot escape
	155, // pivot_root
	161, // chroot
	165, // mount
	166, // umount2
	272, // unshare
	308, // setns
	428, // open_tree
	429, // move_mount
	430, // fsopen
	431, // fsconfig
	432, // fsmount
	433, // fspick

	// Kernel modules, reboot, kexec, swap, syslog, raw I/O ports
	103, // syslog
	163, // acct
	167, // swapon
	168, // swapoff
	169, // reboot
	170, // sethostname
	171, // setdomainname
	172, // iopl
	173, // ioperm
	175, // init_module
	176, // delete_module
	246, // kexec_load
	313, // finit_module
	320, // kexec_file_load

	// Clock, keyring, open-by-handle, io_uring CVE surface
	159, // adjtimex
	164, // settimeofday
	212, // lookup_dcookie
	227, // clock_settime
	248, // add_key
	249, // request_key
	250, // keyctl
	303, // name_to_handle_at
	304, // open_by_handle_at
	305, // clock_adjtime
	425, // io_uring_setup
	426, // io_uring_enter
	427, // io_uring_register
}

type sockFilter struct {
	Code uint16
	JT   uint8
	JF   uint8
	K    uint32
}

// BuildSeccompBPF compiles a pure-Go classic BPF seccomp filter for x86_64.
// Non-x86_64 syscalls (e.g. 32-bit int 0x80) are killed immediately; blocked
// syscalls return EPERM; all other syscalls needed by Python/libc are allowed.
func BuildSeccompBPF(extraBlocked ...uint32) ([]byte, error) {
	seen := make(map[uint32]struct{}, len(DefaultBlockedSyscallsX86_64)+len(extraBlocked))
	blocked := make([]uint32, 0, len(DefaultBlockedSyscallsX86_64)+len(extraBlocked))
	for _, nr := range DefaultBlockedSyscallsX86_64 {
		if _, ok := seen[nr]; !ok {
			seen[nr] = struct{}{}
			blocked = append(blocked, nr)
		}
	}
	for _, nr := range extraBlocked {
		if _, ok := seen[nr]; !ok {
			seen[nr] = struct{}{}
			blocked = append(blocked, nr)
		}
	}
	if len(blocked) > 250 {
		return nil, fmt.Errorf("isolation: blocked syscall count %d exceeds cBPF uint8 jump limit", len(blocked))
	}

	insns := make([]sockFilter, 0, len(blocked)+6)
	// 1. Validate architecture == AUDIT_ARCH_X86_64
	insns = append(insns,
		sockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompDataOffsetArch},
		sockFilter{Code: bpfJMP | bpfJEQ | bpfK, JT: 1, JF: 0, K: auditArchX86_64},
		sockFilter{Code: bpfRET | bpfK, K: seccompRetKillProcess},
	)
	// 2. Load syscall number
	insns = append(insns,
		sockFilter{Code: bpfLD | bpfW | bpfABS, K: seccompDataOffsetNR},
	)
	// 3. Compare against blocklist; match jumps to final EPERM return
	n := len(blocked)
	for i, nr := range blocked {
		jt := uint8(n - i)
		insns = append(insns, sockFilter{
			Code: bpfJMP | bpfJEQ | bpfK,
			JT:   jt,
			JF:   0,
			K:    nr,
		})
	}
	// 4. Default allow, followed by EPERM target
	insns = append(insns,
		sockFilter{Code: bpfRET | bpfK, K: seccompRetAllow},
		sockFilter{Code: bpfRET | bpfK, K: seccompRetErrno | errnoEPERM},
	)

	var buf bytes.Buffer
	buf.Grow(len(insns) * 8)
	for _, ins := range insns {
		if err := binary.Write(&buf, binary.LittleEndian, ins); err != nil {
			return nil, fmt.Errorf("isolation: encode bpf instruction: %w", err)
		}
	}
	return buf.Bytes(), nil
}

// WriteSeccompBPF writes the compiled BPF program to dstPath (mode 0444).
func WriteSeccompBPF(dstPath string, extraBlocked ...uint32) error {
	raw, err := BuildSeccompBPF(extraBlocked...)
	if err != nil {
		return err
	}
	_ = os.Remove(dstPath)
	return os.WriteFile(dstPath, raw, 0o444)
}
