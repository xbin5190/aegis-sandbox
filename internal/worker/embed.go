package worker

import (
	"bytes"
	_ "embed"
	"os"
)

//go:embed pyworker/worker.py
var PythonWorkerScript []byte

// WriteWorkerScript writes the embedded Python worker script with LF line endings
// and read-only permissions (0444) so sandboxed user code cannot tamper with it.
func WriteWorkerScript(dstPath string) error {
	normalized := bytes.ReplaceAll(PythonWorkerScript, []byte("\r\n"), []byte("\n"))
	_ = os.Remove(dstPath)
	return os.WriteFile(dstPath, normalized, 0o444)
}
