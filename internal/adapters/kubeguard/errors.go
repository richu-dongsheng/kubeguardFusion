package kubeguard

import "errors"

// Public errors intentionally contain no executable path, target path, process
// output, or underlying operating-system error text.
var (
	ErrInvalidConfiguration = errors.New("kubeguard adapter: invalid configuration")
	ErrInputNotFound        = errors.New("kubeguard adapter: input not found")
	ErrInputRejected        = errors.New("kubeguard adapter: input is outside the authorized YAML scope")
	ErrInputLimit           = errors.New("kubeguard adapter: input exceeds configured limits")
	ErrInputStaging         = errors.New("kubeguard adapter: unable to stage input safely")
	ErrInputCleanup         = errors.New("kubeguard adapter: unable to clean staged input")
	ErrScannerUnavailable   = errors.New("kubeguard adapter: scanner is unavailable")
	ErrExecution            = errors.New("kubeguard adapter: scanner execution failed")
	ErrTimeout              = errors.New("kubeguard adapter: scan timed out")
	ErrCancelled            = errors.New("kubeguard adapter: scan cancelled")
	ErrOutputLimit          = errors.New("kubeguard adapter: scanner output exceeds configured limits")
	ErrInvalidJSON          = errors.New("kubeguard adapter: scanner returned invalid JSON")
	ErrInvalidContract      = errors.New("kubeguard adapter: scanner returned an invalid JSON contract")
	ErrExitStatus           = errors.New("kubeguard adapter: scanner exit status does not match JSON status")
	ErrScannerFailed        = errors.New("kubeguard adapter: scanner reported FAILED")
)

// ScannerFailureError carries validated, versioned diagnostics from a FAILED
// JSON result. Its Error string is deliberately static and safe for logs.
type ScannerFailureError struct {
	Diagnostics []Diagnostic
}

func (e *ScannerFailureError) Error() string { return ErrScannerFailed.Error() }

func (e *ScannerFailureError) Unwrap() error { return ErrScannerFailed }
