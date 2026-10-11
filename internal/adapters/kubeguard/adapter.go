package kubeguard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultTimeout        = 60 * time.Second
	defaultMaxInputBytes  = 16 << 20
	defaultMaxInputFiles  = 256
	defaultMaxWalkEntries = 4096
	defaultMaxStdoutBytes = 8 << 20
	defaultMaxStderrBytes = 1 << 20
	processWaitDelay      = 2 * time.Second

	maxTimeout        = 5 * time.Minute
	maxInputBytes     = 64 << 20
	maxInputFiles     = 4096
	maxWalkEntries    = 16384
	maxStdoutBytes    = 32 << 20
	maxStderrBytes    = 4 << 20
	processNamePrefix = "kubeguard-fusion-scan-"
)

// Config selects a Python interpreter and pins access to one trusted engine
// checkout and one authorized YAML input root. Zero limits use conservative
// defaults; values above the package ceilings are rejected.
type Config struct {
	PythonExecutable string
	EngineDir        string
	AllowedRoot      string

	Timeout        time.Duration
	MaxInputBytes  int64
	MaxInputFiles  int
	MaxWalkEntries int
	MaxStdoutBytes int64
	MaxStderrBytes int64
}

// Adapter executes only `cli.py scan-json <staged-target>` and validates its
// JSON Contract 1.0 output. It never invokes the scanner's fixer or Kubernetes.
type Adapter struct {
	pythonExecutable string
	engineDir        string
	allowedRoot      string
	config           Config
}

// Scanner is the narrow Q2-owned port exposed by this adapter. It has no
// command-string, Kubernetes write, or fixer capability.
type Scanner interface {
	Scan(ctx context.Context, target string) (Result, error)
}

type stagedInput struct {
	path string
	dir  string
}

// New creates the adapter after validating the trusted engine and input root.
// The interpreter is not invoked until Scan, so a missing interpreter is
// reported there as ErrScannerUnavailable.
func New(config Config) (*Adapter, error) {
	if strings.TrimSpace(config.PythonExecutable) == "" || strings.ContainsRune(config.PythonExecutable, '\x00') {
		return nil, ErrInvalidConfiguration
	}
	var err error
	if config.Timeout == 0 {
		config.Timeout = defaultTimeout
	}
	if config.MaxInputBytes == 0 {
		config.MaxInputBytes = defaultMaxInputBytes
	}
	if config.MaxInputFiles == 0 {
		config.MaxInputFiles = defaultMaxInputFiles
	}
	if config.MaxWalkEntries == 0 {
		config.MaxWalkEntries = defaultMaxWalkEntries
	}
	if config.MaxStdoutBytes == 0 {
		config.MaxStdoutBytes = defaultMaxStdoutBytes
	}
	if config.MaxStderrBytes == 0 {
		config.MaxStderrBytes = defaultMaxStderrBytes
	}
	if config.Timeout < time.Millisecond || config.Timeout > maxTimeout ||
		config.MaxInputBytes < 1 || config.MaxInputBytes > maxInputBytes ||
		config.MaxInputFiles < 1 || config.MaxInputFiles > maxInputFiles ||
		config.MaxWalkEntries < 1 || config.MaxWalkEntries > maxWalkEntries ||
		config.MaxStdoutBytes < 1 || config.MaxStdoutBytes > maxStdoutBytes ||
		config.MaxStderrBytes < 1 || config.MaxStderrBytes > maxStderrBytes {
		return nil, ErrInvalidConfiguration
	}

	engineDir, err := canonicalDirectory(config.EngineDir)
	if err != nil {
		return nil, ErrScannerUnavailable
	}
	cliInfo, err := os.Stat(filepath.Join(engineDir, "cli.py"))
	if err != nil || !cliInfo.Mode().IsRegular() {
		return nil, ErrScannerUnavailable
	}
	allowedRoot, err := canonicalDirectory(config.AllowedRoot)
	if err != nil {
		return nil, ErrInvalidConfiguration
	}

	python := config.PythonExecutable
	if !filepath.IsAbs(python) && (strings.ContainsAny(python, `/\`) || filepath.VolumeName(python) != "") {
		python, err = filepath.Abs(python)
		if err != nil {
			return nil, ErrInvalidConfiguration
		}
	}

	return &Adapter{
		pythonExecutable: python,
		engineDir:        engineDir,
		allowedRoot:      allowedRoot,
		config:           config,
	}, nil
}

func canonicalDirectory(path string) (string, error) {
	if strings.TrimSpace(path) == "" || strings.ContainsRune(path, '\x00') {
		return "", ErrInvalidConfiguration
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.IsDir() {
		return "", ErrInvalidConfiguration
	}
	return resolved, nil
}

// Scan runs the pinned scanner against a bounded private snapshot of target.
// The returned scanner result is never a Fusion Finding or risk decision.
func (a *Adapter) Scan(ctx context.Context, target string) (result Result, scanErr error) {
	if a == nil || ctx == nil {
		return Result{}, ErrInvalidConfiguration
	}
	runCtx, cancel := context.WithTimeout(ctx, a.config.Timeout)
	defer cancel()

	staged, err := a.stageInput(runCtx, target)
	if err != nil {
		if contextErr := contextFailure(ctx, runCtx); contextErr != nil {
			return Result{}, contextErr
		}
		return Result{}, err
	}
	defer func() {
		if err := os.RemoveAll(staged.dir); err != nil {
			result = Result{}
			scanErr = ErrInputCleanup
		}
	}()

	stdout := newLimitedBuffer(a.config.MaxStdoutBytes, cancel)
	stderr := newLimitedBuffer(a.config.MaxStderrBytes, cancel)
	// CommandContext terminates the direct Python child on timeout/cancellation;
	// the pinned scan-json CLI starts no child processes. WaitDelay also bounds
	// pipe draining on Windows if a child fails to close inherited handles.
	command := exec.CommandContext(runCtx, a.pythonExecutable, "cli.py", "scan-json", staged.path)
	command.Dir = a.engineDir
	command.Env = scannerEnvironment()
	command.WaitDelay = processWaitDelay
	command.Stdout = stdout
	command.Stderr = stderr

	if err := command.Start(); err != nil {
		if contextErr := contextFailure(ctx, runCtx); contextErr != nil {
			return Result{}, contextErr
		}
		return Result{}, ErrScannerUnavailable
	}
	waitErr := command.Wait()
	if stdout.overflowed() || stderr.overflowed() {
		return Result{}, ErrOutputLimit
	}
	if contextErr := contextFailure(ctx, runCtx); contextErr != nil {
		return Result{}, contextErr
	}

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(waitErr, &exitErr) {
			return Result{}, ErrExecution
		}
		exitCode = exitErr.ExitCode()
	}

	result, err = parseContract(stdout.Bytes())
	if err != nil {
		return Result{}, err
	}
	if (result.Status == StatusFailed && exitCode == 0) || (result.Status != StatusFailed && exitCode != 0) {
		return Result{}, ErrExitStatus
	}
	if result.Status == StatusFailed {
		return result, &ScannerFailureError{Diagnostics: append([]Diagnostic(nil), result.Diagnostics...)}
	}
	return result, nil
}

func contextFailure(parent, run context.Context) error {
	if errors.Is(parent.Err(), context.DeadlineExceeded) || errors.Is(run.Err(), context.DeadlineExceeded) {
		return ErrTimeout
	}
	if errors.Is(parent.Err(), context.Canceled) || errors.Is(run.Err(), context.Canceled) {
		return ErrCancelled
	}
	return nil
}

func (a *Adapter) stageInput(ctx context.Context, target string) (staged stagedInput, stageErr error) {
	if strings.TrimSpace(target) == "" || strings.ContainsRune(target, '\x00') {
		return stagedInput{}, ErrInputRejected
	}
	targetAbs, err := filepath.Abs(target)
	if err != nil || !pathWithin(a.allowedRoot, targetAbs) {
		return stagedInput{}, ErrInputRejected
	}
	canonicalTarget, err := filepath.EvalSymlinks(targetAbs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return stagedInput{}, ErrInputNotFound
		}
		return stagedInput{}, ErrInputRejected
	}
	if !pathWithin(a.allowedRoot, canonicalTarget) {
		return stagedInput{}, ErrInputRejected
	}
	info, err := os.Stat(canonicalTarget)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return stagedInput{}, ErrInputNotFound
		}
		return stagedInput{}, ErrInputRejected
	}

	tempDir, err := os.MkdirTemp("", processNamePrefix)
	if err != nil {
		return stagedInput{}, ErrInputStaging
	}
	cleanupOnError := true
	defer func() {
		if cleanupOnError {
			if err := os.RemoveAll(tempDir); err != nil {
				staged = stagedInput{}
				stageErr = ErrInputCleanup
			}
		}
	}()

	state := copyState{ctx: ctx, tempDir: tempDir, remainingBytes: a.config.MaxInputBytes, config: a.config}
	var stagedPath string
	switch {
	case info.Mode().IsRegular():
		if !isYAMLPath(canonicalTarget) {
			return stagedInput{}, ErrInputRejected
		}
		ext := strings.ToLower(filepath.Ext(canonicalTarget))
		stagedPath = filepath.Join(tempDir, "input"+ext)
		if err := state.copyFile(canonicalTarget, stagedPath); err != nil {
			return stagedInput{}, err
		}
	case info.IsDir():
		stagedPath = tempDir
		if err := state.copyDirectory(canonicalTarget); err != nil {
			return stagedInput{}, err
		}
	default:
		return stagedInput{}, ErrInputRejected
	}
	if err := ctx.Err(); err != nil {
		return stagedInput{}, ErrInputStaging
	}
	cleanupOnError = false
	return stagedInput{path: stagedPath, dir: tempDir}, nil
}

type copyState struct {
	ctx            context.Context
	tempDir        string
	remainingBytes int64
	files          int
	entries        int
	config         Config
}

func (state *copyState) copyDirectory(sourceRoot string) error {
	err := filepath.WalkDir(sourceRoot, func(path string, entry os.DirEntry, walkErr error) error {
		if err := state.ctx.Err(); err != nil {
			return ErrInputStaging
		}
		if walkErr != nil {
			return ErrInputRejected
		}
		state.entries++
		if state.entries > state.config.MaxWalkEntries {
			return ErrInputLimit
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return ErrInputRejected
		}
		if entry.IsDir() {
			return nil
		}
		if !isYAMLPath(path) {
			return nil
		}
		if state.files >= state.config.MaxInputFiles {
			return ErrInputLimit
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			return ErrInputRejected
		}
		relative, err := filepath.Rel(sourceRoot, path)
		if err != nil || !pathWithin(sourceRoot, path) {
			return ErrInputRejected
		}
		destination := filepath.Join(state.tempDir, relative)
		if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
			return ErrInputStaging
		}
		if err := state.copyFile(path, destination); err != nil {
			return err
		}
		state.files++
		return nil
	})
	if err != nil {
		return err
	}
	return nil
}

func (state *copyState) copyFile(source, destination string) error {
	if err := state.ctx.Err(); err != nil {
		return ErrInputStaging
	}
	linkInfo, err := os.Lstat(source)
	if err != nil || !linkInfo.Mode().IsRegular() {
		return ErrInputRejected
	}
	input, err := os.Open(source)
	if err != nil {
		return ErrInputRejected
	}
	defer input.Close()
	openedInfo, err := input.Stat()
	if err != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(linkInfo, openedInfo) {
		return ErrInputRejected
	}
	if openedInfo.Size() < 0 || openedInfo.Size() > state.remainingBytes {
		return ErrInputLimit
	}

	output, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrInputStaging
	}
	limited := &io.LimitedReader{R: contextReader{ctx: state.ctx, reader: input}, N: state.remainingBytes + 1}
	copied, copyErr := io.Copy(output, limited)
	closeErr := output.Close()
	if copyErr != nil || closeErr != nil {
		return ErrInputStaging
	}
	if copied > state.remainingBytes {
		return ErrInputLimit
	}
	state.remainingBytes -= copied
	return nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader contextReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}

func isYAMLPath(path string) bool {
	extension := strings.ToLower(filepath.Ext(path))
	return extension == ".yaml" || extension == ".yml"
}

func pathWithin(root, path string) bool {
	relative, err := filepath.Rel(root, path)
	if err != nil || filepath.IsAbs(relative) || relative == ".." {
		return false
	}
	return !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

type limitedBuffer struct {
	buffer   bytes.Buffer
	limit    int64
	overflow atomic.Bool
	onLimit  func()
}

func newLimitedBuffer(limit int64, onLimit func()) *limitedBuffer {
	return &limitedBuffer{limit: limit, onLimit: onLimit}
}

func (buffer *limitedBuffer) Write(data []byte) (int, error) {
	remaining := buffer.limit - int64(buffer.buffer.Len())
	if remaining > 0 {
		toWrite := len(data)
		if int64(toWrite) > remaining {
			toWrite = int(remaining)
		}
		_, _ = buffer.buffer.Write(data[:toWrite])
	}
	if int64(len(data)) > remaining && buffer.overflow.CompareAndSwap(false, true) && buffer.onLimit != nil {
		buffer.onLimit()
	}
	return len(data), nil
}

func (buffer *limitedBuffer) Bytes() []byte { return buffer.buffer.Bytes() }

func (buffer *limitedBuffer) overflowed() bool { return buffer.overflow.Load() }

func scannerEnvironment() []string {
	allowed := map[string]struct{}{"PATH": {}}
	if runtime.GOOS == "windows" {
		for _, key := range []string{"PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP"} {
			allowed[key] = struct{}{}
		}
	} else {
		for _, key := range []string{"HOME", "TMPDIR", "LANG", "LC_ALL"} {
			allowed[key] = struct{}{}
		}
	}
	values := make(map[string]string, len(allowed)+4)
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		canonicalKey := strings.ToUpper(key)
		if _, ok := allowed[canonicalKey]; ok {
			values[canonicalKey] = value
		}
	}
	values["PYTHONUTF8"] = "1"
	values["PYTHONIOENCODING"] = "utf-8"
	values["PYTHONDONTWRITEBYTECODE"] = "1"
	values["PYTHONNOUSERSITE"] = "1"
	result := make([]string, 0, len(values))
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}
