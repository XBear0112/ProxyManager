//go:build windows

package jobrunner

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	jobObjectLimitKillOnJobClose    = 0x00002000
	jobObjectExtendedLimitInfoClass = 9
	jobObjectBasicProcessIDList     = 3

	errorMoreData = 234

	createSuspended          = 0x00000004
	createUnicodeEnvironment = 0x00000400
	createNewProcessGroup    = 0x00000200
	// createNoWindow（CREATE_NO_WINDOW）讓背景引擎以靜默方式啟動，
	// 不彈出主控台黑框（CREATE_NEW_PROCESS_GROUP 會讓 Ctrl+C 失效，
	// 使用者只會看到一個按不掉的提示視窗）。
	createNoWindow = 0x08000000

	processQueryLimitedInformation = 0x1000
	waitObject0                    = 0x00000000
)

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procCreateJobObjectW           = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject    = kernel32.NewProc("SetInformationJobObject")
	procQueryInformationJobObject  = kernel32.NewProc("QueryInformationJobObject")
	procAssignProcessToJobObject   = kernel32.NewProc("AssignProcessToJobObject")
	procResumeThread               = kernel32.NewProc("ResumeThread")
	procTerminateProcess           = kernel32.NewProc("TerminateProcess")
	procWaitForSingleObject        = kernel32.NewProc("WaitForSingleObject")
	procOpenProcess                = kernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = kernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle                = kernel32.NewProc("CloseHandle")
)

// ProxyURLPlaceholder is the single source of truth for the argument token
// replaced by the local proxy URL before a target is launched.
const ProxyURLPlaceholder = "{{PROXY_URL}}"

// LaunchConfig describes one L1 launch: the target command plus the
// environment / working directory overrides injected into the child.
type LaunchConfig struct {
	Command  []string
	Dir      string
	ProxyURL string
	NoProxy  string
	Env      map[string]string

	// SkipEnvProxy disables the automatic HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/
	// NO_PROXY injection and removes any inherited proxy variable first, so an
	// arg_only probe cannot be polluted by the parent shell.
	SkipEnvProxy bool
	// SkipArgExpand keeps {{PROXY_URL}} untouched in the arguments, so an
	// env_only probe really offers the proxy through the environment only.
	SkipArgExpand bool
	// HideWindow adds CREATE_NO_WINDOW so background engines (e.g. ProxiFyre)
	// start silently without a console window. Default false keeps normal L1 /
	// CLI launches unchanged.
	HideWindow bool
}

// creationFlags 回傳 CreateProcess 的旗標組合；hideWindow 為 true 時加上
// CREATE_NO_WINDOW，避免為背景引擎彈出主控台黑框。
func creationFlags(hideWindow bool) uint32 {
	flags := uint32(createSuspended | createUnicodeEnvironment | createNewProcessGroup)
	if hideWindow {
		flags |= createNoWindow
	}
	return flags
}

// Runner owns a Windows Job Object plus the root process handle.
type Runner struct {
	mu      sync.Mutex
	job     windows.Handle
	process windows.Handle
	rootPID uint32
	closed  bool

	// waiters counts in-flight WaitExit calls that already hold a private copy
	// of the process handle. Close() drains it before closing that handle, so
	// Windows can never recycle the handle value under a waiter.
	waiters sync.WaitGroup
}

type jobObjectBasicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectExtendedLimitInformation struct {
	BasicLimitInformation jobObjectBasicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

func errnoErr(e error) error {
	if e == nil {
		return nil
	}
	if en, ok := e.(syscall.Errno); ok && en == 0 {
		return nil
	}
	return e
}

func closeHandle(h windows.Handle) error {
	if h == 0 {
		return nil
	}
	r1, _, e1 := procCloseHandle.Call(uintptr(h))
	if r1 == 0 {
		return errnoErr(e1)
	}
	return nil
}

func terminateProcess(h windows.Handle, code uint32) {
	procTerminateProcess.Call(uintptr(h), uintptr(code))
}

func waitForSingleObject(h windows.Handle, ms uint32) uintptr {
	r1, _, _ := procWaitForSingleObject.Call(uintptr(h), uintptr(ms))
	return r1
}

func createJobObject() (windows.Handle, error) {
	r1, _, e1 := procCreateJobObjectW.Call(0, 0)
	if r1 == 0 {
		return 0, errnoErr(e1)
	}
	return windows.Handle(r1), nil
}

func assignProcessToJobObject(job, process windows.Handle) error {
	r1, _, e1 := procAssignProcessToJobObject.Call(uintptr(job), uintptr(process))
	if r1 == 0 {
		return errnoErr(e1)
	}
	return nil
}

func resumeThread(thread windows.Handle) (uint32, error) {
	r1, _, e1 := procResumeThread.Call(uintptr(thread))
	if r1 == 0xFFFFFFFF {
		return 0, errnoErr(e1)
	}
	return uint32(r1), nil
}

// Start creates an anonymous Job Object with KILL_ON_JOB_CLOSE, starts the
// target suspended, assigns it to the job and only then resumes it, so no
// process can ever run outside the job.
func Start(cfg LaunchConfig) (*Runner, error) {
	if len(cfg.Command) == 0 {
		return nil, errors.New("jobrunner: empty command")
	}
	if strings.TrimSpace(cfg.Command[0]) == "" {
		return nil, errors.New("jobrunner: blank executable name")
	}

	// Two ordered layers: proxy defaults first, caller Env last. cfg.Env must
	// win regardless of key casing, so it is never folded into the same map
	// as the defaults (that would make the winner depend on map iteration
	// order).
	base := os.Environ()
	proxyDefaults := make(map[string]string, 4)
	if cfg.SkipEnvProxy {
		// Strip inherited proxies first; cfg.Env is still applied last and can
		// therefore set any of them explicitly.
		base = StripEnvKeys(base, "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
	} else {
		if cfg.ProxyURL != "" {
			proxyDefaults["HTTP_PROXY"] = cfg.ProxyURL
			proxyDefaults["HTTPS_PROXY"] = cfg.ProxyURL
			proxyDefaults["ALL_PROXY"] = cfg.ProxyURL
		}
		if cfg.NoProxy != "" {
			proxyDefaults["NO_PROXY"] = cfg.NoProxy
		}
	}

	block := envBlockUTF16(MergeEnv(base, proxyDefaults, cfg.Env))

	job, err := createJobObject()
	if err != nil {
		return nil, fmt.Errorf("jobrunner: CreateJobObject: %w", err)
	}
	r := &Runner{job: job}

	info := jobObjectExtendedLimitInformation{}
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r1, _, e1 := procSetInformationJobObject.Call(
		uintptr(r.job),
		uintptr(jobObjectExtendedLimitInfoClass),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	runtime.KeepAlive(&info)
	if r1 == 0 {
		err := errnoErr(e1)
		_ = r.Close()
		return nil, fmt.Errorf("jobrunner: SetInformationJobObject: %w", err)
	}

	command := cfg.Command
	if !cfg.SkipArgExpand {
		command = ExpandArgs(cfg.Command, cfg.ProxyURL)
	}
	cmdLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(command))
	if err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("jobrunner: command line: %w", err)
	}

	var cwd *uint16
	if cfg.Dir != "" {
		cwd, err = windows.UTF16PtrFromString(cfg.Dir)
		if err != nil {
			_ = r.Close()
			return nil, fmt.Errorf("jobrunner: working directory: %w", err)
		}
	}

	var si windows.StartupInfo
	si.Cb = uint32(unsafe.Sizeof(si))
	var pi windows.ProcessInformation

	flags := creationFlags(cfg.HideWindow)
	err = windows.CreateProcess(nil, cmdLine, nil, nil, false, flags, &block[0], cwd, &si, &pi)
	runtime.KeepAlive(block)
	if err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("jobrunner: CreateProcess: %w", err)
	}

	r.process = pi.Process
	r.rootPID = pi.ProcessId

	if err := assignProcessToJobObject(r.job, pi.Process); err != nil {
		terminateProcess(pi.Process, 1)
		_ = closeHandle(pi.Thread)
		_ = closeHandle(pi.Process)
		r.process = 0
		_ = r.Close()
		return nil, fmt.Errorf("jobrunner: AssignProcessToJobObject: %w", err)
	}

	if _, err := resumeThread(pi.Thread); err != nil {
		terminateProcess(pi.Process, 1)
		_ = closeHandle(pi.Thread)
		_ = closeHandle(pi.Process)
		r.process = 0
		_ = r.Close()
		return nil, fmt.Errorf("jobrunner: ResumeThread: %w", err)
	}
	_ = closeHandle(pi.Thread)

	return r, nil
}

// ExpandArgs returns a new slice equal to command except that every
// {{PROXY_URL}} placeholder in the arguments (command[1:]) is replaced by
// proxyURL. The executable at command[0] is never rewritten and the input
// slice is never mutated. An empty proxyURL disables substitution, leaving the
// placeholders untouched.
func ExpandArgs(command []string, proxyURL string) []string {
	out := make([]string, len(command))
	copy(out, command)
	if proxyURL == "" || len(out) < 2 {
		return out
	}
	for i := 1; i < len(out); i++ {
		out[i] = strings.ReplaceAll(out[i], ProxyURLPlaceholder, proxyURL)
	}
	return out
}

// RootPID returns the PID of the launched root process.
func (r *Runner) RootPID() uint32 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rootPID
}

// ListPIDs returns every PID currently assigned to the Job Object.
func (r *Runner) ListPIDs() ([]uint32, error) {
	// The query is a microsecond-level syscall, so it runs while holding the
	// lock: copying the handle outside the lock would race with Close()
	// releasing it and Windows reusing the handle value.
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.job == 0 {
		return nil, nil
	}

	size := 4096
	for attempt := 0; attempt < 8; attempt++ {
		buf := make([]byte, size)
		var ret uint32
		r1, _, e1 := procQueryInformationJobObject.Call(
			uintptr(r.job),
			uintptr(jobObjectBasicProcessIDList),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(size),
			uintptr(unsafe.Pointer(&ret)),
		)
		runtime.KeepAlive(buf)
		if r1 != 0 {
			if len(buf) < 8 {
				return nil, errors.New("jobrunner: short process id list")
			}
			count := binary.LittleEndian.Uint32(buf[4:8])
			pids := make([]uint32, 0, count)
			off := 8
			for i := uint32(0); i < count; i++ {
				if off+8 > len(buf) {
					break
				}
				pids = append(pids, uint32(binary.LittleEndian.Uint64(buf[off:off+8])))
				off += 8
			}
			return pids, nil
		}
		en, ok := errnoErr(e1).(syscall.Errno)
		if !ok || uint32(en) != errorMoreData {
			return nil, fmt.Errorf("jobrunner: QueryInformationJobObject: %w", errnoErr(e1))
		}
		size *= 4
	}
	return nil, errors.New("jobrunner: process id list kept growing")
}

// QueryProcessImageName resolves the full image path of a PID.
func (r *Runner) QueryProcessImageName(pid uint32) (string, error) {
	h, _, e1 := procOpenProcess.Call(uintptr(processQueryLimitedInformation), 0, uintptr(pid))
	if h == 0 {
		return "", fmt.Errorf("jobrunner: OpenProcess(%d): %w", pid, errnoErr(e1))
	}
	defer closeHandle(windows.Handle(h))

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, e1 := procQueryFullProcessImageNameW.Call(
		uintptr(h), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
	)
	runtime.KeepAlive(buf)
	if r1 == 0 {
		return "", fmt.Errorf("jobrunner: QueryFullProcessImageName(%d): %w", pid, errnoErr(e1))
	}
	return windows.UTF16ToString(buf[:size]), nil
}

// WaitExit reports whether the root process exited within timeout.
//
// The handle is copied and registered under r.mu, then used outside the lock.
// Close() cannot close that handle until this call has returned, so there is
// no handle-reuse race.
func (r *Runner) WaitExit(timeout time.Duration) (bool, error) {
	// A non-positive timeout must become 0 (poll once). Converting a negative
	// duration straight to uint32 would underflow into a value that looks
	// like INFINITE.
	var ms uint32
	if timeout > 0 {
		ms = uint32(timeout / time.Millisecond)
		if ms == 0 {
			ms = 1
		}
	}

	r.mu.Lock()
	if r.closed || r.process == 0 {
		r.mu.Unlock()
		return true, nil
	}
	process := r.process
	r.waiters.Add(1)
	r.mu.Unlock()
	defer r.waiters.Done()

	rc, _ := windows.WaitForSingleObject(process, ms)
	switch uint32(rc) {
	case uint32(windows.WAIT_OBJECT_0):
		return true, nil
	case uint32(windows.WAIT_TIMEOUT):
		return false, nil
	case uint32(windows.WAIT_FAILED):
		return false, fmt.Errorf("jobrunner: WaitForSingleObject: %w", errnoErr(windows.GetLastError()))
	default:
		return false, fmt.Errorf("jobrunner: WaitForSingleObject returned unexpected status %#x", rc)
	}
}

// Close is idempotent and thread safe. Closing the job handle triggers
// KILL_ON_JOB_CLOSE, which terminates the whole process tree.
func (r *Runner) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true

	var firstErr error
	if r.job != 0 {
		// KILL_ON_JOB_CLOSE terminates the whole tree and wakes every waiter
		// blocked in WaitForSingleObject.
		if err := closeHandle(r.job); err != nil {
			firstErr = err
		}
		r.job = 0
	}
	process := r.process
	r.process = 0
	r.mu.Unlock()

	// Drain in-flight waiters before the process handle is closed.
	r.waiters.Wait()

	if process != 0 {
		waitForSingleObject(process, 5000)
		if err := closeHandle(process); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
