//go:build windows

package l3

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	seeMaskNoCloseProcess = 0x00000040
	errorCancelled        = 1223
	swHide                = int32(0)

	shellExecuteExWName = "ShellExecuteExW"
)

var (
	shell32                = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW    = shell32.NewProc(shellExecuteExWName)
	uninstallRegistryRoots = []string{
		`SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`,
		`SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`,
	}
)

// shellExecuteInfoW 對應 Win32 SHELLEXECUTEINFOW。
type shellExecuteInfoW struct {
	cbSize       uint32
	fMask        uint32
	hwnd         windows.Handle
	lpVerb       *uint16
	lpFile       *uint16
	lpParameters *uint16
	lpDirectory  *uint16
	nShow        int32
	hInstApp     windows.Handle
	lpIDList     uintptr
	lpClass      *uint16
	hkeyClass    windows.Handle
	dwHotKey     uint32
	hIcon        windows.Handle
	hProcess     windows.Handle
}

func shellExecuteEx(verb, file, params, dir string, show int32, mask uint32) (windows.Handle, error) {
	var info shellExecuteInfoW
	info.cbSize = uint32(unsafe.Sizeof(info))
	info.fMask = mask
	info.lpVerb = windows.StringToUTF16Ptr(verb)
	info.lpFile = windows.StringToUTF16Ptr(file)
	if params != "" {
		info.lpParameters = windows.StringToUTF16Ptr(params)
	}
	if dir != "" {
		info.lpDirectory = windows.StringToUTF16Ptr(dir)
	}
	info.nShow = show

	r1, _, err := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		if errno, ok := err.(windows.Errno); ok && uint32(errno) == errorCancelled {
			return 0, ErrElevationCancelled
		}
		return 0, fmt.Errorf("l3: ShellExecuteExW(%s): %w", file, err)
	}
	return info.hProcess, nil
}

// quoteWinArg 為 ShellExecuteExW 的單一字串參數做最小必要引號處理。
func quoteWinArg(a string) string {
	if a == "" {
		return `""`
	}
	if !strings.ContainsAny(a, " \t\"") {
		return a
	}
	return `"` + strings.ReplaceAll(a, `"`, `\"`) + `"`
}

func joinWinArgs(args []string) string {
	if len(args) == 0 {
		return ""
	}
	out := make([]string, 0, len(args))
	for _, a := range args {
		out = append(out, quoteWinArg(a))
	}
	return strings.Join(out, " ")
}

// ShellExecuteElevatedWait 以 runas 提權執行並等待子進程結束。
func ShellExecuteElevatedWait(ctx context.Context, file, args, dir string, showCmd int32) (int, error) {
	h, err := shellExecuteEx("runas", file, args, dir, showCmd, seeMaskNoCloseProcess)
	if err != nil {
		return 0, err
	}
	if h == 0 {
		return 0, fmt.Errorf("l3: ShellExecuteExW(%s) returned no process handle", file)
	}
	defer windows.CloseHandle(h)

	for {
		if ctx != nil {
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			default:
			}
		}
		st, werr := windows.WaitForSingleObject(h, 200)
		if st == windows.WAIT_OBJECT_0 {
			break
		}
		if werr != nil {
			return 0, fmt.Errorf("l3: wait for elevated process: %w", werr)
		}
	}
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return 0, fmt.Errorf("l3: get exit code: %w", err)
	}
	return int(code), nil
}

// LaunchElevatedNoWait 以 runas 提權啟動新實例且不等待其結束。
// args 會經 joinWinArgs 統一引用，避免含空白的路徑參數漏引號。
func LaunchElevatedNoWait(file string, args []string, dir string) error {
	_, err := shellExecuteEx("runas", file, joinWinArgs(args), dir, swShowNormal, 0)
	return err
}

// WaitForProcessExit 等待指定 PID 的行程結束；行程已不存在時視為已退出。
func WaitForProcessExit(pid uint32, timeout time.Duration) error {
	if pid == 0 {
		return nil
	}
	// 句柄等待必須顯式附帶 SYNCHRONIZE（見 LESSONS.md）。
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return fmt.Errorf("l3: open process %d: %w", pid, err)
	}
	defer windows.CloseHandle(h)

	deadline := time.Now().Add(timeout)
	for {
		st, werr := windows.WaitForSingleObject(h, 200)
		if st == windows.WAIT_OBJECT_0 {
			return nil
		}
		if werr != nil {
			return fmt.Errorf("l3: wait for process %d: %w", pid, werr)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("l3: process %d did not exit within %s", pid, timeout)
		}
	}
}

func defaultRunElevated(ctx context.Context, req ElevatedExecRequest) (int, error) {
	if strings.TrimSpace(req.File) == "" {
		return 0, errors.New("l3: elevated exec requires a file")
	}
	if defaultIsAdmin() {
		cmd := exec.CommandContext(ctx, req.File, req.Args...)
		cmd.Dir = req.Dir
		if err := cmd.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return ee.ExitCode(), nil
			}
			return 0, fmt.Errorf("l3: run %s: %w", req.File, err)
		}
		return 0, nil
	}
	show := req.ShowCmd
	if show == 0 {
		show = swShowNormal
	}
	return ShellExecuteElevatedWait(ctx, req.File, joinWinArgs(req.Args), req.Dir, show)
}

// defaultRunBatchElevated 以「單次 UAC」執行多個步驟。
func defaultRunBatchElevated(ctx context.Context, steps []ElevatedStep) (int, error) {
	if len(steps) == 0 {
		return 0, nil
	}
	if defaultIsAdmin() {
		first := 0
		for _, st := range steps {
			cmd := exec.CommandContext(ctx, st.File, st.Args...)
			cmd.Dir = st.Dir
			err := cmd.Run()
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) {
					if !st.IgnoreError {
						if code := ee.ExitCode(); code != 0 && first == 0 {
							first = code
						}
					}
					continue
				}
				if st.IgnoreError {
					continue
				}
				return 0, fmt.Errorf("l3: run %s: %w", st.File, err)
			}
		}
		return first, nil
	}
	if len(steps) == 1 {
		code, err := ShellExecuteElevatedWait(ctx, steps[0].File, joinWinArgs(steps[0].Args), steps[0].Dir, swShowNormal)
		if err != nil {
			return 0, err
		}
		if steps[0].IgnoreError {
			return 0, nil
		}
		return code, nil
	}

	script, err := os.CreateTemp("", "proxymanager-l3-uninstall-*.ps1")
	if err != nil {
		return 0, fmt.Errorf("l3: create uninstall script: %w", err)
	}
	scriptPath := script.Name()
	defer os.Remove(scriptPath)

	var b strings.Builder
	b.WriteString("$code = 0\n")
	for _, st := range steps {
		b.WriteString("& " + psQuote(st.File))
		for _, a := range st.Args {
			b.WriteString(" " + psQuote(a))
		}
		b.WriteString("\n")
		if st.IgnoreError {
			continue
		}
		b.WriteString("if ($LASTEXITCODE -ne 0 -and $code -eq 0) { $code = $LASTEXITCODE }\n")
	}
	b.WriteString("exit $code\n")
	if _, err := script.WriteString(b.String()); err != nil {
		_ = script.Close()
		return 0, fmt.Errorf("l3: write uninstall script: %w", err)
	}
	if err := script.Close(); err != nil {
		return 0, fmt.Errorf("l3: close uninstall script: %w", err)
	}

	params := "-NoProfile -ExecutionPolicy Bypass -File " + quoteWinArg(scriptPath)
	return ShellExecuteElevatedWait(ctx, "powershell.exe", params, filepath.Dir(scriptPath), swHide)
}

// defaultDriverStoreScanner 唯讀列舉 Driver Store 中的 NDISAPI (ndisrd_lwf.inf) 驅動套件，
// 回傳如 ["oem43.inf"]；僅呼叫唯讀的 pnputil /enum-drivers，絕不修改系統。
func defaultDriverStoreScanner() ([]string, error) {
	out, err := exec.Command("pnputil.exe", "/enum-drivers").Output()
	if err != nil {
		return nil, fmt.Errorf("l3: pnputil /enum-drivers: %w", err)
	}
	return parsePnputilNdisrdDrivers(string(out)), nil
}

// defaultUninstallScanner 唯讀掃描 HKLM Uninstall 登錄檔；每個開啟的 Key 皆明確關閉。
func defaultUninstallScanner() ([]InstalledProduct, error) {
	out := make([]InstalledProduct, 0, 8)
	for _, root := range uninstallRegistryRoots {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, root, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, err := k.ReadSubKeyNames(-1)
		_ = k.Close()
		if err != nil {
			continue
		}
		for _, name := range names {
			sub, err := registry.OpenKey(registry.LOCAL_MACHINE, root+`\`+name, registry.QUERY_VALUE)
			if err != nil {
				continue
			}
			p := InstalledProduct{ProductCode: name}
			p.DisplayName, _, _ = sub.GetStringValue("DisplayName")
			p.DisplayVersion, _, _ = sub.GetStringValue("DisplayVersion")
			p.UninstallString, _, _ = sub.GetStringValue("UninstallString")
			p.QuietUninstallString, _, _ = sub.GetStringValue("QuietUninstallString")
			_ = sub.Close()
			p.IsMSI = guidRe.MatchString(strings.TrimSpace(name)) && strings.Contains(strings.ToLower(p.UninstallString), "msiexec")
			p.Kind = classifyProduct(p)
			out = append(out, p)
		}
	}
	return out, nil
}
