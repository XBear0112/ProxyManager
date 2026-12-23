//go:build windows

package app_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"proxymanager/internal/app"
	"proxymanager/internal/profile"
)

const stubHelperEnv = "PM_TEST_LAUNCHER_STUB"

// TestLauncherStubHelper 模擬啟動器外殼（拉起長期運行的子進程並寫出子 PID 後立即退出）。
func TestLauncherStubHelper(t *testing.T) {
	mode := os.Getenv(stubHelperEnv)
	if mode == "" {
		return
	}
	switch mode {
	case "stub":
		exe, err := os.Executable()
		if err != nil {
			os.Exit(11)
		}
		cmd := exec.Command(exe, "-test.run=^TestLauncherStubHelper$")
		cmd.Env = append(os.Environ(), stubHelperEnv+"=child")
		if err := cmd.Start(); err != nil {
			os.Exit(12)
		}
		pidFile := os.Getenv("PM_TEST_CHILD_PID_FILE")
		if err := os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
			os.Exit(13)
		}
		// 啟動器外殼立刻退出，留下子進程在同一個 Job Object 內繼續運行。
		os.Exit(0)
	case "child":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	}
}

func isProcessAliveWin32(pid uint32) bool {
	// 依 LESSONS.md：等待／探測存活必須同時帶 SYNCHRONIZE。
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	rc, _ := windows.WaitForSingleObject(h, 0)
	return rc == uint32(windows.WAIT_TIMEOUT)
}

func TestLaunchAppL1RealLauncherStubSurvivesRootExit(t *testing.T) {
	st := newStore(t)
	svc, err := app.NewService(st, app.Options{})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Shutdown(context.Background())

	p, err := svc.SaveProxy(profile.ProxyProfile{
		Name:     "local",
		Protocol: profile.ProtocolHTTP,
		Host:     "127.0.0.1",
		Port:     7890,
	})
	if err != nil {
		t.Fatalf("SaveProxy: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	pidFile := filepath.Join(t.TempDir(), "child.pid")

	a, err := svc.SaveApp(profile.AppProfile{
		Name:    "StubApp",
		ExePath: exe,
		Args:    []string{"-test.run=^TestLauncherStubHelper$"},
		ProxyID: p.ID,
		Mode:    profile.ModeL1,
		ExtraEnv: map[string]string{
			stubHelperEnv:            "stub",
			"PM_TEST_CHILD_PID_FILE": pidFile,
		},
	})
	if err != nil {
		t.Fatalf("SaveApp: %v", err)
	}

	sess, err := svc.LaunchApp(a.ID)
	if err != nil {
		t.Fatalf("LaunchApp: %v", err)
	}

	// 等啟動器外殼寫出子進程 PID 並退出。
	var childPID uint32
	waitFor(t, func() bool {
		raw, err := os.ReadFile(pidFile)
		if err != nil {
			return false
		}
		v, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 32)
		if err != nil || v == 0 {
			return false
		}
		childPID = uint32(v)
		return true
	}, "launcher stub writes child PID")

	waitFor(t, func() bool { return !isProcessAliveWin32(sess.RootPID) }, "launcher stub root exits")

	// 根行程已退出超過 3 個輪詢週期，子進程與會話都必須保持存活（不被 KILL_ON_JOB_CLOSE 誤殺）。
	time.Sleep(800 * time.Millisecond)
	if !isProcessAliveWin32(childPID) {
		t.Fatalf("child process %d was prematurely killed after launcher stub %d exited", childPID, sess.RootPID)
	}
	running := false
	for _, s := range svc.ListSessions() {
		if s.ID == sess.ID {
			running = s.Running
		}
	}
	if !running {
		t.Fatal("L1 session must stay running while child process is still alive")
	}

	// 手動停止會話時，KILL_ON_JOB_CLOSE 必須乾淨終止整棵進程樹（零殘留）。
	if err := svc.StopSession(sess.ID); err != nil {
		t.Fatalf("StopSession: %v", err)
	}
	waitFor(t, func() bool { return !isProcessAliveWin32(childPID) }, "child process killed by StopSession")
}
