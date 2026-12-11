//go:build windows

package jobrunner

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestMergeEnv_CaseInsensitiveOverride(t *testing.T) {
	base := []string{"PATH=C:\\bin", "http_proxy=http://old", "FOO=1"}
	got := MergeEnv(base, map[string]string{"HTTP_PROXY": "http://new", "BAR": "2"})

	proxyKeys := 0
	for _, kv := range got {
		if strings.EqualFold(kv[:strings.IndexByte(kv, '=')], "http_proxy") {
			proxyKeys++
			if kv != "HTTP_PROXY=http://new" {
				t.Fatalf("override not applied: %q", kv)
			}
		}
	}
	if proxyKeys != 1 {
		t.Fatalf("expected exactly 1 proxy key, got %d in %v", proxyKeys, got)
	}
	if !contains(got, "FOO=1") || !contains(got, "BAR=2") || !contains(got, "PATH=C:\\bin") {
		t.Fatalf("inherited/override entries lost: %v", got)
	}
}

func TestMergeEnv_SortedDedupedAndDropsMalformed(t *testing.T) {
	got := MergeEnv([]string{"b=1", "A=2", "a=3", "noequals", "=C:=C:\\"}, nil)
	want := []string{"a=3", "b=1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestMergeEnv_LaterLayerAlwaysWins(t *testing.T) {
	// Regression: folding cfg.Env and the proxy defaults into one map made the
	// winner depend on Go's randomised map iteration order.
	for i := 0; i < 200; i++ {
		got := MergeEnv(nil,
			map[string]string{"HTTP_PROXY": "http://a", "NO_PROXY": "x"},
			map[string]string{"http_proxy": "http://b"},
		)
		if len(got) != 2 {
			t.Fatalf("iteration %d: expected 2 keys, got %v", i, got)
		}
		for _, kv := range got {
			if strings.EqualFold(kv[:strings.IndexByte(kv, '=')], "http_proxy") && kv != "http_proxy=http://b" {
				t.Fatalf("iteration %d: cfg.Env layer lost: %v", i, got)
			}
		}
	}
}

func TestMergeEnv_SingleLayerIsDeterministic(t *testing.T) {
	layer := map[string]string{"HTTP_PROXY": "http://a", "http_proxy": "http://b", "Z": "1", "A": "2"}
	first := MergeEnv(nil, layer)
	if len(first) != 3 {
		t.Fatalf("expected 3 deduped keys, got %v", first)
	}
	for i := 0; i < 200; i++ {
		got := MergeEnv(nil, layer)
		if len(got) != len(first) {
			t.Fatalf("iteration %d: non-deterministic length: %v vs %v", i, got, first)
		}
		for j := range got {
			if got[j] != first[j] {
				t.Fatalf("iteration %d: non-deterministic order: %v vs %v", i, got, first)
			}
		}
	}
}

func TestRunner_WaitExitNegativeTimeoutDoesNotBlock(t *testing.T) {
	r, err := Start(LaunchConfig{
		Command: []string{exePath(), "-test.run=^TestHelperProcess$"},
		Env:     map[string]string{"JOBRUNNER_HELPER": "1", "JOBRUNNER_MODE": "sleep"},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	start := time.Now()
	exited, err := r.WaitExit(-5 * time.Second)
	if err != nil {
		t.Fatalf("WaitExit: %v", err)
	}
	if exited {
		t.Fatal("process should still be running")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("negative timeout blocked for %v", elapsed)
	}
}

func TestCreationFlags_HideWindowTogglesCreateNoWindow(t *testing.T) {
	if flags := creationFlags(false); flags&createNoWindow != 0 {
		t.Fatalf("HideWindow=false must not set CREATE_NO_WINDOW, got %#x", flags)
	}
	flags := creationFlags(true)
	if flags&createNoWindow == 0 {
		t.Fatalf("HideWindow=true must set CREATE_NO_WINDOW, got %#x", flags)
	}
	if flags&uint32(createSuspended|createUnicodeEnvironment|createNewProcessGroup) != uint32(createSuspended|createUnicodeEnvironment|createNewProcessGroup) {
		t.Fatalf("base flags must be preserved, got %#x", flags)
	}
}

func TestStart_HideWindowLaunchesAndExits(t *testing.T) {
	out := filepath.Join(t.TempDir(), "hidden.txt")
	r, err := Start(LaunchConfig{
		Command:    []string{exePath(), "-test.run=^TestHelperProcess$"},
		HideWindow: true,
		Env: map[string]string{
			"JOBRUNNER_HELPER": "1",
			"JOBRUNNER_MODE":   "dump-args",
			"JOBRUNNER_OUT":    out,
		},
	})
	if err != nil {
		t.Fatalf("Start(HideWindow): %v", err)
	}
	defer r.Close()
	if exited, err := r.WaitExit(10 * time.Second); err != nil || !exited {
		t.Fatalf("hidden helper must run and exit (exited=%v err=%v)", exited, err)
	}
	if _, err := os.ReadFile(out); err != nil {
		t.Fatalf("hidden helper did not produce output: %v", err)
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func exePath() string {
	p, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return p
}

func TestStart_RejectsEmptyAndBlankCommand(t *testing.T) {
	if _, err := Start(LaunchConfig{}); err == nil {
		t.Fatal("expected error for empty command")
	}
	if _, err := Start(LaunchConfig{Command: []string{"   "}}); err == nil {
		t.Fatal("expected error for blank executable")
	}
}

func TestStart_MissingExecutable(t *testing.T) {
	if _, err := Start(LaunchConfig{Command: []string{"proxymanager-not-existing-xyz.exe"}}); err == nil {
		t.Fatal("expected CreateProcess failure for missing executable")
	}
}

func TestHelperProcess(t *testing.T) {
	if os.Getenv("JOBRUNNER_HELPER") != "1" {
		return
	}
	switch os.Getenv("JOBRUNNER_MODE") {
	case "tree-parent":
		r, err := Start(LaunchConfig{
			Command: []string{exePath(), "-test.run=^TestHelperProcess$"},
			Env: map[string]string{
				"JOBRUNNER_HELPER": "1",
				"JOBRUNNER_MODE":   "spawn-child",
			},
		})
		if err != nil {
			os.Exit(4)
		}
		var pids []uint32
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			pids, _ = r.ListPIDs()
			if len(pids) >= 2 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		buf, _ := json.Marshal(pids)
		_ = os.WriteFile(os.Getenv("JOBRUNNER_OUT"), buf, 0o600)
		time.Sleep(120 * time.Second)
	case "spawn-child":
		cmd := exec.Command(exePath(), "-test.run=^TestHelperProcess$")
		cmd.Env = append(os.Environ(), "JOBRUNNER_HELPER=1", "JOBRUNNER_MODE=sleep")
		if err := cmd.Start(); err != nil {
			os.Exit(3)
		}
		time.Sleep(60 * time.Second)
	case "sleep":
		time.Sleep(60 * time.Second)
	case "dump-env":
		_ = os.WriteFile(os.Getenv("JOBRUNNER_OUT"),
			[]byte(os.Getenv("HTTP_PROXY")+"|"+os.Getenv("HTTPS_PROXY")+"|"+os.Getenv("ALL_PROXY")), 0o600)
		os.Exit(0)
	case "dump-no-proxy":
		_ = os.WriteFile(os.Getenv("JOBRUNNER_OUT"), []byte(os.Getenv("NO_PROXY")), 0o600)
		os.Exit(0)
	case "dump-args":
		_ = os.WriteFile(os.Getenv("JOBRUNNER_OUT"), []byte(strings.Join(os.Args[1:], " ")), 0o600)
		os.Exit(0)
	}
	os.Exit(0)
}

// processTerminated needs SYNCHRONIZE on the handle: PROCESS_QUERY_LIMITED_INFORMATION
// alone makes WaitForSingleObject fail with ERROR_ACCESS_DENIED, which would
// look like "still alive". Termination after KILL_ON_JOB_CLOSE is asynchronous,
// so we poll with a bounded deadline.
func processTerminated(pid uint32) bool {
	const synchronize = 0x00100000
	h, err := windows.OpenProcess(processQueryLimitedInformation|synchronize, false, pid)
	if err != nil || h == 0 {
		// The PID can no longer be opened at all, so it is certainly gone.
		return true
	}
	defer windows.CloseHandle(h)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rc, _ := windows.WaitForSingleObject(h, 0); rc == windows.WAIT_OBJECT_0 {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return false
}

func TestExpandArgs(t *testing.T) {
	const proxy = "http://127.0.0.1:45678"

	cmd := []string{"app.exe", "--proxy-server={{PROXY_URL}}", "--other=1", "plain"}
	got := ExpandArgs(cmd, proxy)
	want := []string{"app.exe", "--proxy-server=" + proxy, "--other=1", "plain"}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	// The input slice must never be mutated.
	if cmd[1] != "--proxy-server={{PROXY_URL}}" {
		t.Fatalf("input slice was modified: %v", cmd)
	}

	// Empty proxyURL disables substitution entirely.
	untouched := ExpandArgs(cmd, "")
	for i := range cmd {
		if untouched[i] != cmd[i] {
			t.Fatalf("empty proxyURL changed arg %d: %q", i, untouched[i])
		}
	}

	// command[0] is the executable and must never be rewritten.
	exe := ExpandArgs([]string{"{{PROXY_URL}}"}, proxy)
	if exe[0] != "{{PROXY_URL}}" {
		t.Fatalf("executable was rewritten: %q", exe[0])
	}

	if got := ExpandArgs(nil, proxy); len(got) != 0 {
		t.Fatalf("nil command must expand to empty, got %v", got)
	}
}

func containsPID(list []uint32, want uint32) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestRunner_JobObjectTracksTreeAndKillsOnClose(t *testing.T) {
	r, err := Start(LaunchConfig{
		Command: []string{exePath(), "-test.run=^TestHelperProcess$"},
		Env: map[string]string{
			"JOBRUNNER_HELPER": "1",
			"JOBRUNNER_MODE":   "spawn-child",
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()

	root := r.RootPID()
	if root == 0 {
		t.Fatal("root pid is zero")
	}

	var pids []uint32
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		pids, err = r.ListPIDs()
		if err != nil {
			t.Fatalf("ListPIDs: %v", err)
		}
		if len(pids) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(pids) < 2 {
		t.Fatalf("expected root + child in job, got %v", pids)
	}
	if !containsPID(pids, root) {
		t.Fatalf("root pid %d missing from %v", root, pids)
	}

	image, err := r.QueryProcessImageName(root)
	if err != nil {
		t.Fatalf("QueryProcessImageName: %v", err)
	}
	if !strings.HasSuffix(strings.ToLower(image), ".exe") {
		t.Fatalf("image %q does not end with .exe", image)
	}

	if exited, err := r.WaitExit(100 * time.Millisecond); err != nil || exited {
		t.Fatalf("root should still be running (exited=%v err=%v)", exited, err)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := r.Close(); err != nil {
		t.Fatalf("second Close must be a no-op: %v", err)
	}

	for _, pid := range pids {
		if !processTerminated(pid) {
			t.Fatalf("pid %d survived job close", pid)
		}
	}
}

func TestStripEnvKeys_CaseInsensitive(t *testing.T) {
	base := []string{
		"PATH=C:\\bin",
		"http_proxy=http://a",
		"HTTP_PROXY=http://b",
		"HTTPS_PROXY=http://c",
		"ALL_PROXY=socks5://d",
		"NO_PROXY=localhost",
		"FOO=1",
	}
	got := StripEnvKeys(base, "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")
	if len(got) != 3 || !contains(got, "PATH=C:\\bin") || !contains(got, "NO_PROXY=localhost") || !contains(got, "FOO=1") {
		t.Fatalf("unexpected result: %v", got)
	}
	for _, kv := range got {
		lower := strings.ToLower(kv)
		if strings.HasPrefix(lower, "http_proxy=") || strings.HasPrefix(lower, "https_proxy=") || strings.HasPrefix(lower, "all_proxy=") {
			t.Fatalf("proxy key survived: %q", kv)
		}
	}
	if len(base) != 7 {
		t.Fatal("input slice must not be mutated")
	}
}

func TestStripEnvKeys_ThenEnvLayerCanOverride(t *testing.T) {
	base := []string{"http_proxy=http://inherited"}
	got := MergeEnv(StripEnvKeys(base, "HTTP_PROXY"), nil, map[string]string{"HTTP_PROXY": "http://explicit"})
	if len(got) != 1 || got[0] != "HTTP_PROXY=http://explicit" {
		t.Fatalf("cfg.Env must win after stripping: %v", got)
	}
}

func TestStart_SkipEnvProxyStripsInheritedProxy(t *testing.T) {
	out := filepath.Join(t.TempDir(), "env.txt")
	t.Setenv("HTTP_PROXY", "http://inherited")
	t.Setenv("HTTPS_PROXY", "http://inherited")
	t.Setenv("ALL_PROXY", "http://inherited")

	r, err := Start(LaunchConfig{
		Command:      []string{exePath(), "-test.run=^TestHelperProcess$"},
		ProxyURL:     "http://127.0.0.1:1",
		SkipEnvProxy: true,
		Env: map[string]string{
			"JOBRUNNER_HELPER": "1",
			"JOBRUNNER_MODE":   "dump-env",
			"JOBRUNNER_OUT":    out,
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()
	if _, err := r.WaitExit(10 * time.Second); err != nil {
		t.Fatalf("WaitExit: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read dump: %v", err)
	}
	if string(data) != "||" {
		t.Fatalf("proxy env leaked into child: %q", data)
	}
}

func TestStart_SkipEnvProxyStripsInheritedNoProxy(t *testing.T) {
	out := filepath.Join(t.TempDir(), "noproxy.txt")
	t.Setenv("NO_PROXY", "localhost,127.0.0.1")

	r, err := Start(LaunchConfig{
		Command:      []string{exePath(), "-test.run=^TestHelperProcess$"},
		ProxyURL:     "http://127.0.0.1:1",
		SkipEnvProxy: true,
		Env: map[string]string{
			"JOBRUNNER_HELPER": "1",
			"JOBRUNNER_MODE":   "dump-no-proxy",
			"JOBRUNNER_OUT":    out,
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()
	if _, err := r.WaitExit(10 * time.Second); err != nil {
		t.Fatalf("WaitExit: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read dump: %v", err)
	}
	if string(data) != "" {
		t.Fatalf("inherited NO_PROXY leaked into child: %q", data)
	}
}

func TestStart_SkipArgExpandKeepsPlaceholder(t *testing.T) {
	out := filepath.Join(t.TempDir(), "args.txt")
	r, err := Start(LaunchConfig{
		Command:       []string{exePath(), "-test.run=^TestHelperProcess$", "x", "--proxy-server={{PROXY_URL}}"},
		ProxyURL:      "http://127.0.0.1:1",
		SkipArgExpand: true,
		Env: map[string]string{
			"JOBRUNNER_HELPER": "1",
			"JOBRUNNER_MODE":   "dump-args",
			"JOBRUNNER_OUT":    out,
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer r.Close()
	if _, err := r.WaitExit(10 * time.Second); err != nil {
		t.Fatalf("WaitExit: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("read dump: %v", err)
	}
	if !strings.Contains(string(data), "--proxy-server={{PROXY_URL}}") {
		t.Fatalf("placeholder was expanded: %q", data)
	}
}

// TestHardKillParentKillsJobTree 以真實 OS 級強殺驗證零殘留：
// 父測試進程用 jobrunner.Start 拉起會再產子進程的 spawn-child，
// 父進程被 TerminateProcess 強殺後，父、子、孫必須全部終止。
func TestHardKillParentKillsJobTree(t *testing.T) {
	out := filepath.Join(t.TempDir(), "tree.json")
	cmd := exec.Command(exePath(), "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(),
		"JOBRUNNER_HELPER=1",
		"JOBRUNNER_MODE=tree-parent",
		"JOBRUNNER_OUT="+out,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start parent: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	var pids []uint32
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(out)
		if err == nil {
			var got []uint32
			if err := json.Unmarshal(raw, &got); err != nil {
				t.Fatalf("parse tree: %v", err)
			}
			if len(got) >= 2 {
				pids = got
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(pids) < 2 {
		t.Fatalf("expected parent + child pids, got %v", pids)
	}

	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("OpenProcess: %v", err)
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		windows.CloseHandle(h)
		t.Fatalf("TerminateProcess: %v", err)
	}
	windows.CloseHandle(h)

	for _, pid := range append(pids, uint32(cmd.Process.Pid)) {
		if !processTerminated(pid) {
			t.Fatalf("pid %d survived the hard kill (zero-residual violated)", pid)
		}
	}
}

