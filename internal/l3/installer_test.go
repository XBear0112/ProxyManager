//go:build windows

package l3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type recordedExec struct {
	File string
	Args []string
}

type fakeElevated struct {
	mu    sync.Mutex
	execs []recordedExec
	steps [][]ElevatedStep
	code  int
	err   error
}

func (f *fakeElevated) run(ctx context.Context, req ElevatedExecRequest) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.execs = append(f.execs, recordedExec{File: req.File, Args: req.Args})
	return f.code, nil
}

func (f *fakeElevated) runBatch(ctx context.Context, steps []ElevatedStep) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	f.steps = append(f.steps, steps)
	return f.code, nil
}

func (f *fakeElevated) execCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.execs)
}

func (f *fakeElevated) lastBatch() []ElevatedStep {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.steps) == 0 {
		return nil
	}
	return f.steps[len(f.steps)-1]
}

// newReleaseServer 建立 100% 離線的假 GitHub Release API。
func newReleaseServer(t *testing.T, payload []byte, withChecksum bool, corruptChecksum bool) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256(payload)
	hash := hex.EncodeToString(sum[:])
	if corruptChecksum {
		hash = strings.Repeat("0", 64)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/assets/setup.exe", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	mux.HandleFunc("/assets/setup.exe.sha256", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  ProxiFyre-win-x64-setup.exe\n", hash)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func releaseJSON(srv *httptest.Server, withChecksum bool) string {
	assets := fmt.Sprintf(`{"name":"ProxiFyre-win-x64-setup.exe","browser_download_url":"%s/assets/setup.exe"}`, srv.URL)
	if withChecksum {
		assets += fmt.Sprintf(`,{"name":"ProxiFyre-win-x64-setup.exe.sha256","browser_download_url":"%s/assets/setup.exe.sha256"}`, srv.URL)
	}
	return fmt.Sprintf(`{"tag_name":"v1.2.3","assets":[%s]}`, assets)
}

func newTestInstaller(t *testing.T, apiURL string, el *fakeElevated, scanner func() ([]InstalledProduct, error), conflict bool, mods ...func(*ProxiFyreInstallerOptions)) *ProxiFyreInstaller {
	t.Helper()
	opts := ProxiFyreInstallerOptions{
		ReleaseAPIURL: apiURL,
		Arch:          "amd64",
		// 測試一律注入無代理 client，確保 100% 離線且不受環境代理影響。
		HTTPClientFactory: func(string) (*http.Client, error) {
			return &http.Client{Transport: &http.Transport{}}, nil
		},
		RunElevated:      el.run,
		RunBatchElevated: el.runBatch,
		UninstallScanner: scanner,
		DriverChecker:    func() DriverStatus { return DriverStatus{Installed: true} },
		// 測試一律注入 Driver Store 接縫：絕不真的執行 pnputil，也絕不碰真實的 ndisrd.sys。
		DriverStoreScanner:     func() ([]string, error) { return nil, nil },
		DriverFileExists:       func() bool { return false },
		DriverFilePath:         filepath.Join(t.TempDir(), "ndisrd.sys"),
		ServiceConflictChecker: func() bool { return conflict },
		IsAdmin:                func() bool { return false },
		TempDirRoot:            t.TempDir(),
	}
	for _, m := range mods {
		m(&opts)
	}
	return NewProxiFyreInstaller(opts)
}

func TestInstallFromGitHubVerifiesChecksumAndElevates(t *testing.T) {
	payload := []byte("fake-installer-binary")
	srv := newReleaseServer(t, payload, true, false)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != "ProxyManager/1.0" {
			t.Errorf("User-Agent = %q", got)
		}
		fmt.Fprint(w, releaseJSON(srv, true))
	}))
	defer api.Close()

	el := &fakeElevated{}
	inst := newTestInstaller(t, api.URL, el, func() ([]InstalledProduct, error) { return nil, nil }, false)

	res, err := inst.Install(context.Background(), InstallOptions{Source: "github"})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if res.Version != "v1.2.3" || res.InstallerPath != "ProxiFyre-win-x64-setup.exe" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if strings.Contains(res.InstallerPath, "secret") || strings.Contains(res.Detail, "secret") {
		t.Fatalf("result leaked proxy credentials: %+v", res)
	}
	if el.execCount() != 1 {
		t.Fatalf("expected exactly one elevated run, got %d", el.execCount())
	}
}

func TestInstallChecksumMismatchNeverElevates(t *testing.T) {
	srv := newReleaseServer(t, []byte("payload"), true, true)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, releaseJSON(srv, true))
	}))
	defer api.Close()

	el := &fakeElevated{}
	root := t.TempDir()
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{
		ReleaseAPIURL: api.URL,
		Arch:          "amd64",
		HTTPClientFactory: func(string) (*http.Client, error) {
			return &http.Client{Transport: &http.Transport{}}, nil
		},
		RunElevated: el.run,
		IsAdmin:     func() bool { return false },
		TempDirRoot: root,
	})

	_, err := inst.Install(context.Background(), InstallOptions{Source: "github"})
	if !errors.Is(err, ErrChecksumMismatch) {
		t.Fatalf("err = %v, want ErrChecksumMismatch", err)
	}
	if el.execCount() != 0 {
		t.Fatalf("unverified binary must never be executed")
	}
	entries, _ := os.ReadDir(root)
	if len(entries) != 0 {
		t.Fatalf("temp dir must be cleaned up, found %d entries", len(entries))
	}
}

func TestInstallMissingChecksumAsset(t *testing.T) {
	srv := newReleaseServer(t, []byte("payload"), false, false)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, releaseJSON(srv, false))
	}))
	defer api.Close()

	el := &fakeElevated{}
	inst := newTestInstaller(t, api.URL, el, func() ([]InstalledProduct, error) { return nil, nil }, false)
	_, err := inst.Install(context.Background(), InstallOptions{Source: "github"})
	if !errors.Is(err, ErrAssetNotFound) {
		t.Fatalf("err = %v, want ErrAssetNotFound", err)
	}
	if el.execCount() != 0 {
		t.Fatalf("must not execute anything")
	}
}

func TestInstallUnsupportedArch(t *testing.T) {
	el := &fakeElevated{}
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{Arch: "riscv64", RunElevated: el.run})
	if _, err := inst.Install(context.Background(), InstallOptions{Source: "github"}); err == nil {
		t.Fatal("expected unsupported arch error")
	}
}

func TestInstallElevationCancelled(t *testing.T) {
	el := &fakeElevated{err: ErrElevationCancelled}
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{Arch: "amd64", RunElevated: el.run})
	path := filepath.Join(t.TempDir(), "setup.exe")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := inst.Install(context.Background(), InstallOptions{Source: "local", LocalPath: path})
	if !errors.Is(err, ErrElevationCancelled) {
		t.Fatalf("err = %v, want ErrElevationCancelled", err)
	}
}

func TestInstallLocalModes(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "setup.exe")
	msiPath := filepath.Join(dir, "setup.msi")
	txtPath := filepath.Join(dir, "notes.txt")
	for _, p := range []string{exePath, msiPath, txtPath} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	el := &fakeElevated{}
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{Arch: "amd64", RunElevated: el.run})

	if _, err := inst.Install(context.Background(), InstallOptions{Source: "local", LocalPath: exePath}); err != nil {
		t.Fatalf("exe install: %v", err)
	}
	if el.execs[0].File != exePath {
		t.Fatalf("exe file = %q", el.execs[0].File)
	}
	if _, err := inst.Install(context.Background(), InstallOptions{Source: "local", LocalPath: msiPath}); err != nil {
		t.Fatalf("msi install: %v", err)
	}
	if el.execs[1].File != "msiexec.exe" || len(el.execs[1].Args) != 2 || el.execs[1].Args[0] != "/i" {
		t.Fatalf("msi exec = %+v", el.execs[1])
	}
	if _, err := inst.Install(context.Background(), InstallOptions{Source: "local", LocalPath: txtPath}); err == nil {
		t.Fatal("expected unsupported extension error")
	}
	if _, err := inst.Install(context.Background(), InstallOptions{Source: "local", LocalPath: filepath.Join(dir, "missing.exe")}); err == nil {
		t.Fatal("expected missing file error")
	}
}

func TestInstallExitCodes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup.exe")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	el := &fakeElevated{code: msiRebootRequired}
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{Arch: "amd64", RunElevated: el.run})
	res, err := inst.Install(context.Background(), InstallOptions{Source: "local", LocalPath: path})
	if err != nil {
		t.Fatalf("3010 must be treated as success: %v", err)
	}
	if res.Detail == "" {
		t.Fatal("reboot hint expected in Detail")
	}

	el2 := &fakeElevated{code: 1603}
	inst2 := NewProxiFyreInstaller(ProxiFyreInstallerOptions{Arch: "amd64", RunElevated: el2.run})
	if _, err := inst2.Install(context.Background(), InstallOptions{Source: "local", LocalPath: path}); err == nil {
		t.Fatal("expected non-zero exit error")
	}
}

func TestUninstallOrderAndDriverFlag(t *testing.T) {
	dir := t.TempDir()
	uninstExe := filepath.Join(dir, "uninstall.exe")
	if err := os.WriteFile(uninstExe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	scanner := func() ([]InstalledProduct, error) {
		return []InstalledProduct{
			{DisplayName: "Windows Packet Filter", ProductCode: "{11111111-2222-3333-4444-555555555555}", IsMSI: true},
			{DisplayName: "ProxiFyre", UninstallString: `"` + uninstExe + `" /S`},
		}, nil
	}

	el := &fakeElevated{}
	inst := newTestInstaller(t, "http://127.0.0.1:0", el, scanner, true)

	res, err := inst.Uninstall(context.Background(), true)
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if !res.ProxiFyreRemoved || !res.DriverRemoved || !res.ServiceStopped {
		t.Fatalf("unexpected result: %+v", res)
	}
	steps := el.lastBatch()
	// 6 步：停／刪 ProxiFyreService → 卸 ProxiFyre → 卸 WinpkFilter MSI → 停／刪 ndisrd 服務。
	if len(steps) != 6 {
		t.Fatalf("expected 6 steps, got %d: %+v", len(steps), steps)
	}
	if steps[0].File != "sc.exe" || steps[0].Args[0] != "stop" || !steps[0].IgnoreError {
		t.Fatalf("step 0 = %+v", steps[0])
	}
	if !steps[1].IgnoreError {
		t.Fatalf("sc.exe delete must tolerate an already-stopped service: %+v", steps[1])
	}
	if steps[2].File != uninstExe {
		t.Fatalf("proxifyre must be removed before driver: %+v", steps[2])
	}
	if steps[3].File != "msiexec.exe" || steps[3].Args[0] != "/x" || len(steps[3].Args) != 4 {
		t.Fatalf("driver step = %+v", steps[3])
	}
	if steps[4].File != "sc.exe" || steps[4].Args[0] != "stop" || steps[4].Args[1] != ndisrdServiceName || !steps[4].IgnoreError {
		t.Fatalf("ndisrd stop step = %+v", steps[4])
	}
	if steps[5].File != "sc.exe" || steps[5].Args[0] != "delete" || steps[5].Args[1] != ndisrdServiceName || !steps[5].IgnoreError {
		t.Fatalf("ndisrd delete step = %+v", steps[5])
	}

	el2 := &fakeElevated{}
	inst2 := newTestInstaller(t, "http://127.0.0.1:0", el2, scanner, false)
	res2, err := inst2.Uninstall(context.Background(), false)
	if err != nil {
		t.Fatalf("Uninstall without driver: %v", err)
	}
	if res2.DriverRemoved {
		t.Fatal("driver must not be removed when includeDriver is false")
	}
	if len(el2.lastBatch()) != 1 {
		t.Fatalf("expected only proxifyre step, got %+v", el2.lastBatch())
	}
}

func TestUninstallNotInstalled(t *testing.T) {
	el := &fakeElevated{}
	// 沒有 ProxiFyre、沒有 WinpkFilter 登錄項、Driver Store 與殘留檔皆不存在 → 必須回 ErrNotInstalled。
	inst := newTestInstaller(t, "http://127.0.0.1:0", el, func() ([]InstalledProduct, error) {
		return []InstalledProduct{{DisplayName: "Some Other App"}}, nil
	}, false, func(o *ProxiFyreInstallerOptions) {
		o.DriverChecker = func() DriverStatus { return DriverStatus{} }
	})
	if _, err := inst.Uninstall(context.Background(), true); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("err = %v, want ErrNotInstalled", err)
	}
}

func TestUninstallRejectsInvalidProductCode(t *testing.T) {
	el := &fakeElevated{}
	inst := newTestInstaller(t, "http://127.0.0.1:0", el, func() ([]InstalledProduct, error) {
		return []InstalledProduct{{DisplayName: "ProxiFyre", IsMSI: true, ProductCode: "rm -rf /"}}, nil
	}, false)
	if _, err := inst.Uninstall(context.Background(), false); err == nil {
		t.Fatal("expected whitelist rejection")
	}
	if len(el.steps) != 0 {
		t.Fatal("no step may run for a rejected product code")
	}
}

func TestUninstallRejectsMissingExe(t *testing.T) {
	el := &fakeElevated{}
	inst := newTestInstaller(t, "http://127.0.0.1:0", el, func() ([]InstalledProduct, error) {
		return []InstalledProduct{{DisplayName: "ProxiFyre", UninstallString: `C:\nope\uninstall.exe /S`}}, nil
	}, false)
	if _, err := inst.Uninstall(context.Background(), false); err == nil {
		t.Fatal("expected rejection for missing uninstall target")
	}
}

func TestParseSHA256Text(t *testing.T) {
	h := strings.Repeat("a", 64)
	got, err := parseSHA256Text(h + "  file.exe\n")
	if err != nil || got != h {
		t.Fatalf("got %q, err %v", got, err)
	}
	if _, err := parseSHA256Text("not-a-hash"); err == nil {
		t.Fatal("expected malformed checksum error")
	}
	if _, err := parseSHA256Text("   \n\n"); err == nil {
		t.Fatal("expected empty checksum error")
	}
}

func TestPsQuoteEscapesSingleQuotes(t *testing.T) {
	if got := psQuote("a'b"); got != "'a''b'" {
		t.Fatalf("psQuote = %s", got)
	}
}

func TestInspectReportsProducts(t *testing.T) {
	el := &fakeElevated{}
	inst := newTestInstaller(t, "http://127.0.0.1:0", el, func() ([]InstalledProduct, error) {
		return []InstalledProduct{
			{DisplayName: "ProxiFyre", DisplayVersion: "1.2.3"},
			{DisplayName: "Windows Packet Filter", DisplayVersion: "3.0"},
		}, nil
	}, false)
	st := inst.Inspect(context.Background())
	if !st.ProxiFyreInstalled || st.ProxiFyreVersion != "1.2.3" || !st.DriverPackagePresent || !st.CanUninstall {
		t.Fatalf("unexpected state: %+v", st)
	}
}

type failingTransport struct{ proxy string }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, &url.Error{Op: "Get", URL: f.proxy, Err: errors.New("dial tcp: connection refused")}
}

func TestInstallForwardsProxyURLAndNeverLeaksCredentials(t *testing.T) {
	payload := []byte("fake-installer-binary")
	srv := newReleaseServer(t, payload, true, false)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, releaseJSON(srv, true))
	}))
	defer api.Close()

	const proxy = "http://user:s3cr3t@127.0.0.1:1"
	var seen string
	el := &fakeElevated{}
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{
		ReleaseAPIURL: api.URL,
		Arch:          "amd64",
		HTTPClientFactory: func(p string) (*http.Client, error) {
			seen = p
			return &http.Client{Transport: &http.Transport{}}, nil
		},
		RunElevated: el.run,
		IsAdmin:     func() bool { return false },
		TempDirRoot: t.TempDir(),
	})

	res, err := inst.Install(context.Background(), InstallOptions{Source: "github", ProxyURL: proxy})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if seen != proxy {
		t.Fatalf("proxy url not forwarded: %q", seen)
	}
	if strings.Contains(res.InstallerPath+res.Detail+res.SHA256+res.Version, "s3cr3t") {
		t.Fatalf("result leaked proxy password: %+v", res)
	}
}

func TestInstallNetworkErrorNeverLeaksProxyPassword(t *testing.T) {
	const proxy = "http://user:s3cr3t@127.0.0.1:1"
	el := &fakeElevated{}
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{
		ReleaseAPIURL: "https://api.github.com/repos/wiresock/proxifyre/releases/latest",
		Arch:          "amd64",
		HTTPClientFactory: func(p string) (*http.Client, error) {
			return &http.Client{Transport: failingTransport{proxy: p}}, nil
		},
		RunElevated: el.run,
		IsAdmin:     func() bool { return false },
		TempDirRoot: t.TempDir(),
	})

	_, err := inst.Install(context.Background(), InstallOptions{Source: "github", ProxyURL: proxy})
	if err == nil {
		t.Fatal("expected network error")
	}
	if strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("error leaked proxy password: %v", err)
	}
	if el.execCount() != 0 {
		t.Fatal("must not execute anything")
	}
}

func TestSanitizeProxyErr(t *testing.T) {
	const proxy = "http://user:s3cr3t@127.0.0.1:1"
	raw := &url.Error{Op: "Get", URL: proxy, Err: errors.New("connection refused")}
	if got := sanitizeProxyErr(raw, proxy); strings.Contains(got.Error(), "s3cr3t") {
		t.Fatalf("sanitize failed: %v", got)
	}
	if sanitizeProxyErr(nil, proxy) != nil {
		t.Fatal("nil must stay nil")
	}
	if got := sanitizeProxyErr(errors.New("plain"), ""); got.Error() != "plain" {
		t.Fatalf("unexpected: %v", got)
	}
}
func TestParsePnputilNdisrdDrivers(t *testing.T) {
	en := "Microsoft Windows Driver Store\r\n\r\n" +
		"Published Name:     oem43.inf\r\nOriginal Name:      ndisrd_lwf.inf\r\nProvider Name:      NT KERNEL\r\nClass Name:         Network Service\r\n\r\n" +
		"Published Name:     oem7.inf\r\nOriginal Name:      other_lwf.inf\r\nProvider Name:      NT KERNEL\r\n\r\n" +
		"Published Name:     oem8.inf\r\nOriginal Name:      ndisrd_lwf.inf\r\nProvider Name:      Some Vendor\r\n\r\n"
	zhTW := "發佈名稱:            oem12.inf\n原始名稱:            ndisrd_lwf.inf\n提供者名稱:          NT KERNEL\n\n"
	zhCN := "发布名称：           oem9.inf\n原始名称：           ndisrd_lwf.inf\n提供程序名称：       NT KERNEL\n\n"
	// 非白名單的發佈名稱（完整路徑）不得命中，否則會把任意路徑送進 /delete-driver。
	fullPath := "Published Name:     C:\\temp\\oem99.inf\nOriginal Name:      ndisrd_lwf.inf\nProvider Name:      NT KERNEL\n\n"
	// 大小寫不同的重複項必須去重。
	dup := "Published Name:     OEM43.INF\nOriginal Name:      NDISRD_LWF.INF\nProvider Name:      nt kernel\n\n"

	got := parsePnputilNdisrdDrivers(en + zhTW + zhCN + fullPath + dup)
	want := []string{"oem12.inf", "oem43.inf", "oem9.inf"}
	if len(got) != len(want) {
		t.Fatalf("parsePnputilNdisrdDrivers = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("parsePnputilNdisrdDrivers[%d] = %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
	if len(parsePnputilNdisrdDrivers("")) != 0 {
		t.Fatal("empty output must yield no drivers")
	}
}

func TestInspectAndUninstallDriverStoreOnly(t *testing.T) {
	el := &fakeElevated{}
	driverFile := filepath.Join(t.TempDir(), "ndisrd.sys")
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{
		Arch:             "amd64",
		RunElevated:      el.run,
		RunBatchElevated: el.runBatch,
		// 本機實測情境：ProxiFyre 已卸載、Uninstall 登錄檔為空。
		UninstallScanner: func() ([]InstalledProduct, error) { return nil, nil },
		DriverChecker: func() DriverStatus {
			return DriverStatus{Installed: false, Running: false, Detail: "ndisrd service not registered (residual ndisrd.sys file found)"}
		},
		ServiceConflictChecker: func() bool { return false },
		IsAdmin:                func() bool { return false },
		// 但 Driver Store 仍有 oem43.inf，且 ndisrd.sys 殘留。
		DriverStoreScanner: func() ([]string, error) { return []string{"oem43.inf"}, nil },
		DriverFileExists:   func() bool { return true },
		DriverFilePath:     driverFile,
		TempDirRoot:        t.TempDir(),
	})

	st := inst.Inspect(context.Background())
	if st.ProxiFyreInstalled {
		t.Fatalf("proxifyre must be reported as uninstalled: %+v", st)
	}
	if !st.DriverPackagePresent || !st.CanUninstall {
		t.Fatalf("driver store remnants must keep uninstall available: %+v", st)
	}
	if st.DriverInstalled {
		t.Fatalf("residual ndisrd.sys must never be reported as installed: %+v", st)
	}
	if st.DriverVersion != "oem43.inf" {
		t.Fatalf("driver version = %q, want oem43.inf", st.DriverVersion)
	}

	res, err := inst.Uninstall(context.Background(), true)
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if !res.DriverRemoved || res.ProxiFyreRemoved {
		t.Fatalf("unexpected result: %+v", res)
	}
	steps := el.lastBatch()
	if len(steps) != 4 {
		t.Fatalf("expected 4 steps, got %d: %+v", len(steps), steps)
	}
	if steps[0].File != "sc.exe" || steps[0].Args[0] != "stop" || steps[0].Args[1] != ndisrdServiceName || !steps[0].IgnoreError {
		t.Fatalf("step 0 = %+v", steps[0])
	}
	if steps[1].File != "sc.exe" || steps[1].Args[0] != "delete" || steps[1].Args[1] != ndisrdServiceName || !steps[1].IgnoreError {
		t.Fatalf("step 1 = %+v", steps[1])
	}
	if steps[2].File != "pnputil.exe" || len(steps[2].Args) != 4 ||
		steps[2].Args[0] != "/delete-driver" || steps[2].Args[1] != "oem43.inf" ||
		steps[2].Args[2] != "/uninstall" || steps[2].Args[3] != "/force" {
		t.Fatalf("step 2 = %+v", steps[2])
	}
	if steps[3].File != "cmd.exe" || len(steps[3].Args) != 5 ||
		steps[3].Args[0] != "/c" || steps[3].Args[1] != "del" || steps[3].Args[2] != "/f" ||
		steps[3].Args[3] != "/q" || steps[3].Args[4] != driverFile || !steps[3].IgnoreError {
		t.Fatalf("step 3 = %+v", steps[3])
	}

	if _, err := inst.Uninstall(context.Background(), false); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("err = %v, want ErrNotInstalled", err)
	}
}

func TestUninstallProxiFyrePlusDriverStoreOrder(t *testing.T) {
	dir := t.TempDir()
	uninstExe := filepath.Join(dir, "uninstall.exe")
	if err := os.WriteFile(uninstExe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	el := &fakeElevated{}
	inst := NewProxiFyreInstaller(ProxiFyreInstallerOptions{
		Arch:             "amd64",
		RunElevated:      el.run,
		RunBatchElevated: el.runBatch,
		UninstallScanner: func() ([]InstalledProduct, error) {
			return []InstalledProduct{{DisplayName: "ProxiFyre", UninstallString: "\"" + uninstExe + "\" /S"}}, nil
		},
		DriverChecker:          func() DriverStatus { return DriverStatus{Installed: true} },
		ServiceConflictChecker: func() bool { return false },
		IsAdmin:                func() bool { return false },
		DriverStoreScanner:     func() ([]string, error) { return []string{"oem43.inf"}, nil },
		DriverFileExists:       func() bool { return false },
		DriverFilePath:         filepath.Join(dir, "ndisrd.sys"),
		TempDirRoot:            dir,
	})

	res, err := inst.Uninstall(context.Background(), true)
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if !res.ProxiFyreRemoved || !res.DriverRemoved {
		t.Fatalf("unexpected result: %+v", res)
	}
	steps := el.lastBatch()
	if len(steps) != 4 {
		t.Fatalf("expected 4 steps, got %d: %+v", len(steps), steps)
	}
	if steps[0].File != uninstExe {
		t.Fatalf("proxifyre must be removed first: %+v", steps[0])
	}
	if steps[1].File != "sc.exe" || steps[1].Args[0] != "stop" || steps[1].Args[1] != ndisrdServiceName {
		t.Fatalf("step 1 = %+v", steps[1])
	}
	if steps[2].File != "sc.exe" || steps[2].Args[0] != "delete" || steps[2].Args[1] != ndisrdServiceName {
		t.Fatalf("step 2 = %+v", steps[2])
	}
	if steps[3].File != "pnputil.exe" || steps[3].Args[1] != "oem43.inf" {
		t.Fatalf("pnputil must run after proxifyre removal: %+v", steps[3])
	}
}
