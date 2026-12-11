package l3

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// 哨兵錯誤。
var (
	ErrElevationCancelled = errors.New("l3: user cancelled UAC elevation")
	ErrChecksumMismatch   = errors.New("l3: installer SHA-256 checksum mismatch")
	ErrAssetNotFound      = errors.New("l3: matching installer release asset not found")
	ErrNotInstalled       = errors.New("l3: no installed ProxiFyre package found in Windows Uninstall registry")
	ErrInstallBusy        = errors.New("l3: another L3 install or uninstall operation is already running")
	ErrAlreadyAdmin       = errors.New("l3: process is already running as administrator")
)

const (
	// KindProxiFyre / KindWinPKFilter 是 InstalledProduct.Kind 的合法值。
	KindProxiFyre   = "proxifyre"
	KindWinPKFilter = "winpkfilter"

	// swShowNormal 讓官方安裝精靈可見，避免背景暗裝驅動。
	swShowNormal int32 = 1

	// maxInstallerBytes 是線上安裝檔下載上限（256 MiB）。
	maxInstallerBytes = 256 << 20
	// maxChecksumBytes 是 .sha256 資產讀取上限。
	maxChecksumBytes = 1 << 20
	// msiRebootRequired 是 MSI ERROR_SUCCESS_REBOOT_REQUIRED。
	msiRebootRequired = 3010

	defaultReleaseAPIURL = "https://api.github.com/repos/wiresock/proxifyre/releases/latest"
)

// InstalledProduct 是 Uninstall 登錄檔中的一個已安裝套件快照。
type InstalledProduct struct {
	DisplayName          string `json:"display_name"`
	DisplayVersion       string `json:"display_version,omitempty"`
	UninstallString      string `json:"uninstall_string,omitempty"`
	QuietUninstallString string `json:"quiet_uninstall_string,omitempty"`
	ProductCode          string `json:"product_code,omitempty"`
	IsMSI                bool   `json:"is_msi"`
	Kind                 string `json:"kind,omitempty"`
}

// InstallState 是 L3 安裝狀態快照（供前端直接序列化）。
type InstallState struct {
	IsAdmin              bool     `json:"is_admin"`
	ProxiFyreInstalled   bool     `json:"proxifyre_installed"`
	ProxiFyreVersion     string   `json:"proxifyre_version,omitempty"`
	DriverInstalled      bool     `json:"driver_installed"`
	DriverPackagePresent bool     `json:"driver_package_present"`
	DriverVersion        string   `json:"driver_version,omitempty"`
	DriverStoreINFs      []string `json:"driver_store_infs,omitempty"`
	CanUninstall         bool     `json:"can_uninstall"`
	Busy                 bool     `json:"busy"`
}

// InstallOptions 描述一次安裝請求。
type InstallOptions struct {
	// Source 為 "github"（預設）或 "local"。
	Source    string `json:"source"`
	LocalPath string `json:"local_path,omitempty"`
	// ProxyURL 選填，支援 http:// 與 socks5://。
	ProxyURL string `json:"-"`
}

// InstallResult 是安裝結果；InstallerPath 絕不包含代理憑證。
type InstallResult struct {
	Version        string `json:"version,omitempty"`
	InstallerPath  string `json:"installer_path,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	ExitCode       int    `json:"exit_code"`
	ElevatedNeeded bool   `json:"elevated_needed"`
	Detail         string `json:"detail,omitempty"`
}

// UninstallResult 是卸載結果。
type UninstallResult struct {
	ProxiFyreRemoved bool   `json:"proxifyre_removed"`
	DriverRemoved    bool   `json:"driver_removed"`
	ServiceStopped   bool   `json:"service_stopped"`
	Detail           string `json:"detail,omitempty"`
}

// ElevatedExecRequest 是一次提權執行請求。
type ElevatedExecRequest struct {
	File    string
	Args    []string
	Dir     string
	ShowCmd int32
}

// ElevatedStep 是批次提權腳本中的一個步驟。
type ElevatedStep struct {
	File string
	Args []string
	Dir  string
	// IgnoreError 為 true 時，該步驟的退出碼不影響整體結果
	// （例如 sc.exe 對已停止的服務回傳 1062）。
	IgnoreError bool
}

// Installer 是 L3 安裝／卸載接縫，供服務層注入測試替身。
type Installer interface {
	Inspect(ctx context.Context) InstallState
	Install(ctx context.Context, opts InstallOptions) (*InstallResult, error)
	Uninstall(ctx context.Context, includeDriver bool) (*UninstallResult, error)
}

// ProxiFyreInstallerOptions 注入所有外部相依，讓測試可 100% 離線。
type ProxiFyreInstallerOptions struct {
	ReleaseAPIURL          string
	Arch                   string
	HTTPClientFactory      func(proxyURL string) (*http.Client, error)
	RunElevated            func(ctx context.Context, req ElevatedExecRequest) (int, error)
	RunBatchElevated       func(ctx context.Context, steps []ElevatedStep) (int, error)
	UninstallScanner       func() ([]InstalledProduct, error)
	DriverChecker          func() DriverStatus
	DriverStoreScanner     func() ([]string, error)
	DriverFileExists       func() bool
	DriverFilePath         string
	ServiceConflictChecker func() bool
	IsAdmin                func() bool
	TempDirRoot            string
}

// ProxiFyreInstaller 是官方 ProxiFyre 一鍵安裝／卸載的實作。
type ProxiFyreInstaller struct {
	opts ProxiFyreInstallerOptions
}

var _ Installer = (*ProxiFyreInstaller)(nil)

// NewProxiFyreInstaller 建立安裝器並補上未注入的預設接縫。
func NewProxiFyreInstaller(opts ProxiFyreInstallerOptions) *ProxiFyreInstaller {
	if strings.TrimSpace(opts.ReleaseAPIURL) == "" {
		opts.ReleaseAPIURL = defaultReleaseAPIURL
	}
	if strings.TrimSpace(opts.Arch) == "" {
		opts.Arch = runtime.GOARCH
	}
	if opts.HTTPClientFactory == nil {
		opts.HTTPClientFactory = newHTTPClient
	}
	if opts.RunElevated == nil {
		opts.RunElevated = defaultRunElevated
	}
	if opts.RunBatchElevated == nil {
		opts.RunBatchElevated = defaultRunBatchElevated
	}
	if opts.UninstallScanner == nil {
		opts.UninstallScanner = defaultUninstallScanner
	}
	if opts.DriverChecker == nil {
		opts.DriverChecker = defaultDriverStatus
	}
	if opts.DriverStoreScanner == nil {
		opts.DriverStoreScanner = defaultDriverStoreScanner
	}
	if opts.DriverFileExists == nil {
		opts.DriverFileExists = defaultDriverFileExists
	}
	if strings.TrimSpace(opts.DriverFilePath) == "" {
		opts.DriverFilePath = filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "ndisrd.sys")
	}
	if opts.ServiceConflictChecker == nil {
		opts.ServiceConflictChecker = defaultServiceConflict
	}
	if opts.IsAdmin == nil {
		opts.IsAdmin = defaultIsAdmin
	}
	return &ProxiFyreInstaller{opts: opts}
}

var (
	sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	guidRe   = regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}}$`)
)

var (
	// pnputilPublishedRe 是 Driver Store 發佈名稱白名單；未通過者絕不送進 /delete-driver。
	pnputilPublishedRe = regexp.MustCompile(`(?i)^oem\d+\.inf$`)
)

// parsePnputilNdisrdDrivers 語系無關地從 `pnputil /enum-drivers` 輸出找出 NDISAPI (ndisrd_lwf.inf) 驅動套件。
// 只依賴「首個 : 或 ： 之後的 value」，不依賴任何英文字欄位名，故英文／繁中／簡中等語系皆可解析。
func parsePnputilNdisrdDrivers(output string) []string {
	normalized := strings.ReplaceAll(output, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	seen := make(map[string]struct{})
	out := make([]string, 0, 2)
	for _, block := range strings.Split(normalized, "\n\n") {
		var published string
		var hasOriginal, hasKernelProvider bool
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			idx := strings.IndexAny(line, ":：")
			if idx < 0 {
				continue
			}
			// IndexAny 回傳的是位元組索引；全形「：」佔多個位元組，必須依實際寬度前進，
			// 否則 value 會從多位元組字元中間切下去而永遠對不上。
			sepLen := 1
			if strings.HasPrefix(line[idx:], "：") {
				sepLen = len("：")
			}
			value := strings.TrimSpace(line[idx+sepLen:])
			if value == "" {
				continue
			}
			lower := strings.ToLower(value)
			switch {
			case pnputilPublishedRe.MatchString(value):
				if published == "" {
					published = lower
				}
			case lower == "ndisrd_lwf.inf" || strings.HasSuffix(lower, "\\ndisrd_lwf.inf"):
				hasOriginal = true
			}
			if strings.Contains(lower, "nt kernel") {
				hasKernelProvider = true
			}
		}
		if published == "" || !hasOriginal || !hasKernelProvider {
			continue
		}
		if _, dup := seen[published]; dup {
			continue
		}
		seen[published] = struct{}{}
		out = append(out, published)
	}
	sort.Strings(out)
	return out
}

// classifyProduct 依 DisplayName 判定套件種類；非目標套件回傳空字串。
func classifyProduct(p InstalledProduct) string {
	name := strings.ToLower(p.DisplayName)
	switch {
	case strings.Contains(name, "proxifyre"):
		return KindProxiFyre
	case strings.Contains(name, "windows packet filter"), strings.Contains(name, "winpkfilter"):
		return KindWinPKFilter
	}
	return ""
}

// assetSuffix 依架構回傳安裝檔資產後綴。
func assetSuffix(arch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "amd64":
		return "win-x64-setup.exe", nil
	case "arm64":
		return "win-arm64-setup.exe", nil
	case "386":
		return "win-x86-setup.exe", nil
	}
	return "", fmt.Errorf("l3: unsupported architecture %q for the ProxiFyre installer", arch)
}

// parseSHA256Text 解析 .sha256 內容（支援 "<hash>  <filename>" 與純 "<hash>"）。
func parseSHA256Text(s string) (string, error) {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		h := strings.TrimPrefix(strings.ToLower(fields[0]), "sha256:")
		if !sha256Re.MatchString(h) {
			return "", fmt.Errorf("l3: malformed sha256 checksum file (first token %q)", fields[0])
		}
		return h, nil
	}
	return "", errors.New("l3: empty sha256 checksum file")
}

// psQuote 以 PowerShell 單引號字面量跳脫，零字串內插。
func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// splitCommand 解析登錄檔命令列為 (exe, args)。
func splitCommand(raw string) (string, []string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.HasPrefix(raw, `"`) {
		if end := strings.Index(raw[1:], `"`); end >= 0 {
			exe := raw[1 : 1+end]
			rest := strings.TrimSpace(raw[1+end+1:])
			if rest == "" {
				return exe, nil
			}
			return exe, strings.Fields(rest)
		}
		return "", nil
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", nil
	}
	return fields[0], fields[1:]
}

// buildUninstallStep 依白名單規則組出單一卸載步驟。
func buildUninstallStep(p InstalledProduct) (ElevatedStep, error) {
	if p.IsMSI {
		code := strings.TrimSpace(p.ProductCode)
		if !guidRe.MatchString(code) {
			return ElevatedStep{}, fmt.Errorf("l3: refusing to uninstall %q: invalid MSI product code %q", p.DisplayName, p.ProductCode)
		}
		return ElevatedStep{File: "msiexec.exe", Args: []string{"/x", code, "/passive", "/norestart"}}, nil
	}
	raw := strings.TrimSpace(p.QuietUninstallString)
	if raw == "" {
		raw = strings.TrimSpace(p.UninstallString)
	}
	if raw == "" {
		return ElevatedStep{}, fmt.Errorf("l3: refusing to uninstall %q: no uninstall command in registry", p.DisplayName)
	}
	exe, args := splitCommand(raw)
	if exe == "" {
		return ElevatedStep{}, fmt.Errorf("l3: refusing to uninstall %q: cannot parse uninstall command", p.DisplayName)
	}
	fi, err := os.Stat(exe)
	if err != nil || !fi.Mode().IsRegular() {
		return ElevatedStep{}, fmt.Errorf("l3: refusing to uninstall %q: uninstall target %q is not an existing file", p.DisplayName, exe)
	}
	return ElevatedStep{File: exe, Args: args}, nil
}

func interpretInstallerExit(code int) (string, error) {
	switch {
	case code == 0:
		return "", nil
	case code == msiRebootRequired:
		return "安裝程式回報 3010（ERROR_SUCCESS_REBOOT_REQUIRED）：建議重新開機以完成安裝", nil
	default:
		return "", fmt.Errorf("l3: installer exited with code %d", code)
	}
}

// Inspect 唯讀回傳安裝狀態。
func (i *ProxiFyreInstaller) Inspect(ctx context.Context) InstallState {
	st := InstallState{IsAdmin: i.opts.IsAdmin()}
	if products, err := i.opts.UninstallScanner(); err == nil {
		for _, p := range products {
			switch classifyProduct(p) {
			case KindProxiFyre:
				st.ProxiFyreInstalled = true
				if st.ProxiFyreVersion == "" {
					st.ProxiFyreVersion = p.DisplayVersion
				}
			case KindWinPKFilter:
				st.DriverPackagePresent = true
				if st.DriverVersion == "" {
					st.DriverVersion = p.DisplayVersion
				}
			}
		}
	}
	st.DriverInstalled = i.opts.DriverChecker().Installed
	var driverStoreINFs []string
	if infs, err := i.opts.DriverStoreScanner(); err == nil {
		driverStoreINFs = infs
	}
	st.DriverStoreINFs = driverStoreINFs
	driverFileExists := i.opts.DriverFileExists()
	// 即使 ProxiFyre 已先卸載、Uninstall 登錄檔已空，只要 Driver Store 仍留有
	// ndisrd_lwf.inf 的 oemXX.inf 或殘留 ndisrd.sys，就必須讓使用者能再點一次一鍵卸載清乾淨。
	if len(driverStoreINFs) > 0 || st.DriverInstalled || driverFileExists {
		st.DriverPackagePresent = true
	}
	if st.DriverVersion == "" && len(driverStoreINFs) > 0 {
		st.DriverVersion = strings.Join(driverStoreINFs, ", ")
	}
	st.CanUninstall = st.ProxiFyreInstalled || st.DriverPackagePresent
	return st
}

// Install 依 Source 進行線上或本地安裝。
func (i *ProxiFyreInstaller) Install(ctx context.Context, opts InstallOptions) (*InstallResult, error) {
	source := strings.ToLower(strings.TrimSpace(opts.Source))
	if source == "" {
		source = "github"
	}
	switch source {
	case "github":
		return i.installFromGitHub(ctx, opts)
	case "local":
		return i.installFromLocal(ctx, opts)
	default:
		return nil, fmt.Errorf("l3: unknown install source %q (expected \"github\" or \"local\")", opts.Source)
	}
}

type githubRelease struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func (i *ProxiFyreInstaller) fetchRelease(ctx context.Context, client *http.Client, proxyURL string) (*githubRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, i.opts.ReleaseAPIURL, nil)
	if err != nil {
		return nil, fmt.Errorf("l3: build release request: %w", err)
	}
	req.Header.Set("User-Agent", "ProxyManager/1.0")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("l3: query release: %w", sanitizeProxyErr(err, proxyURL))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("l3: release API returned HTTP %d", resp.StatusCode)
	}
	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("l3: decode release: %w", err)
	}
	return &rel, nil
}

func (i *ProxiFyreInstaller) installFromGitHub(ctx context.Context, opts InstallOptions) (*InstallResult, error) {
	suffix, err := assetSuffix(i.opts.Arch)
	if err != nil {
		return nil, err
	}
	client, err := i.opts.HTTPClientFactory(opts.ProxyURL)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	rel, err := i.fetchRelease(ctx, client, opts.ProxyURL)
	if err != nil {
		return nil, err
	}

	var installerName, installerURL, checksumURL string
	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if installerName == "" && strings.HasSuffix(lower, suffix) {
			installerName, installerURL = a.Name, a.URL
			continue
		}
	}
	if installerName == "" {
		return nil, fmt.Errorf("%w: no *-%s asset in release %q", ErrAssetNotFound, suffix, rel.TagName)
	}
	want := strings.ToLower(installerName) + ".sha256"
	for _, a := range rel.Assets {
		if strings.ToLower(a.Name) == want {
			checksumURL = a.URL
			break
		}
	}
	if checksumURL == "" {
		return nil, fmt.Errorf("%w: checksum asset %q is missing", ErrAssetNotFound, installerName+".sha256")
	}

	want256, err := i.downloadChecksum(ctx, client, checksumURL, opts.ProxyURL)
	if err != nil {
		return nil, err
	}

	root := strings.TrimSpace(i.opts.TempDirRoot)
	if root == "" {
		root = os.TempDir()
	}
	tmpDir, err := os.MkdirTemp(root, "proxymanager-l3-install-*")
	if err != nil {
		return nil, fmt.Errorf("l3: create temp dir: %w", err)
	}
	// 任何失敗路徑（含校驗不符）都必須清除暫存檔，絕不留下未校驗二進位。
	defer os.RemoveAll(tmpDir)

	dest := filepath.Join(tmpDir, filepath.Base(installerName))
	got, err := i.downloadVerified(ctx, client, installerURL, dest, want256, opts.ProxyURL)
	if err != nil {
		return nil, err
	}

	code, err := i.opts.RunElevated(ctx, ElevatedExecRequest{
		File:    dest,
		Dir:     tmpDir,
		ShowCmd: swShowNormal,
	})
	if err != nil {
		return nil, err
	}
	detail, err := interpretInstallerExit(code)
	if err != nil {
		return nil, err
	}
	return &InstallResult{
		Version:        rel.TagName,
		InstallerPath:  installerName,
		SHA256:         got,
		ExitCode:       code,
		ElevatedNeeded: true,
		Detail:         detail,
	}, nil
}

func (i *ProxiFyreInstaller) downloadChecksum(ctx context.Context, client *http.Client, url, proxyURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("l3: build checksum request: %w", err)
	}
	req.Header.Set("User-Agent", "ProxyManager/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("l3: download checksum: %w", sanitizeProxyErr(err, proxyURL))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("l3: checksum asset returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxChecksumBytes))
	if err != nil {
		return "", fmt.Errorf("l3: read checksum: %w", err)
	}
	return parseSHA256Text(string(raw))
}

// downloadVerified 串流下載並同步計算 SHA-256；不符時回傳 ErrChecksumMismatch。
func (i *ProxiFyreInstaller) downloadVerified(ctx context.Context, client *http.Client, url, dest, want, proxyURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", fmt.Errorf("l3: build download request: %w", err)
	}
	req.Header.Set("User-Agent", "ProxyManager/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("l3: download installer: %w", sanitizeProxyErr(err, proxyURL))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("l3: installer asset returned HTTP %d", resp.StatusCode)
	}

	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("l3: create installer file: %w", err)
	}
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxInstallerBytes+1))
	closeErr := f.Close()
	if copyErr != nil {
		return "", fmt.Errorf("l3: write installer: %w", copyErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("l3: close installer: %w", closeErr)
	}
	if n > maxInstallerBytes {
		return "", fmt.Errorf("l3: installer exceeds the %d byte download limit", int64(maxInstallerBytes))
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, want) {
		return "", fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, want, got)
	}
	return got, nil
}

func (i *ProxiFyreInstaller) installFromLocal(ctx context.Context, opts InstallOptions) (*InstallResult, error) {
	path := strings.TrimSpace(opts.LocalPath)
	if path == "" {
		return nil, errors.New("l3: local_path is required when source is \"local\"")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("l3: local installer: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("l3: local installer %q is not a regular file", path)
	}
	ext := strings.ToLower(filepath.Ext(path))
	req := ElevatedExecRequest{ShowCmd: swShowNormal}
	switch ext {
	case ".exe":
		req.File = path
		req.Dir = filepath.Dir(path)
	case ".msi":
		req.File = "msiexec.exe"
		req.Args = []string{"/i", path}
	default:
		return nil, fmt.Errorf("l3: unsupported local installer extension %q (expected .exe or .msi)", ext)
	}

	code, err := i.opts.RunElevated(ctx, req)
	if err != nil {
		return nil, err
	}
	detail, err := interpretInstallerExit(code)
	if err != nil {
		return nil, err
	}
	return &InstallResult{
		InstallerPath:  path,
		ExitCode:       code,
		ElevatedNeeded: true,
		Detail:         detail,
	}, nil
}

// Uninstall 一鍵卸載 ProxiFyre（可選一併卸載 NDISAPI 驅動套件）。
func (i *ProxiFyreInstaller) Uninstall(ctx context.Context, includeDriver bool) (*UninstallResult, error) {
	products, err := i.opts.UninstallScanner()
	if err != nil {
		return nil, fmt.Errorf("l3: scan uninstall registry: %w", err)
	}
	var pf, drv *InstalledProduct
	for idx := range products {
		p := products[idx]
		switch classifyProduct(p) {
		case KindProxiFyre:
			if pf == nil {
				cp := p
				pf = &cp
			}
		case KindWinPKFilter:
			if drv == nil {
				cp := p
				drv = &cp
			}
		}
	}
	var driverStoreINFs []string
	if infs, err := i.opts.DriverStoreScanner(); err == nil {
		driverStoreINFs = infs
	}
	driverInstalled := i.opts.DriverChecker().Installed
	driverFileExists := i.opts.DriverFileExists()
	hasDriverRemnants := drv != nil || len(driverStoreINFs) > 0 || driverInstalled || driverFileExists
	if pf == nil && (!includeDriver || !hasDriverRemnants) {
		return nil, fmt.Errorf("%w (若為綠色解壓版，請手動刪除資料夾)", ErrNotInstalled)
	}

	steps := make([]ElevatedStep, 0, 8)
	conflict := i.opts.ServiceConflictChecker()
	if conflict {
		steps = append(steps,
			// 服務可能已停止／不存在（sc.exe 回傳 1062/1060），不得讓整個卸載失敗。
			ElevatedStep{File: "sc.exe", Args: []string{"stop", proxiFyreServiceName}, IgnoreError: true},
			ElevatedStep{File: "sc.exe", Args: []string{"delete", proxiFyreServiceName}, IgnoreError: true},
		)
	}
	if pf != nil {
		st, err := buildUninstallStep(*pf)
		if err != nil {
			return nil, err
		}
		steps = append(steps, st)
	}
	// 先卸 ProxiFyre 再卸驅動，避免依賴鎖定。
	if includeDriver && hasDriverRemnants {
		if drv != nil {
			st, err := buildUninstallStep(*drv)
			if err != nil {
				return nil, err
			}
			steps = append(steps, st)
		}
		// setup.exe 走 Driver Store 安裝，沒有獨立 MSI 卸載項：必須先停用並刪除 ndisrd 服務，
		// 再用 pnputil 從 Driver Store 移除 oemXX.inf，最後清掉殘留的 ndisrd.sys。
		// 三者全部收在同一批 RunBatchElevated 中，只彈一次 UAC。
		steps = append(steps,
			ElevatedStep{File: "sc.exe", Args: []string{"stop", ndisrdServiceName}, IgnoreError: true},
			ElevatedStep{File: "sc.exe", Args: []string{"delete", ndisrdServiceName}, IgnoreError: true},
		)
		for _, inf := range driverStoreINFs {
			if !pnputilPublishedRe.MatchString(inf) {
				continue
			}
			steps = append(steps, ElevatedStep{File: "pnputil.exe", Args: []string{"/delete-driver", inf, "/uninstall", "/force"}})
		}
		if driverFileExists && strings.TrimSpace(i.opts.DriverFilePath) != "" {
			steps = append(steps, ElevatedStep{File: "cmd.exe", Args: []string{"/c", "del", "/f", "/q", i.opts.DriverFilePath}, IgnoreError: true})
		}
	}

	code, err := i.opts.RunBatchElevated(ctx, steps)
	if err != nil {
		return nil, err
	}
	detail, err := interpretInstallerExit(code)
	if err != nil {
		return nil, err
	}
	return &UninstallResult{
		ProxiFyreRemoved: pf != nil,
		DriverRemoved:    includeDriver && hasDriverRemnants,
		ServiceStopped:   conflict,
		Detail:           detail,
	}, nil
}

// sanitizeProxyErr 確保任何網路錯誤訊息都絕不洩漏代理帳密
// （Go 的 *url.Error 可能內含帶密碼的代理 URL）。
func sanitizeProxyErr(err error, proxyURL string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if p := strings.TrimSpace(proxyURL); p != "" {
		if u, perr := url.Parse(p); perr == nil && u.User != nil {
			msg = strings.ReplaceAll(msg, u.String(), u.Redacted())
			if pw, ok := u.User.Password(); ok && pw != "" {
				msg = strings.ReplaceAll(msg, pw, "xxxxx")
			}
		}
	}
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

// newHTTPClient 建立下載用 HTTP client；未指定代理時沿用系統／環境代理。
func newHTTPClient(proxyURL string) (*http.Client, error) {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if p := strings.TrimSpace(proxyURL); p != "" {
		u, err := url.Parse(p)
		if err != nil {
			return nil, fmt.Errorf("l3: invalid proxy url: %w", sanitizeProxyErr(err, p))
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https":
			tr.Proxy = http.ProxyURL(u)
		case "socks5", "socks5h":
			// 走自帶 SOCKS5 dialer 時不可再套用環境代理。
			tr.Proxy = nil
			tr.DialContext = socks5DialContext(u, 30*time.Second)
		default:
			return nil, fmt.Errorf("l3: unsupported proxy scheme %q", u.Scheme)
		}
	}
	return &http.Client{Transport: tr, Timeout: 10 * time.Minute}, nil
}

func socks5DialContext(proxy *url.URL, timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _ string, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: timeout}
		conn, err := d.DialContext(ctx, "tcp", proxy.Host)
		if err != nil {
			return nil, fmt.Errorf("l3: dial socks5 proxy: %w", err)
		}
		if err := socks5Handshake(conn, proxy, addr); err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
}

func socks5Handshake(conn net.Conn, proxy *url.URL, addr string) error {
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	methods := []byte{0x00}
	if proxy.User != nil {
		methods = []byte{0x00, 0x02}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("l3: socks5 greeting: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("l3: socks5 greeting reply: %w", err)
	}
	if resp[0] != 0x05 {
		return errors.New("l3: socks5: unexpected protocol version")
	}
	switch resp[1] {
	case 0x00:
	case 0x02:
		if proxy.User == nil {
			return errors.New("l3: socks5 proxy requires credentials")
		}
		un := proxy.User.Username()
		pw, _ := proxy.User.Password()
		if len(un) > 255 || len(pw) > 255 {
			return errors.New("l3: socks5 credentials too long")
		}
		buf := []byte{0x01, byte(len(un))}
		buf = append(buf, un...)
		buf = append(buf, byte(len(pw)))
		buf = append(buf, pw...)
		if _, err := conn.Write(buf); err != nil {
			return fmt.Errorf("l3: socks5 auth: %w", err)
		}
		ar := make([]byte, 2)
		if _, err := io.ReadFull(conn, ar); err != nil {
			return fmt.Errorf("l3: socks5 auth reply: %w", err)
		}
		if ar[1] != 0x00 {
			return errors.New("l3: socks5 authentication failed")
		}
	default:
		return fmt.Errorf("l3: socks5: unsupported auth method 0x%02x", resp[1])
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("l3: socks5 target: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("l3: socks5 target port: %w", err)
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("l3: socks5: hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("l3: socks5 connect: %w", err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fmt.Errorf("l3: socks5 connect reply: %w", err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fmt.Errorf("l3: socks5 connect failed (reply 0x%02x)", head[1])
	}
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4 + 2
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return fmt.Errorf("l3: socks5 bind addr: %w", err)
		}
		skip = int(l[0]) + 2
	case 0x04:
		skip = 16 + 2
	default:
		return fmt.Errorf("l3: socks5: unknown address type 0x%02x", head[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, skip)); err != nil {
		return fmt.Errorf("l3: socks5 bind addr: %w", err)
	}
	return nil
}
