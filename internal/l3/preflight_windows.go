//go:build windows

package l3

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	scManagerConnect    = 0x0001
	serviceQueryStatus  = 0x0004
	serviceRunning      = 0x00000004
	serviceStartPending = 0x00000002

	ndisrdServiceName    = "ndisrd"
	proxiFyreServiceName = "ProxiFyreService"
	ndisrdRegistryPath   = `SYSTEM\CurrentControlSet\Services\ndisrd`
)

// defaultIsAdmin 唯讀判斷目前進程是否已提權。
func defaultIsAdmin() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// defaultDriverStatus 以唯讀方式檢查 NDISAPI (ndisrd) 驅動是否已安裝。
// 所有開出的 SCM / Service / Registry 句柄皆明確關閉。
func defaultDriverStatus() DriverStatus {
	if h, err := windows.OpenSCManager(nil, nil, scManagerConnect); err == nil {
		defer windows.CloseServiceHandle(h)
		if svc, err := windows.OpenService(h, windows.StringToUTF16Ptr(ndisrdServiceName), serviceQueryStatus); err == nil {
			defer windows.CloseServiceHandle(svc)
			var st windows.SERVICE_STATUS
			if err := windows.QueryServiceStatus(svc, &st); err == nil {
				running := st.CurrentState == serviceRunning || st.CurrentState == serviceStartPending
				return DriverStatus{Installed: true, Running: running, Detail: fmt.Sprintf("service state %d", st.CurrentState)}
			}
		}
	}
	// 非管理員可能拿不到 SCM 狀態，退回唯讀查詢註冊表與驅動檔，避免誤判。
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, ndisrdRegistryPath, registry.QUERY_VALUE); err == nil {
		_ = k.Close()
		return DriverStatus{Installed: true, Detail: "registry key present"}
	}
	// 服務與註冊表鍵都不存在時，殘留的 ndisrd.sys 檔案「不等於」已安裝：
	// ProxiFyre-*-setup.exe 是透過 Driver Store 安裝／移除驅動，解除安裝後檔案可能仍留在
	// System32\drivers，若據此回報 Installed: true 會讓介面永遠顯示「已安裝」而無法一鍵清乾淨。
	if defaultDriverFileExists() {
		return DriverStatus{Installed: false, Running: false, Detail: "ndisrd service not registered (residual ndisrd.sys file found)"}
	}
	return DriverStatus{Installed: false, Detail: "ndisrd not found"}
}

// defaultDriverFileExists 唯讀檢查 %SystemRoot%\System32\drivers\ndisrd.sys 是否仍存在。
func defaultDriverFileExists() bool {
	root := os.Getenv("SystemRoot")
	if root == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(root, "System32", "drivers", "ndisrd.sys"))
	return err == nil
}

// defaultServiceConflict 唯讀檢查 ProxiFyreService 是否正在執行。
func defaultServiceConflict() bool {
	h, err := windows.OpenSCManager(nil, nil, scManagerConnect)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(h)
	svc, err := windows.OpenService(h, windows.StringToUTF16Ptr(proxiFyreServiceName), serviceQueryStatus)
	if err != nil {
		return false
	}
	defer windows.CloseServiceHandle(svc)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(svc, &st); err != nil {
		return false
	}
	return st.CurrentState == serviceRunning || st.CurrentState == serviceStartPending
}

// defaultSearchPaths 回傳 ProxiFyre.exe 的預設搜尋順序。
func defaultSearchPaths() []string {
	out := make([]string, 0, 4)
	add := func(env, dir string) {
		base := os.Getenv(env)
		if base == "" {
			return
		}
		out = append(out, filepath.Join(base, dir, "ProxiFyre.exe"))
	}
	add("ProgramFiles", "ProxiFyre")
	add("ProgramFiles(x86)", "ProxiFyre")
	add("LOCALAPPDATA", "ProxiFyre")
	if p, err := exec.LookPath("ProxiFyre.exe"); err == nil {
		out = append(out, p)
	}
	return out
}
