// Package profile 的預設範本：常用軟體類型的一鍵建立範本。
package profile

// AppPreset 描述一組常用軟體類型的預設範本（供前端「從範本新增」使用）。
//
// 欄位命名與 AppProfile 風格一致，方便前端直接對應到新增表單。
type AppPreset struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Category       string            `json:"category"` // "electron" | "cli" | "game" | "system"
	Description    string            `json:"description"`
	DefaultName    string            `json:"default_name"`
	ExePlaceholder string            `json:"exe_placeholder"`
	Mode           string            `json:"mode"`
	Args           []string          `json:"args,omitempty"`
	NoProxy        string            `json:"no_proxy,omitempty"`
	ExtraEnv       map[string]string `json:"extra_env,omitempty"`
	L3DirHint      string            `json:"l3_dir_hint,omitempty"`
}

// DefaultAppPresets 是常用預設範本的唯一事實來源。
//
// 每次呼叫都重新建構全部範本（含 Args 與 ExtraEnv），因此回傳值必然是
// 全新深拷貝：呼叫端任意修改都不會影響後續呼叫。
func DefaultAppPresets() []AppPreset {
	return []AppPreset{
		{
			ID:             "electron-chromium",
			Name:           "Electron / Chromium 桌面應用",
			Category:       "electron",
			Description:    "適用 VS Code、Discord、Slack、Chrome 等 Chromium 核心桌面應用：以命令列參數指定代理伺服器。",
			DefaultName:    "Electron 應用",
			ExePlaceholder: `C:\Program Files\App\App.exe`,
			Mode:           ModeL1,
			Args:           []string{"--proxy-server={{PROXY_URL}}"},
			NoProxy:        "localhost,127.0.0.1,::1",
		},
		{
			ID:             "cli-dev-tools",
			Name:           "命令列開發工具",
			Category:       "cli",
			Description:    "適用 curl、git、npm、Python、Go 等命令列工具：僅以環境變數注入代理，不附加任何參數。",
			DefaultName:    "CLI 工具",
			ExePlaceholder: `C:\Program Files\Git\bin\git.exe`,
			Mode:           ModeL1,
			Args:           nil,
			NoProxy:        "localhost,127.0.0.1,::1,.local",
		},
		{
			ID:             "game-launcher",
			Name:           "遊戲啟動器 / 原生遊戲",
			Category:       "game",
			Description:    "適用遊戲啟動器與原生遊戲：以 L3 驅動級轉發同時處理 TCP 與 UDP。",
			DefaultName:    "遊戲啟動器",
			ExePlaceholder: `C:\Program Files (x86)\Steam\steam.exe`,
			Mode:           ModeL3,
			Args:           nil,
			L3DirHint:      `C:\Program Files (x86)\Steam`,
		},
		{
			ID:             "system-proxy-native",
			Name:           "跟隨系統代理的原生軟體",
			Category:       "system",
			Description:    "適用原生讀取 Windows 系統代理設定的軟體：不注入任何代理環境變數、不展開參數佔位符。",
			DefaultName:    "系統代理軟體",
			ExePlaceholder: `C:\Program Files\App\App.exe`,
			Mode:           ModeSystem,
			Args:           nil,
		},
	}
}
