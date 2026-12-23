package probe

import "strings"

// ProbeStep 是智慧逐級探測中單一輪次的時間線紀錄。
type ProbeStep struct {
	Stage            string `json:"stage"`
	Label            string `json:"label"`
	AddedArg         string `json:"added_arg,omitempty"`
	Verdict          string `json:"verdict"`
	ProxyMechanism   string `json:"proxy_mechanism"`
	ProbeHits        int    `json:"probe_hits"`
	SystemProxyCount int    `json:"system_proxy_count"`
	BypassTCPCount   int    `json:"bypass_tcp_count"`
	UDPSocketCount   int    `json:"udp_socket_count"`
}

// Recommendation 是探測後產出的結構化最佳配置建議。
// 所有 slice 永不為 nil，序列化一律為 []。
type Recommendation struct {
	Mode                  string   `json:"mode"`
	Summary               string   `json:"summary"`
	AutoInjectedEnv       []string `json:"auto_injected_env"`
	RecommendedArgs       []string `json:"recommended_args"`
	RequiredProxyProtocol string   `json:"required_proxy_protocol,omitempty"`
	RequiresUDP           bool     `json:"requires_udp"`
	SuggestL3DirWhitelist bool     `json:"suggest_l3_dir_whitelist"`
	AlsoSupportsSystem    bool     `json:"also_supports_system,omitempty"`
	Notes                 []string `json:"notes"`
}

// autoInjectedEnvVars 是 L1 啟動時由 ProxyManager 自動注入的環境變數。
func autoInjectedEnvVars() []string {
	return []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
}

// effectivePlaceholderArg 回傳報告命令中實際帶佔位符的參數；找不到時回傳預設旗標。
func effectivePlaceholderArg(rep *Report) string {
	if rep != nil && len(rep.Command) > 1 {
		for _, a := range rep.Command[1:] {
			if strings.Contains(a, ProxyURLPlaceholder) {
				return a
			}
		}
	}
	return DefaultArgProxyFlag
}

const envNote = "L1 啟動時會自動注入 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY，無需在「額外環境變數」手動填寫，只需綁定代理節點。"

// BuildRecommendation 依報告產出最佳推薦配置；純函式，無 I/O。
func BuildRecommendation(rep *Report) Recommendation {
	rec := Recommendation{
		AutoInjectedEnv: []string{},
		RecommendedArgs: []string{},
		Notes:           []string{},
	}
	if rep == nil {
		rec.Notes = append(rec.Notes, "未取得探測報告，請重新執行探測。")
		return rec
	}

	switch {
	case rep.Verdict == VerdictProxiedOnly && rep.ProxyMechanism == MechanismEnv:
		rec.Mode = "L1"
		rec.AutoInjectedEnv = autoInjectedEnvVars()
		rec.RequiredProxyProtocol = "any"
		rec.Summary = "此軟體讀取環境變數代理：使用 L1 模式並綁定節點即可。" + envNote
		rec.Notes = append(rec.Notes, envNote)
		rec.Notes = append(rec.Notes, "無需在啟動參數加入 --proxy-server，探測顯示環境變數已足夠。")

	case rep.Verdict == VerdictProxiedOnly:
		arg := effectivePlaceholderArg(rep)
		rec.Mode = "L1"
		rec.AutoInjectedEnv = autoInjectedEnvVars()
		rec.RecommendedArgs = []string{arg}
		rec.RequiredProxyProtocol = "any"
		rec.Summary = "此軟體需在啟動參數加入 " + arg + "（啟動時會自動替換成所選節點 URL）。"
		rec.Notes = append(rec.Notes, "需在啟動參數加入 "+arg+"，啟動時會自動替換成所選節點 URL。")
		rec.Notes = append(rec.Notes, envNote)
		rec.Notes = append(rec.Notes, "環境變數仍會一併注入，作為不支援參數之子進程的後備。")

	case rep.Verdict == VerdictSystemProxyOnly:
		rec.Mode = "SYSTEM"
		rec.Summary = "觀測視窗內僅跟隨 Windows 系統代理：冷啟動階段可使用原生啟動（SYSTEM）。"
		rec.Notes = append(rec.Notes, "原生啟動免綁定節點、免設環境變數與參數，跟隨 Windows 系統代理開關運作。")
		rec.Notes = append(rec.Notes, "注意：探測結論僅反映觀測視窗內實際觸發的連線。若登入／OAuth／更新等環節由底層原生庫（如 libcurl、gRPC 或子進程）執行，仍可能忽略系統代理而直連；建議勾選「互動探測（手動停止）」於視窗內實際完成登入後再判斷，若實測仍直連請改用 L1 或 L3（並將程式目錄加入白名單）。")

	case rep.Verdict == VerdictDirectBypass || rep.Verdict == VerdictMixedBypass:
		rec.Mode = "L3"
		rec.RequiredProxyProtocol = "socks5"
		rec.RequiresUDP = true
		rec.SuggestL3DirWhitelist = true
		rec.Summary = "此軟體繞過環境變數與啟動參數：需使用 L3 透明代理（管理員權限）。"
		rec.Notes = append(rec.Notes, "需以系統管理員權限啟動 L3 引擎。")
		rec.Notes = append(rec.Notes, "需使用支援 UDP Associate 的 SOCKS5 節點。")
		if rep.Verdict == VerdictMixedBypass || len(rep.BypassPIDs) > 1 {
			rec.Notes = append(rec.Notes, "偵測到子進程繞過，請將程式目錄加入「L3 目錄白名單」以覆蓋子進程。")
		}

	default:
		rec.Summary = "探測視窗內未觀察到網路活動，無法判定最佳配置。"
		rec.Notes = append(rec.Notes, "建議拉長探測秒數，並在探測視窗內手動觸發一次網路動作（登入／刷新）後重新探測。")
	}
	return rec
}
