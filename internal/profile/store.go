package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// DefaultDataPath 回傳預設資料檔路徑：<UserConfigDir>/ProxyManager/profiles.json。
func DefaultDataPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("profile: resolve user config dir: %w", err)
	}
	return filepath.Join(dir, "ProxyManager", "profiles.json"), nil
}

// Store 是線程安全的本機 JSON 持久化引擎。
type Store struct {
	mu   sync.RWMutex
	path string
	data DataFile
}

func emptyData() DataFile {
	return DataFile{
		SchemaVersion: SchemaVersion,
		Proxies:       []ProxyProfile{},
		Apps:          []AppProfile{},
		History:       []ProbeHistoryEntry{},
		L3:            L3Settings{Backend: L3BackendProxiFyre, LogLevel: DefaultL3LogLevel},
	}
}

// NewStore 開啟（或初始化）指定路徑的資料檔。
//
// 檔案不存在時回傳空白合法狀態；JSON 損毀或 SchemaVersion 不支援時回傳錯誤，
// 且絕不覆寫既有檔案。
func NewStore(path string) (*Store, error) {
	p := strings.TrimSpace(path)
	if p == "" {
		return nil, errors.New("profile: store path is required")
	}
	s := &Store{path: p, data: emptyData()}

	raw, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("profile: read %s: %w", p, err)
	}
	var d DataFile
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("profile: parse %s: %w (existing file left untouched)", p, err)
	}
	if d.SchemaVersion <= 0 || d.SchemaVersion > SchemaVersion {
		return nil, fmt.Errorf("%w: got %d, supported %d", ErrUnsupportedSchema, d.SchemaVersion, SchemaVersion)
	}
	if d.Proxies == nil {
		d.Proxies = []ProxyProfile{}
	}
	if d.Apps == nil {
		d.Apps = []AppProfile{}
	}
	if d.History == nil {
		d.History = []ProbeHistoryEntry{}
	}
	// Loaded data must satisfy the same invariants as data written through the
	// API, otherwise the store would happily serve (and later re-serialise)
	// entries that Upsert* would have rejected. On any violation we abort
	// without touching the file on disk.
	if err := validateLoaded(&d); err != nil {
		return nil, fmt.Errorf("profile: %s: %w (existing file left untouched)", p, err)
	}
	s.data = d
	return s, nil
}

// validateLoaded 逐筆驗證已落盤資料：代理節點、App（含 proxy_id 引用與 Mode）
// 與探測歷史。任何一筆非法即回傳錯誤。
func validateLoaded(d *DataFile) error {
	proxyIDs := make(map[string]struct{}, len(d.Proxies))
	for i := range d.Proxies {
		p := d.Proxies[i]
		if err := validateProxy(&p); err != nil {
			return fmt.Errorf("proxy[%d]: %w", i, err)
		}
		d.Proxies[i] = p
		proxyIDs[p.ID] = struct{}{}
	}
	for i := range d.Apps {
		a := d.Apps[i]
		if err := validateApp(&a); err != nil {
			return fmt.Errorf("app[%d]: %w", i, err)
		}
		if a.ProxyID != "" {
			if _, ok := proxyIDs[a.ProxyID]; !ok {
				return fmt.Errorf("app[%d]: app %q references unknown proxy %q", i, a.ID, a.ProxyID)
			}
		}
		d.Apps[i] = a
	}
	for i := range d.History {
		h := d.History[i]
		if err := validateHistory(&h); err != nil {
			return fmt.Errorf("history[%d]: %w", i, err)
		}
		d.History[i] = h
	}
	// L3 設定同樣必須通過與寫入路徑相同的不變量；
	// 既有不含 "l3" 欄位的 v1 檔案會在此被補上預設值（向下相容）。
	if err := validateL3Settings(&d.L3); err != nil {
		return fmt.Errorf("l3: %w", err)
	}
	return nil
}

// validateL3Settings 正規化（去除前後空白、補預設值）並檢查 L3 設定不變量。
func validateL3Settings(l *L3Settings) error {
	l.Backend = strings.TrimSpace(l.Backend)
	l.ProxiFyrePath = strings.TrimSpace(l.ProxiFyrePath)
	l.LogLevel = strings.TrimSpace(l.LogLevel)
	if l.Backend == "" {
		l.Backend = L3BackendProxiFyre
	}
	if l.Backend != L3BackendProxiFyre {
		return fmt.Errorf("profile: unsupported L3 backend %q", l.Backend)
	}
	if l.LogLevel == "" {
		l.LogLevel = DefaultL3LogLevel
	}
	if !IsValidL3LogLevel(l.LogLevel) {
		return fmt.Errorf("profile: unsupported L3 log level %q", l.LogLevel)
	}
	return nil
}

// Path 回傳資料檔路徑。
func (s *Store) Path() string { return s.path }

func (s *Store) writeAtomic(d DataFile) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("profile: create dir %s: %w", dir, err)
	}
	buf, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return fmt.Errorf("profile: marshal: %w", err)
	}
	buf = append(buf, '\n')

	tmp, err := os.CreateTemp(dir, ".profiles-*.tmp")
	if err != nil {
		return fmt.Errorf("profile: create temp file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(buf); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("profile: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("profile: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("profile: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("profile: replace %s: %w", s.path, err)
	}
	return nil
}

// mutate 在深拷貝候選狀態上套用變更，僅於原子寫盤成功後才提交至記憶體。
func (s *Store) mutate(fn func(*DataFile) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	candidate := cloneData(s.data)
	if err := fn(&candidate); err != nil {
		return err
	}
	candidate.SchemaVersion = SchemaVersion
	if err := s.writeAtomic(candidate); err != nil {
		return err
	}
	s.data = candidate
	return nil
}

// validateProxy normalises the free-form string fields in place (surrounding
// whitespace is never meaningful for an ID, a name or a host) and then checks
// the invariants. Callers must pass a pointer so the trimmed values are what
// actually reaches disk.
func validateProxy(p *ProxyProfile) error {
	p.ID = strings.TrimSpace(p.ID)
	p.Name = strings.TrimSpace(p.Name)
	p.Host = strings.TrimSpace(p.Host)
	if p.ID == "" {
		return errors.New("profile: proxy ID is required")
	}
	if p.Name == "" {
		return errors.New("profile: proxy name is required")
	}
	if p.Host == "" {
		return errors.New("profile: proxy host is required")
	}
	if p.Protocol != ProtocolHTTP && p.Protocol != ProtocolSOCKS5 {
		return fmt.Errorf("profile: unsupported proxy protocol %q", p.Protocol)
	}
	if p.Port < 1 || p.Port > 65535 {
		return fmt.Errorf("profile: proxy port %d out of range 1..65535", p.Port)
	}
	return nil
}

// UpsertProxy 新增或更新代理節點。
func (s *Store) UpsertProxy(p ProxyProfile) error {
	if err := validateProxy(&p); err != nil {
		return err
	}
	return s.mutate(func(d *DataFile) error {
		if p.UpdatedAt.IsZero() {
			p.UpdatedAt = time.Now().UTC()
		}
		for i := range d.Proxies {
			if d.Proxies[i].ID == p.ID {
				d.Proxies[i] = cloneProxy(p)
				return nil
			}
		}
		d.Proxies = append(d.Proxies, cloneProxy(p))
		return nil
	})
}

// DeleteProxy 刪除代理節點；被任何 App 引用時拒絕。
func (s *Store) DeleteProxy(id string) error {
	return s.mutate(func(d *DataFile) error {
		idx := -1
		for i := range d.Proxies {
			if d.Proxies[i].ID == id {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("%w: proxy %q", ErrNotFound, id)
		}
		for _, a := range d.Apps {
			if a.ProxyID == id {
				return fmt.Errorf("%w: proxy %q referenced by app %q", ErrProxyInUse, id, a.ID)
			}
		}
		d.Proxies = append(d.Proxies[:idx:idx], d.Proxies[idx+1:]...)
		return nil
	})
}

// validateApp 正規化字串欄位（去除前後空白）並檢查不變量；Mode 為空時補為 L1。
func validateApp(a *AppProfile) error {
	a.ID = strings.TrimSpace(a.ID)
	a.Name = strings.TrimSpace(a.Name)
	a.ExePath = strings.TrimSpace(a.ExePath)
	a.ProxyID = strings.TrimSpace(a.ProxyID)
	if a.ID == "" {
		return errors.New("profile: app ID is required")
	}
	if a.Name == "" {
		return errors.New("profile: app name is required")
	}
	if a.ExePath == "" {
		return errors.New("profile: app exe path is required")
	}
	if a.Mode == "" {
		a.Mode = ModeL1
	}
	if a.Mode != ModeL1 && a.Mode != ModeL3 && a.Mode != ModeAuto && a.Mode != ModeSystem {
		return fmt.Errorf("profile: unsupported app mode %q", a.Mode)
	}
	return nil
}

// validateHistory 正規化字串欄位並檢查不變量。
func validateHistory(e *ProbeHistoryEntry) error {
	e.ID = strings.TrimSpace(e.ID)
	e.AppID = strings.TrimSpace(e.AppID)
	e.Verdict = strings.TrimSpace(e.Verdict)
	if e.ID == "" {
		return errors.New("profile: history ID is required")
	}
	if e.Verdict == "" {
		return errors.New("profile: history verdict is required")
	}
	return nil
}

// UpsertApp 新增或更新 App。
func (s *Store) UpsertApp(a AppProfile) error {
	if err := validateApp(&a); err != nil {
		return err
	}
	return s.mutate(func(d *DataFile) error {
		if a.ProxyID != "" {
			found := false
			for _, p := range d.Proxies {
				if p.ID == a.ProxyID {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("profile: app %q references unknown proxy %q", a.ID, a.ProxyID)
			}
		}
		if a.UpdatedAt.IsZero() {
			a.UpdatedAt = time.Now().UTC()
		}
		for i := range d.Apps {
			if d.Apps[i].ID == a.ID {
				d.Apps[i] = cloneApp(a)
				return nil
			}
		}
		d.Apps = append(d.Apps, cloneApp(a))
		return nil
	})
}

// DeleteApp 刪除 App。
func (s *Store) DeleteApp(id string) error {
	return s.mutate(func(d *DataFile) error {
		for i := range d.Apps {
			if d.Apps[i].ID == id {
				d.Apps = append(d.Apps[:i:i], d.Apps[i+1:]...)
				return nil
			}
		}
		return fmt.Errorf("%w: app %q", ErrNotFound, id)
	})
}

// AppendHistory 追加一筆探測紀錄，僅保留最新 MaxHistoryEntries 筆。
func (s *Store) AppendHistory(e ProbeHistoryEntry) error {
	if err := validateHistory(&e); err != nil {
		return err
	}
	return s.mutate(func(d *DataFile) error {
		if e.Timestamp.IsZero() {
			e.Timestamp = time.Now().UTC()
		}
		// 前置插入：d.History 已維持新→舊，前置可讓同時間戳記下「最後追加者排最前」。
		// 不可整段反轉，否則先前已排好的同時間戳前綴會被再次翻轉。
		d.History = append([]ProbeHistoryEntry{cloneHistory(e)}, d.History...)
		sort.SliceStable(d.History, func(i, j int) bool {
			return d.History[i].Timestamp.After(d.History[j].Timestamp)
		})
		if len(d.History) > MaxHistoryEntries {
			d.History = d.History[:MaxHistoryEntries]
		}
		return nil
	})
}

// ListProxies 回傳依 ID 升冪排序的深拷貝清單。
func (s *Store) ListProxies() []ProxyProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ProxyProfile, 0, len(s.data.Proxies))
	for _, p := range s.data.Proxies {
		out = append(out, cloneProxy(p))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetProxy 回傳指定代理節點的深拷貝。
func (s *Store) GetProxy(id string) (ProxyProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.data.Proxies {
		if p.ID == id {
			return cloneProxy(p), true
		}
	}
	return ProxyProfile{}, false
}

// ListApps 回傳依 ID 升冪排序的深拷貝清單。
func (s *Store) ListApps() []AppProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AppProfile, 0, len(s.data.Apps))
	for _, a := range s.data.Apps {
		out = append(out, cloneApp(a))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// GetApp 回傳指定 App 的深拷貝。
func (s *Store) GetApp(id string) (AppProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.data.Apps {
		if a.ID == id {
			return cloneApp(a), true
		}
	}
	return AppProfile{}, false
}

// ListHistory 回傳最新在前的深拷貝清單；appID 非空時僅回傳該 App 的紀錄。
func (s *Store) ListHistory(appID string) []ProbeHistoryEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ProbeHistoryEntry, 0, len(s.data.History))
	for _, h := range s.data.History {
		if appID != "" && h.AppID != appID {
			continue
		}
		out = append(out, cloneHistory(h))
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Timestamp.After(out[j].Timestamp)
	})
	return out
}

// ClearHistory 清空探測歷史並回傳刪除筆數。
// appID（去除前後空白後）為空時清空全部歷史；非空時僅移除 AppID 相符的紀錄。
// 無任何可刪除項目時回傳 (0, nil) 且不重寫磁碟。
//
// 不變量：清空後 d.History 必為非 nil 空 slice（序列化為 [] 而非 null）；
// 僅移除 AppID 相符的條目，其他軟體與自訂命令（AppID == ""）的紀錄與原排序皆保留；
// 絕不動 Apps / Proxies / L3 與 AppProfile 的 LastVerdict / LastMechanism。
func (s *Store) ClearHistory(appID string) (int, error) {
	id := strings.TrimSpace(appID)

	// 先在讀鎖下確認是否真的有可刪除項目：沒有就完全跳過寫盤，避免無謂覆寫磁碟。
	s.mu.RLock()
	matched := 0
	for _, h := range s.data.History {
		if id == "" || h.AppID == id {
			matched++
		}
	}
	s.mu.RUnlock()
	if matched == 0 {
		return 0, nil
	}

	removed := 0
	if err := s.mutate(func(d *DataFile) error {
		if id == "" {
			removed = len(d.History)
			d.History = []ProbeHistoryEntry{}
			return nil
		}
		kept := make([]ProbeHistoryEntry, 0, len(d.History))
		for _, h := range d.History {
			if h.AppID == id {
				removed++
				continue
			}
			kept = append(kept, h)
		}
		d.History = kept
		return nil
	}); err != nil {
		return 0, err
	}
	return removed, nil
}

// GetL3Settings 回傳 L3 設定的深拷貝。
func (s *Store) GetL3Settings() L3Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneL3Settings(s.data.L3)
}

// SaveL3Settings 驗證後原子寫盤儲存 L3 設定。
func (s *Store) SaveL3Settings(cfg L3Settings) error {
	if err := validateL3Settings(&cfg); err != nil {
		return err
	}
	return s.mutate(func(d *DataFile) error {
		d.L3 = cloneL3Settings(cfg)
		return nil
	})
}
