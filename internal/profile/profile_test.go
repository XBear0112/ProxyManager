package profile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTempStore(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "profiles.json")
	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return s, path
}

func boolPtr(v bool) *bool { return &v }

func TestNewStore_EmptyDirAndReload(t *testing.T) {
	s, path := newTempStore(t)
	if got := s.ListProxies(); len(got) != 0 || got == nil {
		t.Fatalf("expected empty non-nil proxies, got %#v", got)
	}
	if got := s.ListApps(); len(got) != 0 || got == nil {
		t.Fatalf("expected empty non-nil apps, got %#v", got)
	}
	if got := s.ListHistory(""); len(got) != 0 || got == nil {
		t.Fatalf("expected empty non-nil history, got %#v", got)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no file created eagerly, stat err = %v", err)
	}

	udp := true
	if err := s.UpsertProxy(ProxyProfile{ID: "p1", Name: "Local", Protocol: ProtocolSOCKS5, Host: "127.0.0.1", Port: 1080, Username: "u", Password: "p", UDPSupported: &udp}); err != nil {
		t.Fatalf("UpsertProxy: %v", err)
	}
	if err := s.UpsertApp(AppProfile{ID: "a1", Name: "App", ExePath: `C:\app.exe`, ProxyID: "p1", Args: []string{"-x"}, ExtraEnv: map[string]string{"K": "V"}}); err != nil {
		t.Fatalf("UpsertApp: %v", err)
	}
	if err := s.AppendHistory(ProbeHistoryEntry{ID: "h1", AppID: "a1", Verdict: "bypass", Command: []string{"app.exe"}}); err != nil {
		t.Fatalf("AppendHistory: %v", err)
	}

	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	p, ok := reloaded.GetProxy("p1")
	if !ok || p.Name != "Local" || p.Password != "p" || p.UDPSupported == nil || !*p.UDPSupported {
		t.Fatalf("proxy not restored: %+v ok=%v", p, ok)
	}
	a, ok := reloaded.GetApp("a1")
	if !ok || a.Mode != ModeL1 || len(a.Args) != 1 || a.ExtraEnv["K"] != "V" {
		t.Fatalf("app not restored: %+v ok=%v", a, ok)
	}
	if h := reloaded.ListHistory(""); len(h) != 1 || h[0].ID != "h1" {
		t.Fatalf("history not restored: %+v", h)
	}
}

func TestNewStore_RejectsCorruptAndUnsupportedSchema(t *testing.T) {
	dir := t.TempDir()

	corrupt := filepath.Join(dir, "corrupt.json")
	const corruptBody = "{\"schema_version\": 1, \"proxies\": ["
	if err := os.WriteFile(corrupt, []byte(corruptBody), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := NewStore(corrupt); err == nil {
		t.Fatalf("expected parse error")
	}
	got, _ := os.ReadFile(corrupt)
	if string(got) != corruptBody {
		t.Fatalf("corrupt file was modified: %q", string(got))
	}

	future := filepath.Join(dir, "future.json")
	const futureBody = "{\"schema_version\": 999}"
	if err := os.WriteFile(future, []byte(futureBody), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	_, err := NewStore(future)
	if err == nil || !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("expected ErrUnsupportedSchema, got %v", err)
	}
	got, _ = os.ReadFile(future)
	if string(got) != futureBody {
		t.Fatalf("future file was modified: %q", string(got))
	}

	if _, err := NewStore("   "); err == nil {
		t.Fatalf("expected error for blank path")
	}
}

func TestProxyCRUDAndValidation(t *testing.T) {
	s, _ := newTempStore(t)

	if err := s.UpsertProxy(ProxyProfile{ID: "", Name: "n", Protocol: ProtocolHTTP, Host: "h", Port: 1}); err == nil {
		t.Fatalf("expected ID error")
	}
	if err := s.UpsertProxy(ProxyProfile{ID: "p", Name: " ", Protocol: ProtocolHTTP, Host: "h", Port: 1}); err == nil {
		t.Fatalf("expected name error")
	}
	if err := s.UpsertProxy(ProxyProfile{ID: "p", Name: "n", Protocol: ProtocolHTTP, Host: " ", Port: 1}); err == nil {
		t.Fatalf("expected host error")
	}
	if err := s.UpsertProxy(ProxyProfile{ID: "p", Name: "n", Protocol: "ftp", Host: "h", Port: 1}); err == nil {
		t.Fatalf("expected protocol error")
	}
	for _, port := range []int{0, 65536, -1} {
		if err := s.UpsertProxy(ProxyProfile{ID: "p", Name: "n", Protocol: ProtocolHTTP, Host: "h", Port: port}); err == nil {
			t.Fatalf("expected port error for %d", port)
		}
	}
	if len(s.ListProxies()) != 0 {
		t.Fatalf("failed validations must not pollute state")
	}

	if err := s.UpsertProxy(ProxyProfile{ID: "b", Name: "B", Protocol: ProtocolHTTP, Host: "127.0.0.1", Port: 7897}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := s.UpsertProxy(ProxyProfile{ID: "a", Name: "A", Protocol: ProtocolSOCKS5, Host: "::1", Port: 1080}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := s.UpsertProxy(ProxyProfile{ID: "b", Name: "B2", Protocol: ProtocolHTTP, Host: "127.0.0.1", Port: 7898}); err != nil {
		t.Fatalf("update: %v", err)
	}
	list := s.ListProxies()
	if len(list) != 2 || list[0].ID != "a" || list[1].ID != "b" || list[1].Name != "B2" {
		t.Fatalf("unexpected list %+v", list)
	}
	if list[1].UpdatedAt.IsZero() {
		t.Fatalf("UpdatedAt must be auto-filled")
	}
	if _, ok := s.GetProxy("missing"); ok {
		t.Fatalf("expected missing proxy")
	}
	if err := s.DeleteProxy("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := s.DeleteProxy("a"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(s.ListProxies()) != 1 {
		t.Fatalf("delete failed")
	}
}

func TestUpsert_NormalizesWhitespace(t *testing.T) {
	s, path := newTempStore(t)
	if err := s.UpsertProxy(ProxyProfile{
		ID: " p1 ", Name: " Local ", Protocol: ProtocolHTTP, Host: " 127.0.0.1 ", Port: 7897,
	}); err != nil {
		t.Fatalf("UpsertProxy: %v", err)
	}
	p, ok := s.GetProxy("p1")
	if !ok {
		t.Fatalf("trimmed proxy id is not addressable")
	}
	if p.Name != "Local" || p.Host != "127.0.0.1" {
		t.Fatalf("fields not trimmed: %+v", p)
	}
	if strings.ContainsAny(p.URL(), " \t") {
		t.Fatalf("URL() still contains whitespace: %q", p.URL())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if strings.Contains(string(raw), " 127.0.0.1 ") {
		t.Fatalf("untrimmed host reached disk: %s", raw)
	}

	if err := s.UpsertApp(AppProfile{ID: " a1 ", Name: " App ", ExePath: " C:\\app.exe ", ProxyID: " p1 "}); err != nil {
		t.Fatalf("UpsertApp: %v", err)
	}
	a, ok := s.GetApp("a1")
	if !ok || a.Name != "App" || a.ExePath != `C:\app.exe` || a.ProxyID != "p1" {
		t.Fatalf("app fields not trimmed: %+v ok=%v", a, ok)
	}

	if err := s.AppendHistory(ProbeHistoryEntry{ID: " h1 ", AppID: " a1 ", Verdict: " bypass "}); err != nil {
		t.Fatalf("AppendHistory: %v", err)
	}
	h := s.ListHistory("a1")
	if len(h) != 1 || h[0].ID != "h1" || h[0].Verdict != "bypass" {
		t.Fatalf("history fields not trimmed: %+v", h)
	}
}

func TestNewStore_RejectsInvalidLoadedData(t *testing.T) {
	dir := t.TempDir()

	cases := []struct {
		name string
		body string
	}{
		{"bad port", `{"schema_version":1,"proxies":[{"id":"p1","name":"P","protocol":"http","host":"127.0.0.1","port":99999}],"apps":[],"history":[]}`},
		{"bad protocol", `{"schema_version":1,"proxies":[{"id":"p1","name":"P","protocol":"ftp","host":"127.0.0.1","port":7897}],"apps":[],"history":[]}`},
		{"dangling proxy id", `{"schema_version":1,"proxies":[],"apps":[{"id":"a1","name":"A","exe_path":"C:/app.exe","mode":"L1","proxy_id":"ghost"}],"history":[]}`},
		{"bad app mode", `{"schema_version":1,"proxies":[],"apps":[{"id":"a1","name":"A","exe_path":"C:/app.exe","mode":"L9"}],"history":[]}`},
		{"blank history verdict", `{"schema_version":1,"proxies":[],"apps":[],"history":[{"id":"h1","verdict":"  "}]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".json")
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatalf("write: %v", err)
			}
			if _, err := NewStore(path); err == nil {
				t.Fatalf("expected NewStore to reject %s", tc.name)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read back: %v", err)
			}
			if string(got) != tc.body {
				t.Fatalf("rejected file was modified: %q", string(got))
			}
		})
	}
}

func TestProxyURL(t *testing.T) {
	cases := []struct {
		name string
		p    ProxyProfile
		want string
	}{
		{"http", ProxyProfile{Protocol: ProtocolHTTP, Host: "127.0.0.1", Port: 7897}, "http://127.0.0.1:7897"},
		{"socks5 with creds", ProxyProfile{Protocol: ProtocolSOCKS5, Host: "127.0.0.1", Port: 7897, Username: "user", Password: "pass"}, "socks5://user:pass@127.0.0.1:7897"},
		{"username only", ProxyProfile{Protocol: ProtocolSOCKS5, Host: "127.0.0.1", Port: 1080, Username: "user"}, "socks5://user@127.0.0.1:1080"},
		{"ipv6", ProxyProfile{Protocol: ProtocolSOCKS5, Host: "::1", Port: 1080}, "socks5://[::1]:1080"},
		{"special chars", ProxyProfile{Protocol: ProtocolHTTP, Host: "example.com", Port: 8080, Username: "u@r", Password: "p:ss/w rd"}, "http://u%40r:p%3Ass%2Fw%20rd@example.com:8080"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.p.URL(); got != tc.want {
				t.Fatalf("URL() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAppCRUDAndValidation(t *testing.T) {
	s, _ := newTempStore(t)

	if err := s.UpsertApp(AppProfile{ID: "", Name: "n", ExePath: "e"}); err == nil {
		t.Fatalf("expected ID error")
	}
	if err := s.UpsertApp(AppProfile{ID: "a", Name: "", ExePath: "e"}); err == nil {
		t.Fatalf("expected name error")
	}
	if err := s.UpsertApp(AppProfile{ID: "a", Name: "n", ExePath: "  "}); err == nil {
		t.Fatalf("expected exe path error")
	}
	if err := s.UpsertApp(AppProfile{ID: "a", Name: "n", ExePath: "e", Mode: "L9"}); err == nil {
		t.Fatalf("expected mode error")
	}
	if err := s.UpsertApp(AppProfile{ID: "a", Name: "n", ExePath: "e", Mode: ModeL3}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := s.UpsertApp(AppProfile{ID: "b", Name: "n", ExePath: "e"}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	b, _ := s.GetApp("b")
	if b.Mode != ModeL1 {
		t.Fatalf("empty mode must normalize to L1, got %q", b.Mode)
	}
	if err := s.DeleteApp("missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := s.DeleteApp("b"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if len(s.ListApps()) != 1 {
		t.Fatalf("unexpected apps %+v", s.ListApps())
	}
}

func TestReferentialIntegrity(t *testing.T) {
	s, _ := newTempStore(t)

	if err := s.UpsertApp(AppProfile{ID: "a1", Name: "A", ExePath: "e", ProxyID: "ghost"}); err == nil {
		t.Fatalf("expected unknown proxy reference error")
	}
	if len(s.ListApps()) != 0 {
		t.Fatalf("rejected app must not be stored")
	}

	if err := s.UpsertProxy(ProxyProfile{ID: "p1", Name: "P", Protocol: ProtocolHTTP, Host: "127.0.0.1", Port: 7897}); err != nil {
		t.Fatalf("upsert proxy: %v", err)
	}
	if err := s.UpsertApp(AppProfile{ID: "a1", Name: "A", ExePath: "e", ProxyID: "p1"}); err != nil {
		t.Fatalf("upsert app: %v", err)
	}
	if err := s.DeleteProxy("p1"); !errors.Is(err, ErrProxyInUse) {
		t.Fatalf("expected ErrProxyInUse, got %v", err)
	}
	if _, ok := s.GetProxy("p1"); !ok {
		t.Fatalf("proxy must survive rejected delete")
	}
	if err := s.DeleteApp("a1"); err != nil {
		t.Fatalf("delete app: %v", err)
	}
	if err := s.DeleteProxy("p1"); err != nil {
		t.Fatalf("delete proxy: %v", err)
	}
}

func TestHistoryAppendFilterOrderAndTruncation(t *testing.T) {
	s, _ := newTempStore(t)

	if err := s.AppendHistory(ProbeHistoryEntry{ID: "", Verdict: "v"}); err == nil {
		t.Fatalf("expected ID error")
	}
	if err := s.AppendHistory(ProbeHistoryEntry{ID: "h", Verdict: " "}); err == nil {
		t.Fatalf("expected verdict error")
	}

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < MaxHistoryEntries+20; i++ {
		appID := "a1"
		if i%2 == 1 {
			appID = "a2"
		}
		err := s.AppendHistory(ProbeHistoryEntry{
			ID:        "h" + string(rune('a'+i%26)) + string(rune('0'+i%10)),
			AppID:     appID,
			Verdict:   "bypass",
			Command:   []string{"app.exe"},
			Timestamp: base.Add(time.Duration(i) * time.Minute),
		})
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}

	all := s.ListHistory("")
	if len(all) != MaxHistoryEntries {
		t.Fatalf("len = %d, want %d", len(all), MaxHistoryEntries)
	}
	newest := base.Add(time.Duration(MaxHistoryEntries+19) * time.Minute)
	if !all[0].Timestamp.Equal(newest) {
		t.Fatalf("newest first violated: got %s want %s", all[0].Timestamp, newest)
	}
	for i := 1; i < len(all); i++ {
		if all[i].Timestamp.After(all[i-1].Timestamp) {
			t.Fatalf("history not sorted newest-first at %d", i)
		}
	}
	only := s.ListHistory("a1")
	if len(only) == 0 {
		t.Fatalf("expected filtered entries")
	}
	for _, h := range only {
		if h.AppID != "a1" {
			t.Fatalf("filter leaked entry %+v", h)
		}
	}

	auto, _ := newTempStore(t)
	if err := auto.AppendHistory(ProbeHistoryEntry{ID: "z", Verdict: "ok"}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if h := auto.ListHistory(""); len(h) != 1 || h[0].Timestamp.IsZero() {
		t.Fatalf("timestamp must be auto-filled: %+v", h)
	}
}

func TestClearHistory(t *testing.T) {
	t.Run("empty history is a no-op without writing", func(t *testing.T) {
		s, path := newTempStore(t)
		n, err := s.ClearHistory("")
		if n != 0 || err != nil {
			t.Fatalf("ClearHistory all on empty = (%d, %v), want (0, nil)", n, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("no-op clear must not create the data file, stat err = %v", err)
		}
		if got := s.ListHistory(""); got == nil || len(got) != 0 {
			t.Fatalf("history must stay empty non-nil: %#v", got)
		}
	})

	t.Run("by app id keeps other apps and custom commands", func(t *testing.T) {
		s, _ := newTempStore(t)
		base := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
		seed := []ProbeHistoryEntry{
			{ID: "h1", AppID: "a1", Verdict: "v"},
			{ID: "h2", AppID: "a2", Verdict: "v"},
			{ID: "h3", AppID: "", Verdict: "v"},
			{ID: "h4", AppID: "a1", Verdict: "v"},
		}
		for i, e := range seed {
			e.Timestamp = base.Add(time.Duration(i) * time.Minute)
			if err := s.AppendHistory(e); err != nil {
				t.Fatalf("append %s: %v", e.ID, err)
			}
		}

		n, err := s.ClearHistory("  a1  ")
		if err != nil {
			t.Fatalf("ClearHistory: %v", err)
		}
		if n != 2 {
			t.Fatalf("removed = %d, want 2", n)
		}

		got := s.ListHistory("")
		if len(got) != 2 {
			t.Fatalf("remaining = %+v, want 2 entries", got)
		}
		if got[0].ID != "h3" || got[1].ID != "h2" {
			t.Fatalf("order/keep violated: %+v", got)
		}
		for _, h := range got {
			if h.AppID == "a1" {
				t.Fatalf("a1 entry survived: %+v", h)
			}
		}
		if left := s.ListHistory("a1"); len(left) != 0 {
			t.Fatalf("filtered list must be empty: %+v", left)
		}
	})

	t.Run("unknown app id is a no-op", func(t *testing.T) {
		s, path := newTempStore(t)
		if err := s.AppendHistory(ProbeHistoryEntry{ID: "h1", AppID: "a1", Verdict: "v"}); err != nil {
			t.Fatalf("append: %v", err)
		}
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		n, err := s.ClearHistory("ghost")
		if n != 0 || err != nil {
			t.Fatalf("ClearHistory(ghost) = (%d, %v), want (0, nil)", n, err)
		}
		after, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read back: %v", err)
		}
		if string(before) != string(after) {
			t.Fatalf("no-op clear rewrote disk: %q -> %q", before, after)
		}
		if len(s.ListHistory("")) != 1 {
			t.Fatalf("history must be untouched: %+v", s.ListHistory(""))
		}
	})

	t.Run("clear all keeps apps proxies and l3", func(t *testing.T) {
		s, path := newTempStore(t)
		if err := s.UpsertProxy(ProxyProfile{ID: "p1", Name: "P", Protocol: ProtocolSOCKS5, Host: "127.0.0.1", Port: 1080}); err != nil {
			t.Fatalf("UpsertProxy: %v", err)
		}
		if err := s.UpsertApp(AppProfile{
			ID: "a1", Name: "A", ExePath: `C:\app.exe`, ProxyID: "p1",
			LastVerdict: "DIRECT_BYPASS", LastMechanism: "bypass",
		}); err != nil {
			t.Fatalf("UpsertApp: %v", err)
		}
		if err := s.SaveL3Settings(L3Settings{ProxiFyrePath: `C:\pf\ProxiFyre.exe`, LogLevel: "Info"}); err != nil {
			t.Fatalf("SaveL3Settings: %v", err)
		}
		for _, id := range []string{"h1", "h2", "h3"} {
			if err := s.AppendHistory(ProbeHistoryEntry{ID: id, AppID: "a1", Verdict: "v"}); err != nil {
				t.Fatalf("append %s: %v", id, err)
			}
		}

		n, err := s.ClearHistory("")
		if err != nil {
			t.Fatalf("ClearHistory: %v", err)
		}
		if n != 3 {
			t.Fatalf("removed = %d, want 3", n)
		}
		if got := s.ListHistory(""); got == nil || len(got) != 0 {
			t.Fatalf("history must be empty non-nil: %#v", got)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !strings.Contains(string(raw), "\"history\": []") {
			t.Fatalf("history must serialise as []: %s", raw)
		}

		reloaded, err := NewStore(path)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		if got := reloaded.ListHistory(""); got == nil || len(got) != 0 {
			t.Fatalf("reloaded history must be empty non-nil: %#v", got)
		}
		if len(reloaded.ListProxies()) != 1 {
			t.Fatalf("proxies lost: %+v", reloaded.ListProxies())
		}
		a, ok := reloaded.GetApp("a1")
		if !ok || a.LastVerdict != "DIRECT_BYPASS" || a.LastMechanism != "bypass" {
			t.Fatalf("app verdict/mechanism lost: %+v ok=%v", a, ok)
		}
		l3 := reloaded.GetL3Settings()
		if l3.ProxiFyrePath != `C:\pf\ProxiFyre.exe` || l3.LogLevel != "Info" {
			t.Fatalf("l3 settings lost: %+v", l3)
		}
	})
}

func TestDefensiveCopies(t *testing.T) {
	s, _ := newTempStore(t)

	if err := s.UpsertProxy(ProxyProfile{ID: "p1", Name: "P", Protocol: ProtocolSOCKS5, Host: "127.0.0.1", Port: 1080, UDPSupported: boolPtr(true)}); err != nil {
		t.Fatalf("upsert proxy: %v", err)
	}
	if err := s.UpsertApp(AppProfile{
		ID: "a1", Name: "A", ExePath: "e", ProxyID: "p1",
		Args: []string{"-a"}, ExtraEnv: map[string]string{"K": "V"}, L3DirWhitelist: []string{"C:/x"},
	}); err != nil {
		t.Fatalf("upsert app: %v", err)
	}
	if err := s.AppendHistory(ProbeHistoryEntry{ID: "h1", AppID: "a1", Verdict: "v", Command: []string{"c"}, BypassPIDs: []uint32{1, 2}}); err != nil {
		t.Fatalf("append: %v", err)
	}

	p, _ := s.GetProxy("p1")
	*p.UDPSupported = false
	p.Name = "mutated"
	if again, _ := s.GetProxy("p1"); *again.UDPSupported != true || again.Name != "P" {
		t.Fatalf("GetProxy leaked internal state: %+v", again)
	}

	apps := s.ListApps()
	apps[0].Args[0] = "hacked"
	apps[0].ExtraEnv["K"] = "hacked"
	apps[0].L3DirWhitelist[0] = "hacked"
	apps[0].Name = "hacked"
	fresh := s.ListApps()
	if fresh[0].Args[0] != "-a" || fresh[0].ExtraEnv["K"] != "V" || fresh[0].L3DirWhitelist[0] != "C:/x" || fresh[0].Name != "A" {
		t.Fatalf("ListApps leaked internal state: %+v", fresh[0])
	}

	hist := s.ListHistory("")
	hist[0].Command[0] = "hacked"
	hist[0].BypassPIDs[0] = 99
	freshHist := s.ListHistory("")
	if freshHist[0].Command[0] != "c" || freshHist[0].BypassPIDs[0] != 1 {
		t.Fatalf("ListHistory leaked internal state: %+v", freshHist[0])
	}

	proxies := s.ListProxies()
	*proxies[0].UDPSupported = false
	if again := s.ListProxies(); *again[0].UDPSupported != true {
		t.Fatalf("ListProxies leaked internal state")
	}
}

func TestAtomicWriteHygieneAndConcurrency(t *testing.T) {
	s, path := newTempStore(t)
	dir := filepath.Dir(path)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			id := "p" + string(rune('a'+n))
			for j := 0; j < 15; j++ {
				if err := s.UpsertProxy(ProxyProfile{ID: id, Name: "N", Protocol: ProtocolHTTP, Host: "127.0.0.1", Port: 7000 + n}); err != nil {
					t.Errorf("upsert: %v", err)
					return
				}
				_ = s.ListProxies()
				_ = s.ListApps()
				_ = s.ListHistory("")
			}
		}(i)
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 15; j++ {
				if err := s.AppendHistory(ProbeHistoryEntry{ID: "h", AppID: "a", Verdict: "v"}); err != nil {
					t.Errorf("append: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()

	if got := len(s.ListProxies()); got != 8 {
		t.Fatalf("proxies = %d, want 8", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".profiles-") && strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}
	if _, err := NewStore(path); err != nil {
		t.Fatalf("reload after concurrent writes: %v", err)
	}
}

func TestDefaultDataPath(t *testing.T) {
	p, err := DefaultDataPath()
	if err != nil {
		t.Fatalf("DefaultDataPath: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(p), "ProxyManager/profiles.json") {
		t.Fatalf("unexpected path %q", p)
	}
	// 不得假設使用者家目錄為空：只驗證「呼叫前不存在 → 呼叫後仍不存在」。
	_, statErr := os.Stat(p)
	existedBefore := statErr == nil
	_, err2 := DefaultDataPath()
	if err2 != nil {
		t.Fatalf("DefaultDataPath (2nd): %v", err2)
	}
	_, afterErr := os.Stat(p)
	if existedBefore {
		if afterErr != nil {
			t.Fatalf("DefaultDataPath must not remove existing file: %v", afterErr)
		}
		return
	}
	if afterErr == nil {
		t.Fatalf("DefaultDataPath must not create files")
	}
}

func TestAppendHistory_SameTimestampOrder(t *testing.T) {
	s, _ := newTempStore(t)
	ts := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	for _, id := range []string{"A", "B", "C", "D"} {
		if err := s.AppendHistory(ProbeHistoryEntry{ID: id, Verdict: "v", Timestamp: ts}); err != nil {
			t.Fatalf("append %s: %v", id, err)
		}
	}
	got := s.ListHistory("")
	want := []string{"D", "C", "B", "A"}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].ID != want[i] {
			t.Fatalf("order[%d] = %s, want %s (full=%v)", i, got[i].ID, want[i], ids(got))
		}
	}

	// 混合新舊時間戳：較新者仍必須排前，同時間戳維持最後追加在前。
	if err := s.AppendHistory(ProbeHistoryEntry{ID: "OLD", Verdict: "v", Timestamp: ts.Add(-time.Hour)}); err != nil {
		t.Fatalf("append OLD: %v", err)
	}
	if err := s.AppendHistory(ProbeHistoryEntry{ID: "NEW", Verdict: "v", Timestamp: ts.Add(time.Hour)}); err != nil {
		t.Fatalf("append NEW: %v", err)
	}
	got = s.ListHistory("")
	want = []string{"NEW", "D", "C", "B", "A", "OLD"}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].ID != want[i] {
			t.Fatalf("order[%d] = %s, want %s (full=%v)", i, got[i].ID, want[i], ids(got))
		}
	}
}

func TestModeSystemAppPersistsWithoutProxy(t *testing.T) {
	s, path := newTempStore(t)

	if err := s.UpsertApp(AppProfile{ID: "sys1", Name: "Native", ExePath: `C:\app.exe`, Mode: ModeSystem}); err != nil {
		t.Fatalf("UpsertApp(SYSTEM): %v", err)
	}
	got, ok := s.GetApp("sys1")
	if !ok || got.Mode != ModeSystem || got.ProxyID != "" {
		t.Fatalf("SYSTEM app not stored as expected: %+v ok=%v", got, ok)
	}

	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	a, ok := reloaded.GetApp("sys1")
	if !ok || a.Mode != ModeSystem || a.ProxyID != "" {
		t.Fatalf("SYSTEM app not restored: %+v ok=%v", a, ok)
	}
}

func ids(entries []ProbeHistoryEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.ID)
	}
	return out
}

func TestWriteFailure_NoStatePollution(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profiles.json")
	seed := `{"schema_version":1,"proxies":[{"id":"p1","name":"P","protocol":"http","host":"127.0.0.1","port":7897,"updated_at":"2026-01-01T00:00:00Z"}],"apps":[],"history":[]}`
	if err := os.WriteFile(path, []byte(seed), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if len(s.ListProxies()) != 1 {
		t.Fatalf("seed state not loaded")
	}

	// 讓寫盤確定性失敗：把目標路徑換成目錄，Rename 必然失敗。
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	if err := s.UpsertProxy(ProxyProfile{ID: "p2", Name: "New", Protocol: ProtocolHTTP, Host: "127.0.0.1", Port: 8080}); err == nil {
		t.Fatalf("expected write failure")
	}
	if err := s.UpsertApp(AppProfile{ID: "a1", Name: "A", ExePath: "e"}); err == nil {
		t.Fatalf("expected write failure")
	}
	if err := s.AppendHistory(ProbeHistoryEntry{ID: "h1", Verdict: "v"}); err == nil {
		t.Fatalf("expected write failure")
	}
	if err := s.DeleteProxy("p1"); err == nil {
		t.Fatalf("expected write failure")
	}

	// 記憶體狀態必須與失敗前完全一致。
	list := s.ListProxies()
	if len(list) != 1 || list[0].ID != "p1" || list[0].Name != "P" {
		t.Fatalf("state polluted after failed write: %+v", list)
	}
	if _, ok := s.GetProxy("p2"); ok {
		t.Fatalf("failed upsert leaked into memory")
	}
	if len(s.ListApps()) != 0 || len(s.ListHistory("")) != 0 {
		t.Fatalf("failed writes leaked into memory")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".profiles-") && strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file after failed write: %s", e.Name())
		}
	}
}

func TestL3SettingsDefaultsAndBackwardCompat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "profiles.json")
	body := "{\"schema_version\":1,\"proxies\":[],\"apps\":[],\"history\":[]}"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	s, err := NewStore(path)
	if err != nil {
		t.Fatalf("v1 file without l3 must load: %v", err)
	}
	got := s.GetL3Settings()
	if got.Backend != L3BackendProxiFyre || got.LogLevel != DefaultL3LogLevel {
		t.Fatalf("unexpected defaults: %+v", got)
	}
	if got.BypassLAN != nil || !got.EffectiveBypassLAN() {
		t.Fatalf("BypassLAN must default to effective true: %+v", got)
	}
}

func TestSaveL3SettingsValidationAndPersistence(t *testing.T) {
	s, path := newTempStore(t)

	if err := s.SaveL3Settings(L3Settings{Backend: "sing-box"}); err == nil {
		t.Fatalf("expected unsupported backend error")
	}
	if err := s.SaveL3Settings(L3Settings{LogLevel: "Verbose"}); err == nil {
		t.Fatalf("expected unsupported log level error")
	}
	if got := s.GetL3Settings(); got.Backend != L3BackendProxiFyre || got.LogLevel != DefaultL3LogLevel {
		t.Fatalf("rejected save polluted state: %+v", got)
	}

	if err := s.SaveL3Settings(L3Settings{
		Backend:       "  proxifyre  ",
		ProxiFyrePath: "  C:/pf/ProxiFyre.exe ",
		LogLevel:      " Debug ",
		BypassLAN:     boolPtr(false),
	}); err != nil {
		t.Fatalf("SaveL3Settings: %v", err)
	}
	got := s.GetL3Settings()
	if got.Backend != L3BackendProxiFyre || got.LogLevel != "Debug" || got.ProxiFyrePath != "C:/pf/ProxiFyre.exe" {
		t.Fatalf("not normalized: %+v", got)
	}
	if got.EffectiveBypassLAN() {
		t.Fatalf("BypassLAN must be false")
	}
	*got.BypassLAN = true
	if again := s.GetL3Settings(); again.EffectiveBypassLAN() {
		t.Fatalf("GetL3Settings leaked internal pointer")
	}

	reloaded, err := NewStore(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if r := reloaded.GetL3Settings(); r.LogLevel != "Debug" || r.ProxiFyrePath != "C:/pf/ProxiFyre.exe" || r.EffectiveBypassLAN() {
		t.Fatalf("not persisted: %+v", r)
	}
}

func TestNewStore_RejectsInvalidL3Settings(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"bad-backend":  "{\"schema_version\":1,\"proxies\":[],\"apps\":[],\"history\":[],\"l3\":{\"backend\":\"sing-box\"}}",
		"bad-loglevel": "{\"schema_version\":1,\"proxies\":[],\"apps\":[],\"history\":[],\"l3\":{\"log_level\":\"Verbose\"}}",
	}
	for name, body := range cases {
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		if _, err := NewStore(path); err == nil {
			t.Fatalf("expected NewStore to reject %s", name)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read back: %v", err)
		}
		if string(got) != body {
			t.Fatalf("rejected file was modified: %q", string(got))
		}
	}
}
