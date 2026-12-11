package profile

import (
	"path/filepath"
	"strings"
	"testing"
)

func presetByID(t *testing.T, id string) AppPreset {
	t.Helper()
	for _, p := range DefaultAppPresets() {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("preset %q not found", id)
	return AppPreset{}
}

func TestDefaultAppPresetsCoverAllCategories(t *testing.T) {
	got := DefaultAppPresets()
	if len(got) < 4 {
		t.Fatalf("expected at least 4 presets, got %d", len(got))
	}
	seen := map[string]bool{}
	for _, p := range got {
		if strings.TrimSpace(p.ID) == "" || strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.DefaultName) == "" {
			t.Fatalf("preset has blank identity fields: %+v", p)
		}
		if strings.TrimSpace(p.Description) == "" {
			t.Fatalf("preset %q must have a description", p.ID)
		}
		if seen[p.ID] {
			t.Fatalf("duplicate preset id %q", p.ID)
		}
		seen[p.ID] = true
	}
	for _, cat := range []string{"electron", "cli", "game", "system"} {
		found := false
		for _, p := range got {
			if p.Category == cat {
				found = true
			}
		}
		if !found {
			t.Fatalf("category %q missing", cat)
		}
	}

	e := presetByID(t, "electron-chromium")
	if e.Mode != ModeL1 || len(e.Args) != 1 || e.Args[0] != "--proxy-server={{PROXY_URL}}" {
		t.Fatalf("unexpected electron preset: %+v", e)
	}
	if e.NoProxy != "localhost,127.0.0.1,::1" {
		t.Fatalf("unexpected electron NoProxy %q", e.NoProxy)
	}

	c := presetByID(t, "cli-dev-tools")
	if c.Mode != ModeL1 || c.Args != nil || c.NoProxy != "localhost,127.0.0.1,::1,.local" {
		t.Fatalf("unexpected cli preset: %+v", c)
	}

	g := presetByID(t, "game-launcher")
	if g.Mode != ModeL3 || g.Args != nil {
		t.Fatalf("unexpected game preset: %+v", g)
	}
	if !strings.Contains(g.L3DirHint, "Steam") {
		t.Fatalf("unexpected L3DirHint %q", g.L3DirHint)
	}

	s := presetByID(t, "system-proxy-native")
	if s.Mode != ModeSystem || s.Args != nil {
		t.Fatalf("unexpected system preset: %+v", s)
	}
}

func TestDefaultAppPresetsProxyPlaceholderOnlyWhereExpected(t *testing.T) {
	for _, p := range DefaultAppPresets() {
		has := false
		for _, a := range p.Args {
			if strings.Contains(a, "{{PROXY_URL}}") {
				has = true
			}
		}
		if p.ID == "electron-chromium" && !has {
			t.Fatalf("electron preset must carry the {{PROXY_URL}} placeholder")
		}
		if p.ID != "electron-chromium" && has {
			t.Fatalf("preset %q must not carry a placeholder: %v", p.ID, p.Args)
		}
	}
}

func TestDefaultAppPresetsReturnFreshDeepCopy(t *testing.T) {
	first := DefaultAppPresets()
	if len(first) == 0 {
		t.Fatal("no presets")
	}
	// 破壞第一次回傳值（含 slice 與 map）。
	first[0].Args = append(first[0].Args, "--mutated")
	first[0].ExtraEnv = map[string]string{"MUTATED": "1"}
	first[0].Name = "MUTATED"

	second := DefaultAppPresets()
	if second[0].Name == "MUTATED" {
		t.Fatal("preset struct was shared between calls")
	}
	if len(second[0].Args) != 1 || second[0].Args[0] != "--proxy-server={{PROXY_URL}}" {
		t.Fatalf("Args were shared between calls: %v", second[0].Args)
	}
	if second[0].ExtraEnv != nil {
		t.Fatalf("ExtraEnv was shared between calls: %v", second[0].ExtraEnv)
	}
}

func TestDefaultAppPresetsPassStoreValidation(t *testing.T) {
	st, err := NewStore(filepath.Join(t.TempDir(), "profiles.json"))
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	for _, p := range DefaultAppPresets() {
		app := AppProfile{
			ID:      p.ID,
			Name:    p.DefaultName,
			ExePath: p.ExePlaceholder,
			Args:    p.Args,
			Mode:    p.Mode,
			NoProxy: p.NoProxy,
			ExtraEnv: p.ExtraEnv,
		}
		if err := st.UpsertApp(app); err != nil {
			t.Fatalf("preset %q rejected by UpsertApp: %v", p.ID, err)
		}
	}
	if got := len(st.ListApps()); got != len(DefaultAppPresets()) {
		t.Fatalf("stored %d apps, want %d", got, len(DefaultAppPresets()))
	}
}
