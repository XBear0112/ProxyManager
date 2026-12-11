package l3

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// 檔名常量。
const (
	ConfigFileName      = "app-config.json"
	BackupFileName      = "app-config.json.proxymanager.bak"
	BackupStateFileName = "app-config.json.proxymanager.state.json"
)

// BackupState 記錄備份建立時的原始狀態。
type BackupState struct {
	ExistedBefore bool      `json:"existed_before"`
	CreatedAt     time.Time `json:"created_at"`
}

// HasBackupState 回傳該目錄是否存在未還原的備份狀態檔。
func HasBackupState(dir string) bool {
	fi, err := os.Stat(filepath.Join(dir, BackupStateFileName))
	return err == nil && fi.Mode().IsRegular()
}

func writeFileAtomic(path string, content []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".l3-*.tmp")
	if err != nil {
		return fmt.Errorf("l3: create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("l3: write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("l3: sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("l3: close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("l3: replace %s: %w", path, err)
	}
	return nil
}

// WriteConfigAtomic 以 temp + rename 原子寫入 app-config.json。
func WriteConfigAtomic(dir string, content []byte) error {
	return writeFileAtomic(filepath.Join(dir, ConfigFileName), content)
}

// BeginBackup 建立一次性的原始設定備份。既有狀態檔存在時立即回傳
// ErrOrphanBackup，絕不覆寫既有備份。
func BeginBackup(dir string, now time.Time) (BackupState, error) {
	statePath := filepath.Join(dir, BackupStateFileName)
	if HasBackupState(dir) {
		return BackupState{}, fmt.Errorf("%w: %s", ErrOrphanBackup, statePath)
	}
	cfgPath := filepath.Join(dir, ConfigFileName)
	state := BackupState{ExistedBefore: false, CreatedAt: now.UTC()}

	bakPath := filepath.Join(dir, BackupFileName)
	bakCreated := false

	raw, err := os.ReadFile(cfgPath)
	switch {
	case err == nil:
		if err := writeFileAtomic(bakPath, raw); err != nil {
			return BackupState{}, err
		}
		bakCreated = true
		state.ExistedBefore = true
	case errors.Is(err, os.ErrNotExist):
	default:
		return BackupState{}, fmt.Errorf("l3: read %s: %w", cfgPath, err)
	}

	// 狀態檔寫入失敗時，剛建立的 .bak 會變成無人認領的孤立檔，必須順手清掉，
	// 否則目錄會留下沒有狀態檔卻有備份的髒狀態。
	cleanupBak := func() {
		if bakCreated {
			_ = os.Remove(bakPath)
		}
	}

	buf, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		cleanupBak()
		return BackupState{}, fmt.Errorf("l3: marshal backup state: %w", err)
	}
	if err := writeFileAtomic(statePath, append(buf, '\n')); err != nil {
		cleanupBak()
		return BackupState{}, err
	}
	return state, nil
}

// RestoreBackup 依狀態檔還原原始設定；無狀態檔時冪等回傳 nil。
func RestoreBackup(dir string) error {
	statePath := filepath.Join(dir, BackupStateFileName)
	raw, err := os.ReadFile(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("l3: read %s: %w", statePath, err)
	}
	var st BackupState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("l3: parse %s: %w", statePath, err)
	}

	bakPath := filepath.Join(dir, BackupFileName)
	cfgPath := filepath.Join(dir, ConfigFileName)
	if st.ExistedBefore {
		data, err := os.ReadFile(bakPath)
		if err != nil {
			return fmt.Errorf("l3: read backup %s: %w", bakPath, err)
		}
		if err := writeFileAtomic(cfgPath, data); err != nil {
			return err
		}
	} else if err := os.Remove(cfgPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("l3: remove %s: %w", cfgPath, err)
	}
	// 設定已成功寫回／移除後，先刪狀態檔再刪備份：
	// 若中途中斷，只會遺留無主的 .bak（可安全忽略），而不會留下指向不存在
	// .bak 的壞 .state.json——那會讓下一次 RestoreBackup 直接失敗。
	if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("l3: remove %s: %w", statePath, err)
	}
	if err := os.Remove(bakPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("l3: remove %s: %w", bakPath, err)
	}
	return nil
}
