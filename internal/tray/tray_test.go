//go:build windows

package tray

import (
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestNotifyIconDataSize(t *testing.T) {
	if got := unsafe.Sizeof(notifyIconData{}); got != 976 {
		t.Fatalf("sizeof(notifyIconData) = %d, want 976 (windows/amd64 NOTIFYICONDATAW)", got)
	}
}

func TestCopyUTF16Truncation(t *testing.T) {
	var buf [128]uint16

	copyUTF16(buf[:], "")
	if buf[0] != 0 || buf[len(buf)-1] != 0 {
		t.Fatalf("empty string must leave an all-NUL buffer: %v", buf[:4])
	}

	copyUTF16(buf[:], "ProxyManager")
	if buf[0] != 'P' || buf[len(buf)-1] != 0 {
		t.Fatalf("short ASCII copy failed: first=%d last=%d", buf[0], buf[len(buf)-1])
	}

	long := strings.Repeat("系統代理", 100) // 400 UTF-16 code units > 128
	copyUTF16(buf[:], long)
	if buf[len(buf)-1] != 0 {
		t.Fatalf("truncated copy must keep a NUL terminator, got %d", buf[len(buf)-1])
	}
	if buf[0] == 0 {
		t.Fatal("truncated copy must still write content")
	}
}

func TestTrayLifecycle(t *testing.T) {
	tr, err := Start("ProxyManager Test", Callbacks{})
	if err != nil {
		// 非互動工作階段（無工作列／桌面堆積）無法建立托盤圖示；此時明確跳過，
		// 絕不假裝通過。互動桌面下本測試會真實建立圖示並驗證冪等關閉。
		t.Skipf("system tray unavailable in this session: %v", err)
	}

	var err1, err2 error
	done := make(chan struct{})
	go func() {
		err1 = tr.Close()
		err2 = tr.Close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not converge within 2s")
	}
	if err1 != nil || err2 != nil {
		t.Fatalf("Close errors = %v / %v, want nil / nil", err1, err2)
	}
}
