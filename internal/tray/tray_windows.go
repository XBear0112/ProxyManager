//go:build windows

// Package tray 以純 Go（零 CGO）實作 Windows 系統托盤：隱藏頂層視窗 +
// Shell_NotifyIconW 圖示 + 右鍵快顯選單。所有 Win32 呼叫僅透過
// golang.org/x/sys/windows 載入的 user32/shell32/kernel32 匯出點。
package tray

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Callbacks 是托盤互動回呼；任一欄位可為 nil（該互動即被忽略）。
type Callbacks struct {
	OnShow func()
	OnHide func()
	OnQuit func()
}

// Tray 是一個已註冊的系統托盤圖示；所有方法皆執行緒安全，Close 具冪等性。
type Tray struct {
	tooltip string
	cb      Callbacks

	hwnd     uintptr
	icon     uintptr
	ownIcon  bool
	taskbarM uint32

	readyCh chan error
	doneCh  chan struct{}

	mu     sync.Mutex
	closed bool

	iconAdded bool
	cleanOnce sync.Once
	doneOnce  sync.Once

	// aborted is set when Start() gives up waiting for the window; run() then
	// tears everything down instead of leaving a hidden window or a ghost icon.
	aborted atomic.Bool
}

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procRegisterClassExW      = user32.NewProc("RegisterClassExW")
	procUnregisterClassW      = user32.NewProc("UnregisterClassW")
	procCreateWindowExW       = user32.NewProc("CreateWindowExW")
	procDestroyWindow         = user32.NewProc("DestroyWindow")
	procDefWindowProcW        = user32.NewProc("DefWindowProcW")
	procGetMessageW           = user32.NewProc("GetMessageW")
	procTranslateMessage      = user32.NewProc("TranslateMessage")
	procDispatchMessageW      = user32.NewProc("DispatchMessageW")
	procPostMessageW          = user32.NewProc("PostMessageW")
	procPostQuitMessage       = user32.NewProc("PostQuitMessage")
	procSetForegroundWindow   = user32.NewProc("SetForegroundWindow")
	procCreatePopupMenu       = user32.NewProc("CreatePopupMenu")
	procAppendMenuW           = user32.NewProc("AppendMenuW")
	procTrackPopupMenu        = user32.NewProc("TrackPopupMenu")
	procDestroyMenu           = user32.NewProc("DestroyMenu")
	procRegisterWindowMessage = user32.NewProc("RegisterWindowMessageW")
	procLoadIconW             = user32.NewProc("LoadIconW")
	procDestroyIcon           = user32.NewProc("DestroyIcon")
	procGetCursorPos          = user32.NewProc("GetCursorPos")

	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
	procExtractIconExW   = shell32.NewProc("ExtractIconExW")

	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
)

// Win32 常數。
const (
	wsOverlapped = 0x00000000

	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmNull           = 0x0000
	wmCommand        = 0x0111
	wmContextMenu    = 0x007B
	wmLButtonUp      = 0x0202
	wmLButtonDblClk  = 0x0203
	wmRButtonUp      = 0x0205
	wmTrayCallback   = 0x8001 // WM_APP + 1
	idiApplication   = 32512
	mfString         = 0x0000
	mfSeparator      = 0x0800
	tpmRightButton   = 0x0002
	tpmBottomAlign   = 0x0020
	tpmLeftAlign     = 0x0000
	nimAdd           = 0x00000000
	nimDelete        = 0x00000002
	nifMessage       = 0x00000001
	nifIcon          = 0x00000002
	nifTip           = 0x00000004
	trayIconID       = 1
	startupTimeout   = 5 * time.Second
	closeWaitTimeout = 3 * time.Second
)

// 選單命令 ID。
const (
	cmdShow = 1
	cmdHide = 2
	cmdQuit = 3
)

// notifyIconData 對應 Win32 NOTIFYICONDATAW；於 windows/amd64 必須恰為 976 bytes。
type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         [16]byte
	hBalloonIcon     uintptr
}

type point struct {
	X, Y int32
}

type winMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

// 以 hwnd 為鍵的實例路由表：單一 syscall.NewCallback 槽位服務所有托盤實例。
var (
	registryMu sync.RWMutex
	registry   = map[uintptr]*Tray{}

	wndProcCallback = syscall.NewCallback(wndProc)
	classSeq        atomic.Uint64
)

// copyUTF16 將 s 以 UTF-16 寫入 dst，永不溢位且保證最後一個元素為 NUL。
func copyUTF16(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	for i := range dst {
		dst[i] = 0
	}
	u := utf16.Encode([]rune(s))
	n := len(u)
	if n > len(dst)-1 {
		n = len(dst) - 1
	}
	copy(dst[:n], u[:n])
}

// Start 建立托盤圖示並在回傳前確認視窗與圖示都已就緒。
func Start(tooltip string, cb Callbacks) (*Tray, error) {
	t := &Tray{
		tooltip: tooltip,
		cb:      cb,
		readyCh: make(chan error, 1),
		doneCh:  make(chan struct{}),
	}
	go t.run()

	select {
	case err := <-t.readyCh:
		if err != nil {
			return nil, err
		}
		return t, nil
	case <-time.After(startupTimeout):
		// The window may still be created (or already exist) on the tray
		// thread: mark the instance aborted and drive the normal close path so
		// no hidden window and no ghost tray icon can survive the timeout.
		t.aborted.Store(true)
		_ = t.Close()
		return nil, errors.New("tray: timed out waiting for the tray window")
	}
}

func (t *Tray) fail(err error) {
	select {
	case t.readyCh <- err:
	default:
	}
}

func (t *Tray) finishDone() {
	t.doneOnce.Do(func() { close(t.doneCh) })
}

func (t *Tray) run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// doneCh must only close once the message loop has ended and the window
	// class is unregistered, so Close() never returns while work is pending.
	defer t.finishDone()

	className := fmt.Sprintf("ProxyManagerTrayWindow_%d", classSeq.Add(1))
	classNamePtr, err := windows.UTF16PtrFromString(className)
	if err != nil {
		t.fail(err)
		return
	}
	hInst, _, _ := procGetModuleHandleW.Call(0)

	wc := wndClassEx{
		cbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		lpfnWndProc:   wndProcCallback,
		hInstance:     hInst,
		lpszClassName: classNamePtr,
	}
	atom, _, regErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	runtime.KeepAlive(&wc)
	if atom == 0 {
		t.fail(fmt.Errorf("tray: RegisterClassExW: %v", regErr))
		return
	}

	// 隱藏頂層視窗（不可用 HWND_MESSAGE，否則收不到 TaskbarCreated 與選單訊息）。
	hwnd, _, cwErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(classNamePtr)),
		0,
		wsOverlapped,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		procUnregisterClassW.Call(uintptr(unsafe.Pointer(classNamePtr)), hInst)
		t.fail(fmt.Errorf("tray: CreateWindowExW: %v", cwErr))
		return
	}
	t.hwnd = hwnd

	registryMu.Lock()
	registry[hwnd] = t
	registryMu.Unlock()

	if name, err := windows.UTF16PtrFromString("TaskbarCreated"); err == nil {
		r, _, _ := procRegisterWindowMessage.Call(uintptr(unsafe.Pointer(name)))
		t.taskbarM = uint32(r)
	}

	if t.aborted.Load() {
		t.cleanup()
		procDestroyWindow.Call(hwnd)
		procUnregisterClassW.Call(uintptr(unsafe.Pointer(classNamePtr)), hInst)
		return
	}

	t.icon, t.ownIcon = loadIcon()

	if err := t.addIcon(); err != nil {
		t.cleanup()
		procDestroyWindow.Call(hwnd)
		procUnregisterClassW.Call(uintptr(unsafe.Pointer(classNamePtr)), hInst)
		t.fail(err)
		return
	}
	if t.aborted.Load() {
		t.cleanup()
		procDestroyWindow.Call(hwnd)
		procUnregisterClassW.Call(uintptr(unsafe.Pointer(classNamePtr)), hInst)
		return
	}
	select {
	case t.readyCh <- nil:
	default:
	}

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	t.cleanup()
	procUnregisterClassW.Call(uintptr(unsafe.Pointer(classNamePtr)), hInst)
}

func (t *Tray) nid() notifyIconData {
	var nid notifyIconData
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = t.hwnd
	nid.uID = trayIconID
	nid.uFlags = nifMessage | nifIcon | nifTip
	nid.uCallbackMessage = wmTrayCallback
	nid.hIcon = t.icon
	copyUTF16(nid.szTip[:], t.tooltip)
	return nid
}

func (t *Tray) addIcon() error {
	nid := t.nid()
	r, _, callErr := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	runtime.KeepAlive(&nid)
	if r == 0 {
		return fmt.Errorf("tray: Shell_NotifyIconW(NIM_ADD) failed: %v", callErr)
	}
	t.iconAdded = true
	return nil
}

// cleanup 冪等地移除圖示、釋放自建圖示並收斂 doneCh（零幽靈圖示）。
func (t *Tray) cleanup() {
	t.cleanOnce.Do(func() {
		if t.iconAdded && t.hwnd != 0 {
			nid := t.nid()
			procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
			runtime.KeepAlive(&nid)
			t.iconAdded = false
		}
		if t.ownIcon && t.icon != 0 {
			procDestroyIcon.Call(t.icon)
			t.ownIcon = false
			t.icon = 0
		}
		registryMu.Lock()
		delete(registry, t.hwnd)
		registryMu.Unlock()
	})
}

func loadIcon() (uintptr, bool) {
	if exe, err := os.Executable(); err == nil {
		if p, err := windows.UTF16PtrFromString(exe); err == nil {
			var small uintptr
			r, _, _ := procExtractIconExW.Call(uintptr(unsafe.Pointer(p)), 0, 0, uintptr(unsafe.Pointer(&small)), 1)
			runtime.KeepAlive(p)
			if r > 0 && small != 0 {
				return small, true
			}
		}
	}
	h, _, _ := procLoadIconW.Call(0, idiApplication)
	return h, false
}

func wndProc(hwnd uintptr, msg uint32, wparam, lparam uintptr) uintptr {
	registryMu.RLock()
	t := registry[hwnd]
	registryMu.RUnlock()
	if t != nil {
		if handled, ret := t.handle(hwnd, msg, wparam, lparam); handled {
			return ret
		}
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wparam, lparam)
	return ret
}

func (t *Tray) handle(hwnd uintptr, msg uint32, wparam, lparam uintptr) (bool, uintptr) {
	switch msg {
	case wmTrayCallback:
		switch uint32(lparam) {
		case wmLButtonUp, wmLButtonDblClk:
			if cb := t.cb.OnShow; cb != nil {
				go cb()
			}
		case wmRButtonUp, wmContextMenu:
			t.showMenu(hwnd)
		}
		return true, 0
	case wmCommand:
		switch uint32(wparam & 0xFFFF) {
		case cmdShow:
			if cb := t.cb.OnShow; cb != nil {
				go cb()
			}
		case cmdHide:
			if cb := t.cb.OnHide; cb != nil {
				go cb()
			}
		case cmdQuit:
			if cb := t.cb.OnQuit; cb != nil {
				go cb()
			}
		}
		return true, 0
	case wmClose:
		procDestroyWindow.Call(hwnd)
		return true, 0
	case wmDestroy:
		t.cleanup()
		procPostQuitMessage.Call(0)
		return true, 0
	}
	if t.taskbarM != 0 && msg == t.taskbarM {
		// Explorer 重啟：重新註冊圖示。
		_ = t.addIcon()
		return true, 0
	}
	return false, 0
}

func appendItem(hMenu uintptr, id uint32, label string) {
	p, err := windows.UTF16PtrFromString(label)
	if err != nil {
		return
	}
	procAppendMenuW.Call(hMenu, mfString, uintptr(id), uintptr(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
}

func (t *Tray) showMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	appendItem(hMenu, cmdShow, "顯示主視窗")
	appendItem(hMenu, cmdHide, "隱藏至托盤")
	procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	appendItem(hMenu, cmdQuit, "退出 ProxyManager")

	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	// 微軟 KB135788：先 SetForegroundWindow，選單關閉後補一個 WM_NULL。
	procSetForegroundWindow.Call(hwnd)
	procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmBottomAlign|tpmLeftAlign,
		uintptr(pt.X),
		uintptr(pt.Y),
		0, hwnd, 0,
	)
	procPostMessageW.Call(hwnd, wmNull, 0, 0)
	procDestroyMenu.Call(hMenu)
}

// Close 移除托盤圖示並等待訊息迴圈收斂；重複呼叫安全且回傳 nil。
func (t *Tray) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	hwnd := t.hwnd
	t.mu.Unlock()

	if hwnd == 0 {
		return nil
	}
	procPostMessageW.Call(hwnd, wmClose, 0, 0)
	select {
	case <-t.doneCh:
		return nil
	case <-time.After(closeWaitTimeout):
		return errors.New("tray: timed out waiting for the tray window to close")
	}
}
