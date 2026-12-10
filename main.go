package main

import (
	"context"
	"embed"
	"fmt"
	"os"
	"sync"
	"sync/atomic"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"proxymanager/internal/app"
	"proxymanager/internal/profile"
	"proxymanager/internal/tray"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "proxymanager:", err)
		os.Exit(1)
	}
}

func run() error {
	dataPath, err := profile.DefaultDataPath()
	if err != nil {
		return err
	}
	store, err := profile.NewStore(dataPath)
	if err != nil {
		return err
	}

	var (
		quitting  atomic.Bool
		trayMu    sync.Mutex
		trayInst  *tray.Tray
		ctxMu     sync.Mutex
		appCtx    context.Context
		closeTray = func() {
			trayMu.Lock()
			t := trayInst
			trayMu.Unlock()
			if t != nil {
				_ = t.Close()
			}
		}
		trayReady = func() bool {
			trayMu.Lock()
			defer trayMu.Unlock()
			return trayInst != nil
		}
	)

	// quitFunc 是唯一真正的退出路徑：先標記 quitting（讓 OnBeforeClose 不再攔截），
	// 移除托盤圖示，再要求 Wails 關閉主視窗。
	quitFunc := func(ctx context.Context) {
		if !quitting.CompareAndSwap(false, true) {
			return
		}
		closeTray()
		wailsruntime.Quit(ctx)
	}

	// bringToFront 將主視窗穩定帶到前景：從托盤還原或第二實例被攔截時，
	// 僅 WindowShow/WindowUnminimise 在某些前景鎖定情境下不足以浮現，
	// 因此額外快速切換 AlwaysOnTop 讓視窗確實取得焦點。
	bringToFront := func(ctx context.Context) {
		wailsruntime.WindowShow(ctx)
		wailsruntime.WindowUnminimise(ctx)
		wailsruntime.WindowSetAlwaysOnTop(ctx, true)
		wailsruntime.WindowSetAlwaysOnTop(ctx, false)
	}

	svc, err := app.NewService(store, app.Options{
		FilePicker: func(ctx context.Context) (string, error) {
			return wailsruntime.OpenFileDialog(ctx, wailsruntime.OpenDialogOptions{
				Title: "選擇可執行檔",
				Filters: []wailsruntime.FileFilter{
					{DisplayName: "Executable (*.exe)", Pattern: "*.exe"},
				},
			})
		},
		Quitter: func(ctx context.Context) { quitFunc(ctx) },
	})
	if err != nil {
		return err
	}

	return wails.Run(&options.App{
		Title:     "ProxyManager",
		Width:     1120,
		Height:    740,
		MinWidth:  920,
		MinHeight: 620,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		OnStartup: func(ctx context.Context) {
			svc.Startup(ctx)

			ctxMu.Lock()
			appCtx = ctx
			ctxMu.Unlock()

			t, terr := tray.Start("ProxyManager", tray.Callbacks{
				OnShow: func() {
					bringToFront(ctx)
				},
				OnHide: func() {
					wailsruntime.WindowHide(ctx)
				},
				OnQuit: func() { quitFunc(ctx) },
			})
			if terr != nil {
				// 托盤不可用時不阻斷主視窗；此情況下點 X 會直接正常退出。
				fmt.Fprintln(os.Stderr, "proxymanager: system tray unavailable:", terr)
				return
			}
			trayMu.Lock()
			trayInst = t
			trayMu.Unlock()
		},
		OnBeforeClose: func(ctx context.Context) bool {
			if trayReady() && !quitting.Load() {
				wailsruntime.WindowHide(ctx)
				return true
			}
			return false
		},
		OnShutdown: func(ctx context.Context) {
			closeTray()
			svc.Shutdown(ctx)
		},
		Bind: []any{svc},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "com.proxymanager.app",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				ctxMu.Lock()
				c := appCtx
				ctxMu.Unlock()
				if c != nil {
					bringToFront(c)
				}
			},
		},
	})
}
