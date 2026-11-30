package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"myproxifier/internal/api"
	"myproxifier/internal/app"
	"myproxifier/internal/singleinstance"
	"myproxifier/internal/tray"
)

//go:embed all:ui/dist
var uiAssets embed.FS

func main() {
	configPath := flag.String("config", defaultConfigPath(), "YAML 配置文件路径")
	webMode := flag.Bool("web", false, "以无头 Web/CLI 模式运行（不弹出桌面窗口）")
	minimized := flag.Bool("minimized", false, "启动时直接最小化到系统托盘（不弹出主窗口）")
	flag.Parse()

	svc, err := app.NewService(*configPath)
	if err != nil {
		log.Fatalf("启动失败: %v", err)
	}

	distFS, err := fs.Sub(uiAssets, "ui/dist")
	if err != nil {
		log.Fatalf("加载内置前端资源失败: %v", err)
	}

	if *webMode {
		runHeadless(svc, distFS)
		return
	}

	// Prevent duplicate desktop instances; if already running, wake existing tray window and exit cleanly.
	lock, acquired := singleinstance.Acquire("")
	if !acquired {
		singleinstance.WakeExisting(svc.GetProfile().General.UIListenAddr)
		return
	}
	defer lock.Release()

	runDesktop(svc, distFS, *minimized)
}

func runHeadless(svc *app.Service, distFS fs.FS) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	svc.Startup(ctx, false)
	addr := svc.GetProfile().General.UIListenAddr
	httpSrv := api.NewServer(addr, svc, distFS)
	httpSrv.Start()
	fmt.Printf("MyProxifier v%s Web 控制台已启动: http://%s\n", app.AppVersion, addr)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	fmt.Println("\n正在停止拦截与 SSH 隧道并恢复系统网络...")
	_ = httpSrv.Close()
	svc.Shutdown(ctx)
}

func runDesktop(svc *app.Service, distFS fs.FS, startHidden bool) {
	var forceQuit atomic.Bool
	var appCtx context.Context
	var trayIcon *tray.Tray

	// Also start local API server on loopback for convenience / debugging
	addr := svc.GetProfile().General.UIListenAddr
	httpSrv := api.NewServer(addr, svc, distFS)
	httpSrv.Start()

	windowTitle := fmt.Sprintf("MyProxifier v%s - 透明代理 / V2Ray / SSH 隧道", app.AppVersion)

	svc.SetStartedHidden(startHidden)
	svc.SetShowHandler(func() {
		if appCtx != nil {
			wailsRuntime.WindowShow(appCtx)
			wailsRuntime.WindowUnminimise(appCtx)
			tray.ApplyWindowIcon(windowTitle)
		}
	})
	svc.SetQuitHandler(func() {
		forceQuit.Store(true)
		if appCtx != nil {
			wailsRuntime.Quit(appCtx)
		} else {
			os.Exit(0)
		}
	})

	err := wails.Run(&options.App{
		Title:            windowTitle,
		Width:            1240,
		Height:           800,
		MinWidth:         960,
		MinHeight:        640,
		StartHidden:      startHidden,
		BackgroundColour: &options.RGBA{R: 15, G: 23, B: 42, A: 255},
		AssetServer: &assetserver.Options{
			Assets: distFS,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			Theme:                windows.Dark,
		},
		OnDomReady: func(ctx context.Context) {
			tray.ApplyWindowIcon(windowTitle)
		},
		OnStartup: func(ctx context.Context) {
			appCtx = ctx
			svc.Startup(ctx, true)
			tray.ApplyWindowIcon(windowTitle)

			trayIcon = tray.Start(tray.Callbacks{
				GetState: func() tray.MenuState {
					prof := svc.GetProfile()
					snap := svc.GetSnapshot()
					nodes := make([]tray.NodeMenuItem, 0, len(prof.V2Ray.Nodes))
					for _, n := range prof.V2Ray.Nodes {
						nodes = append(nodes, tray.NodeMenuItem{
							ID:       n.ID,
							Label:    fmt.Sprintf("[%s] %s", strings.ToUpper(n.Protocol), n.Name),
							IsActive: snap.V2Ray.Running && snap.V2Ray.ActiveNodeID == n.ID,
						})
					}
					tunState := make(map[string]string, len(snap.Tunnels))
					for _, ts := range snap.Tunnels {
						tunState[ts.ID] = ts.State
					}
					tuns := make([]tray.TunnelMenuItem, 0, len(prof.Tunnels))
					for _, tc := range prof.Tunnels {
						st := tunState[tc.ID]
						tuns = append(tuns, tray.TunnelMenuItem{
							ID:        tc.ID,
							Label:     tc.Name,
							Connected: st == "connected" || st == "connecting" || st == "reconnecting",
						})
					}
					return tray.MenuState{
						Intercepting:    snap.Stats.Intercepting,
						AutoStart:       svc.IsAutoStartEnabled(),
						SystemProxyMode: svc.GetSystemProxyMode(),
						RoutingPreset:   svc.GetRoutingPreset(),
						V2RayRunning:    snap.V2Ray.Running,
						V2RayNodes:      nodes,
						Tunnels:         tuns,
					}
				},
				OnShow: func() {
					if appCtx != nil {
						wailsRuntime.WindowShow(appCtx)
						wailsRuntime.WindowUnminimise(appCtx)
						tray.ApplyWindowIcon(windowTitle)
					}
				},
				OnToggleIntercept: func() {
					_, _ = svc.ToggleInterception()
				},
				OnToggleAutoStart: func(currentlyEnabled bool) {
					if p, err := svc.SetAutoStart(!currentlyEnabled); err == nil && appCtx != nil {
						wailsRuntime.EventsEmit(appCtx, "profile:updated", p)
					} else if err != nil {
						svc.Hub().Log("error", "system", "切换开机自启动失败: %v", err)
					}
				},
				OnSelectSysProxy: func(mode string) {
					if p, err := svc.SetSystemProxyMode(mode); err == nil && appCtx != nil {
						wailsRuntime.EventsEmit(appCtx, "profile:updated", p)
					} else if err != nil {
						svc.Hub().Log("error", "system", "切换系统代理失败: %v", err)
					}
				},
				OnSelectPreset: func(preset string) {
					if p, err := svc.ApplyRoutingPreset(preset); err == nil && appCtx != nil {
						wailsRuntime.EventsEmit(appCtx, "profile:updated", p)
					}
				},
				OnSelectV2RayNode: func(nodeID string) {
					if p, err := svc.StartV2Ray(nodeID); err == nil && appCtx != nil {
						wailsRuntime.EventsEmit(appCtx, "profile:updated", p)
					}
				},
				OnStopV2Ray: func() {
					_ = svc.StopV2Ray()
				},
				OnToggleTunnel: func(tunnelID string, currentlyConnected bool) {
					if currentlyConnected {
						_ = svc.DisconnectTunnel(tunnelID)
					} else {
						_ = svc.ConnectTunnel(tunnelID)
					}
				},
				OnRefreshSubs: func() {
					_, _ = svc.RefreshAllV2RaySubscriptions()
					if appCtx != nil {
						wailsRuntime.EventsEmit(appCtx, "profile:updated", svc.GetProfile())
					}
				},
				OnCheckUpdate: func() {
					info, err := svc.CheckForUpdates()
					if err == nil && info.HasUpdate && appCtx != nil {
						wailsRuntime.WindowShow(appCtx)
						wailsRuntime.WindowUnminimise(appCtx)
						tray.ApplyWindowIcon(windowTitle)
					}
				},
				GetTermProxyCmd: func() string {
					return svc.GetTerminalProxyCommand()
				},
				OnQuit: func() {
					forceQuit.Store(true)
					if appCtx != nil {
						wailsRuntime.Quit(appCtx)
					}
				},
			})

			// Ensure Ctrl+C / SIGTERM also cleans up Wintun routes
			go func() {
				sigCh := make(chan os.Signal, 1)
				signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
				<-sigCh
				forceQuit.Store(true)
				if appCtx != nil {
					wailsRuntime.Quit(appCtx)
				}
			}()
		},
		OnBeforeClose: func(ctx context.Context) (prevent bool) {
			if !forceQuit.Load() && svc.GetProfile().General.MinimizeToTray {
				wailsRuntime.WindowHide(ctx)
				return true
			}
			return false
		},
		OnShutdown: func(ctx context.Context) {
			if trayIcon != nil {
				trayIcon.Stop()
			}
			_ = httpSrv.Close()
			svc.Shutdown(ctx)
		},
		Bind: []interface{}{
			svc,
		},
	})
	if err != nil {
		log.Fatalf("桌面窗口启动失败: %v", err)
	}
}

func defaultConfigPath() string {
	exe, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exe)
		// If running via `go run` in temp dir, fall back to working directory
		if !isTempDir(dir) {
			return filepath.Join(dir, "profile.yaml")
		}
	}
	wd, err := os.Getwd()
	if err == nil {
		return filepath.Join(wd, "configs", "profile.yaml")
	}
	return "profile.yaml"
}

func isTempDir(dir string) bool {
	tmp := os.TempDir()
	rel, err := filepath.Rel(tmp, dir)
	if err != nil {
		return false
	}
	return rel != "" && rel[0] != '.'
}
