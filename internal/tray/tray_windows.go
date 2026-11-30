//go:build windows

package tray

import (
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	shell32              = syscall.NewLazyDLL("shell32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procGetModuleHandleW = kernel32.NewProc("GetModuleHandleW")
	procGlobalAlloc      = kernel32.NewProc("GlobalAlloc")
	procGlobalLock       = kernel32.NewProc("GlobalLock")
	procGlobalUnlock     = kernel32.NewProc("GlobalUnlock")
	procRegisterClassExW = user32.NewProc("RegisterClassExW")
	procCreateWindowExW  = user32.NewProc("CreateWindowExW")
	procDefWindowProcW   = user32.NewProc("DefWindowProcW")
	procGetMessageW      = user32.NewProc("GetMessageW")
	procTranslateMessage = user32.NewProc("TranslateMessage")
	procDispatchMessageW = user32.NewProc("DispatchMessageW")
	procPostMessageW     = user32.NewProc("PostMessageW")
	procPostQuitMessage  = user32.NewProc("PostQuitMessage")
	procLoadIconW        = user32.NewProc("LoadIconW")
	procLoadImageW       = user32.NewProc("LoadImageW")
	procCreatePopupMenu  = user32.NewProc("CreatePopupMenu")
	procAppendMenuW      = user32.NewProc("AppendMenuW")
	procTrackPopupMenu   = user32.NewProc("TrackPopupMenu")
	procDestroyMenu      = user32.NewProc("DestroyMenu")
	procSetForegroundWin = user32.NewProc("SetForegroundWindow")
	procGetCursorPos     = user32.NewProc("GetCursorPos")
	procFindWindowW      = user32.NewProc("FindWindowW")
	procSendMessageW     = user32.NewProc("SendMessageW")
	procOpenClipboard    = user32.NewProc("OpenClipboard")
	procEmptyClipboard   = user32.NewProc("EmptyClipboard")
	procSetClipboardData = user32.NewProc("SetClipboardData")
	procCloseClipboard   = user32.NewProc("CloseClipboard")
	procRegisterHotKey   = user32.NewProc("RegisterHotKey")
	procUnregisterHotKey = user32.NewProc("UnregisterHotKey")
	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
)

const (
	wmDestroy      = 0x0002
	wmCommand      = 0x0111
	wmHotKey       = 0x0312
	wmUser         = 0x0400
	modAlt         = 0x0001
	modControl     = 0x0002
	modNoRepeat    = 0x4000
	hotkeyToggleID = 1
	vkKeyP         = 0x50
	wmTrayIcon     = wmUser + 1
	wmLButtonUp    = 0x0202
	wmLButtonDbl   = 0x0203
	wmRButtonUp    = 0x0205
	nimAdd         = 0x00000000
	nimDelete      = 0x00000002
	nifMessage     = 0x00000001
	nifIcon        = 0x00000002
	nifTip         = 0x00000004
	mfString       = 0x00000000
	mfChecked      = 0x00000008
	mfPopup        = 0x00000010
	mfGrayed       = 0x00000001
	mfSeparator    = 0x00000800
	tpmBottomAlign = 0x0020
	tpmLeftAlign   = 0x0000
	idiApplication = 32512
	imageIcon      = 1
	lrDefaultColor = 0x0000
	gmemMoveable   = 0x0002
	cfUnicodeText  = 13

	menuIDShow              = 1001
	menuIDToggleIntercept   = 1002
	menuIDPresetBypassCN    = 1010
	menuIDPresetGlobalV2Ray = 1011
	menuIDPresetRulesOnly   = 1012
	menuIDPresetDirect      = 1013
	menuIDSysProxyOff       = 1014
	menuIDSysProxyGlobal    = 1015
	menuIDSysProxyPAC       = 1016
	menuIDV2RayStop         = 1020
	menuIDRefreshSubs       = 1021
	menuIDCopyTermProxy     = 1022
	menuIDToggleAutoStart   = 1023
	menuIDCheckUpdate       = 1024
	menuIDQuit              = 1099

	menuIDV2RayNodeBase = 2000 // 2000..2999
	menuIDTunnelBase    = 3000 // 3000..3999
)

type wndClassExW struct {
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

type point struct {
	x, y int32
}

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

type notifyIconDataW struct {
	cbSize           uint32
	hwnd             uintptr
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
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

// NodeMenuItem represents one selectable V2Ray node in the tray submenu.
type NodeMenuItem struct {
	ID       string
	Label    string
	IsActive bool
}

// TunnelMenuItem represents one SSH tunnel toggle in the tray submenu.
type TunnelMenuItem struct {
	ID        string
	Label     string
	Connected bool
}

// MenuState is dynamically queried right before opening the tray context menu.
type MenuState struct {
	Intercepting    bool
	AutoStart       bool
	SystemProxyMode string // off | global | pac
	RoutingPreset   string // bypass_cn | global_v2ray | rules_only | direct
	V2RayRunning    bool
	V2RayNodes      []NodeMenuItem
	Tunnels         []TunnelMenuItem
}

// Callbacks invoked from the Windows system tray context menu.
type Callbacks struct {
	GetState          func() MenuState
	OnShow            func()
	OnToggleIntercept func()
	OnToggleAutoStart func(currentlyEnabled bool)
	OnSelectSysProxy  func(mode string)
	OnSelectPreset    func(preset string)
	OnSelectV2RayNode func(nodeID string)
	OnStopV2Ray       func()
	OnToggleTunnel    func(tunnelID string, currentlyConnected bool)
	OnRefreshSubs     func()
	OnCheckUpdate     func()
	GetTermProxyCmd   func() string
	OnQuit            func()
}

// Tray manages a pure-Go Windows notification area icon with v2rayN-style submenus (zero CGO).
type Tray struct {
	mu           sync.Mutex
	hwnd         uintptr
	cb           Callbacks
	nid          notifyIconDataW
	nodeIDByCmd  map[uintptr]string
	tunnelByCmd  map[uintptr]TunnelMenuItem
}

var (
	activeTrayMu sync.RWMutex
	activeTray   *Tray
)

// Start launches the system tray icon on a dedicated locked OS thread.
func Start(cb Callbacks) *Tray {
	t := &Tray{
		cb:          cb,
		nodeIDByCmd: make(map[uintptr]string),
		tunnelByCmd: make(map[uintptr]TunnelMenuItem),
	}
	activeTrayMu.Lock()
	activeTray = t
	activeTrayMu.Unlock()

	go t.run()
	return t
}

// Stop removes the system tray icon and exits the message loop.
func (t *Tray) Stop() {
	t.mu.Lock()
	hwnd := t.hwnd
	t.hwnd = 0
	t.mu.Unlock()
	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmDestroy, 0, 0)
	}
}

func (t *Tray) run() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := syscall.UTF16PtrFromString("MyProxifierTrayClass")
	winName, _ := syscall.UTF16PtrFromString("MyProxifierTray")

	hIcon := loadEmbeddedAppIcon(hInst)

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(trayWndProc),
		hInstance:     hInst,
		hIcon:         hIcon,
		hIconSm:       hIcon,
		lpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winName)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}

	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hwnd:             hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayIcon,
		hIcon:            hIcon,
	}
	tip, _ := syscall.UTF16FromString("MyProxifier - 透明代理 / V2Ray / SSH 隧道")
	copy(nid.szTip[:], tip)

	t.mu.Lock()
	t.hwnd = hwnd
	t.nid = nid
	t.mu.Unlock()

	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	// Register global hotkey Ctrl+Alt+P to toggle interception from anywhere on Windows
	_, _, _ = procRegisterHotKey.Call(hwnd, hotkeyToggleID, modControl|modAlt|modNoRepeat, vkKeyP)

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	_, _, _ = procUnregisterHotKey.Call(hwnd, hotkeyToggleID)
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

// loadEmbeddedAppIcon tries to load the .ico resource embedded via rsrc/winres,
// falling back to the default application icon if not present.
func loadEmbeddedAppIcon(hInst uintptr) uintptr {
	return loadEmbeddedIconSize(hInst, 32)
}

func loadEmbeddedIconSize(hInst uintptr, size uintptr) uintptr {
	for _, resID := range []uintptr{2, 3, 1, 101} {
		h, _, _ := procLoadImageW.Call(hInst, resID, imageIcon, size, size, lrDefaultColor)
		if h != 0 {
			return h
		}
	}
	hIcon, _, _ := procLoadIconW.Call(0, idiApplication)
	return hIcon
}

// ApplyWindowIcon sets the small (titlebar) and big (Alt-Tab/taskbar) icons on the main window
// from the embedded .ico resource.
func ApplyWindowIcon(windowTitle string) {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	titlePtr, err := syscall.UTF16PtrFromString(windowTitle)
	if err != nil {
		return
	}
	hwnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
	if hwnd == 0 {
		return
	}
	const (
		wmSetIcon = 0x0080
		iconSmall = 0
		iconBig   = 1
	)
	if hSmall := loadEmbeddedIconSize(hInst, 16); hSmall != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, hSmall)
	}
	if hBig := loadEmbeddedIconSize(hInst, 32); hBig != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, hBig)
	}
}

func appendMenuItem(hMenu uintptr, flags uintptr, id uintptr, label string) {
	if flags&mfSeparator != 0 {
		_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
		return
	}
	ptr, _ := syscall.UTF16PtrFromString(label)
	_, _, _ = procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(ptr)))
}

func (t *Tray) showContextMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	var st MenuState
	if t.cb.GetState != nil {
		st = t.cb.GetState()
	}

	// Rebuild dynamic command lookup maps
	t.mu.Lock()
	t.nodeIDByCmd = make(map[uintptr]string, len(st.V2RayNodes))
	t.tunnelByCmd = make(map[uintptr]TunnelMenuItem, len(st.Tunnels))
	t.mu.Unlock()

	// Top items
	appendMenuItem(hMenu, mfString, menuIDShow, "打开 MyProxifier 主界面")
	toggleFlags := uintptr(mfString)
	toggleLabel := "开启透明流量拦截"
	if st.Intercepting {
		toggleFlags |= mfChecked
		toggleLabel = "透明流量拦截：运行中（点击暂停）"
	}
	appendMenuItem(hMenu, toggleFlags, menuIDToggleIntercept, toggleLabel)

	// Submenu 0: Windows System Proxy (WinINET / PAC — zero admin required)
	hSysProxyMenu, _, _ := procCreatePopupMenu.Call()
	if hSysProxyMenu != 0 {
		addSP := func(id uintptr, mode, label string) {
			f := uintptr(mfString)
			if st.SystemProxyMode == mode || (mode == "off" && st.SystemProxyMode == "") {
				f |= mfChecked
			}
			appendMenuItem(hSysProxyMenu, f, id, label)
		}
		addSP(menuIDSysProxyOff, "off", "清除系统代理")
		addSP(menuIDSysProxyGlobal, "global", "自动配置系统代理 (WinINET)")
		addSP(menuIDSysProxyPAC, "pac", "PAC 自动分流模式")
		spShort := map[string]string{"off": "已关闭", "global": "全局", "pac": "PAC"}[st.SystemProxyMode]
		if spShort == "" {
			spShort = "已关闭"
		}
		appendMenuItem(hMenu, mfString|mfPopup, hSysProxyMenu, "系统代理 ["+spShort+"]")
	}
	appendMenuItem(hMenu, mfSeparator, 0, "")

	// Submenu 1: Routing Mode (路由)
	hRouteMenu, _, _ := procCreatePopupMenu.Call()
	if hRouteMenu != 0 {
		addPreset := func(id uintptr, preset, label string) {
			f := uintptr(mfString)
			if st.RoutingPreset == preset {
				f |= mfChecked
			}
			appendMenuItem(hRouteMenu, f, id, label)
		}
		addPreset(menuIDPresetBypassCN, "bypass_cn", "绕过大陆 (V2Ray + 公司内网)")
		addPreset(menuIDPresetGlobalV2Ray, "global_v2ray", "全局代理 (V2Ray 全部流量)")
		addPreset(menuIDPresetRulesOnly, "rules_only", "仅规则模式 (精准 /32 路由)")
		addPreset(menuIDPresetDirect, "direct", "全局直连 (仅拦截监控)")

		presetShort := map[string]string{
			"bypass_cn":    "绕过大陆",
			"global_v2ray": "全局代理",
			"rules_only":   "仅规则",
			"direct":       "全局直连",
		}[st.RoutingPreset]
		if presetShort == "" {
			presetShort = "未设置"
		}
		appendMenuItem(hMenu, mfString|mfPopup, hRouteMenu, "路由模式 ["+presetShort+"]")
	}

	// Submenu 2: V2Ray Nodes (配置项)
	hNodeMenu, _, _ := procCreatePopupMenu.Call()
	if hNodeMenu != 0 {
		activeTitle := "未启动"
		if len(st.V2RayNodes) == 0 {
			appendMenuItem(hNodeMenu, mfString|mfGrayed, 0, "(暂无 V2Ray 节点)")
		} else {
			t.mu.Lock()
			for i, n := range st.V2RayNodes {
				if i >= 900 {
					break
				}
				cmdID := uintptr(menuIDV2RayNodeBase + i)
				t.nodeIDByCmd[cmdID] = n.ID
				f := uintptr(mfString)
				if n.IsActive {
					f |= mfChecked
					activeTitle = truncateLabel(n.Label, 28)
				}
				appendMenuItem(hNodeMenu, f, cmdID, truncateLabel(n.Label, 48))
			}
			t.mu.Unlock()
			appendMenuItem(hNodeMenu, mfSeparator, 0, "")
			stopFlags := uintptr(mfString)
			if !st.V2RayRunning {
				stopFlags |= mfGrayed
			}
			appendMenuItem(hNodeMenu, stopFlags, menuIDV2RayStop, "停止 V2Ray 核心")
		}
		appendMenuItem(hMenu, mfString|mfPopup, hNodeMenu, "配置项 ["+activeTitle+"]")
	}

	// Submenu 3: SSH Tunnels
	hTunnelMenu, _, _ := procCreatePopupMenu.Call()
	if hTunnelMenu != 0 {
		if len(st.Tunnels) == 0 {
			appendMenuItem(hTunnelMenu, mfString|mfGrayed, 0, "(暂无 SSH 隧道)")
		} else {
			t.mu.Lock()
			for i, tun := range st.Tunnels {
				if i >= 900 {
					break
				}
				cmdID := uintptr(menuIDTunnelBase + i)
				t.tunnelByCmd[cmdID] = tun
				f := uintptr(mfString)
				if tun.Connected {
					f |= mfChecked
				}
				appendMenuItem(hTunnelMenu, f, cmdID, truncateLabel(tun.Label, 44))
			}
			t.mu.Unlock()
		}
		appendMenuItem(hMenu, mfString|mfPopup, hTunnelMenu, "SSH 隧道")
	}

	appendMenuItem(hMenu, mfSeparator, 0, "")
	autoStartFlags := uintptr(mfString)
	if st.AutoStart {
		autoStartFlags |= mfChecked
	}
	appendMenuItem(hMenu, autoStartFlags, menuIDToggleAutoStart, "开机自动启动（静默提权）")
	appendMenuItem(hMenu, mfString, menuIDCheckUpdate, "检查软件更新")
	appendMenuItem(hMenu, mfString, menuIDRefreshSubs, "更新全部 V2Ray 订阅")
	appendMenuItem(hMenu, mfString, menuIDCopyTermProxy, "复制终端代理命令至剪贴板")
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, menuIDQuit, "退出 MyProxifier")

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWin.Call(hwnd)
	_, _, _ = procTrackPopupMenu.Call(hMenu, tpmLeftAlign|tpmBottomAlign, uintptr(pt.x), uintptr(pt.y), 0, hwnd, 0)
}

func truncateLabel(s string, maxRunes int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= maxRunes {
		return string(r)
	}
	return string(r[:maxRunes-1]) + "…"
}

// CopyToClipboard writes a UTF-16 string to the Windows clipboard (zero CGO).
func CopyToClipboard(text string) {
	if text == "" {
		return
	}
	u16 := utf16.Encode([]rune(text + "\x00"))
	byteLen := uintptr(len(u16) * 2)

	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return
	}
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(ptr)), len(u16))
	copy(dst, u16)
	_, _, _ = procGlobalUnlock.Call(hMem)

	ok, _, _ := procOpenClipboard.Call(0)
	if ok == 0 {
		return
	}
	defer procCloseClipboard.Call()
	_, _, _ = procEmptyClipboard.Call()
	_, _, _ = procSetClipboardData.Call(cfUnicodeText, hMem)
}

func trayWndProc(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	activeTrayMu.RLock()
	t := activeTray
	activeTrayMu.RUnlock()

	switch message {
	case wmTrayIcon:
		switch lParam {
		case wmLButtonUp, wmLButtonDbl:
			if t != nil && t.cb.OnShow != nil {
				go t.cb.OnShow()
			}
		case wmRButtonUp:
			if t != nil {
				t.showContextMenu(hwnd)
			}
		}
		return 0
	case wmCommand:
		cmd := wParam & 0xFFFF
		if t != nil {
			switch {
			case cmd == menuIDShow:
				if t.cb.OnShow != nil {
					go t.cb.OnShow()
				}
			case cmd == menuIDToggleIntercept:
				if t.cb.OnToggleIntercept != nil {
					go t.cb.OnToggleIntercept()
				}
			case cmd == menuIDSysProxyOff:
				if t.cb.OnSelectSysProxy != nil {
					go t.cb.OnSelectSysProxy("off")
				}
			case cmd == menuIDSysProxyGlobal:
				if t.cb.OnSelectSysProxy != nil {
					go t.cb.OnSelectSysProxy("global")
				}
			case cmd == menuIDSysProxyPAC:
				if t.cb.OnSelectSysProxy != nil {
					go t.cb.OnSelectSysProxy("pac")
				}
			case cmd == menuIDPresetBypassCN:
				if t.cb.OnSelectPreset != nil {
					go t.cb.OnSelectPreset("bypass_cn")
				}
			case cmd == menuIDPresetGlobalV2Ray:
				if t.cb.OnSelectPreset != nil {
					go t.cb.OnSelectPreset("global_v2ray")
				}
			case cmd == menuIDPresetRulesOnly:
				if t.cb.OnSelectPreset != nil {
					go t.cb.OnSelectPreset("rules_only")
				}
			case cmd == menuIDPresetDirect:
				if t.cb.OnSelectPreset != nil {
					go t.cb.OnSelectPreset("direct")
				}
			case cmd == menuIDV2RayStop:
				if t.cb.OnStopV2Ray != nil {
					go t.cb.OnStopV2Ray()
				}
			case cmd == menuIDToggleAutoStart:
				if t.cb.OnToggleAutoStart != nil {
					currently := false
					if t.cb.GetState != nil {
						currently = t.cb.GetState().AutoStart
					}
					go t.cb.OnToggleAutoStart(currently)
				}
			case cmd == menuIDCheckUpdate:
				if t.cb.OnCheckUpdate != nil {
					go t.cb.OnCheckUpdate()
				}
			case cmd == menuIDRefreshSubs:
				if t.cb.OnRefreshSubs != nil {
					go t.cb.OnRefreshSubs()
				}
			case cmd == menuIDCopyTermProxy:
				if t.cb.GetTermProxyCmd != nil {
					go CopyToClipboard(t.cb.GetTermProxyCmd())
				}
			case cmd == menuIDQuit:
				if t.cb.OnQuit != nil {
					go t.cb.OnQuit()
				}
			case cmd >= menuIDV2RayNodeBase && cmd < menuIDTunnelBase:
				t.mu.Lock()
				nodeID, ok := t.nodeIDByCmd[cmd]
				t.mu.Unlock()
				if ok && t.cb.OnSelectV2RayNode != nil {
					go t.cb.OnSelectV2RayNode(nodeID)
				}
			case cmd >= menuIDTunnelBase && cmd < menuIDTunnelBase+1000:
				t.mu.Lock()
				tun, ok := t.tunnelByCmd[cmd]
				t.mu.Unlock()
				if ok && t.cb.OnToggleTunnel != nil {
					go t.cb.OnToggleTunnel(tun.ID, tun.Connected)
				}
			}
		}
		return 0
	case wmHotKey:
		if wParam == hotkeyToggleID && t != nil && t.cb.OnToggleIntercept != nil {
			go t.cb.OnToggleIntercept()
		}
		return 0
	case wmDestroy:
		if t != nil {
			_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&t.nid)))
		}
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return ret
}
