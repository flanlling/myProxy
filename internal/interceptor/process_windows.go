//go:build windows

package interceptor

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
	procGetBestInterface    = iphlpapi.NewProc("GetBestInterface")
	procGetIpForwardTable   = iphlpapi.NewProc("GetIpForwardTable")
)

// MIB_IPFORWARDROW layout (56 bytes on Windows)
type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

const (
	afInet                    = 2
	tcpTableOwnerPIDAll       = 5
	udpTableOwnerPID          = 1
	errorInsufficientBuffer   = 122
)

// MIB_TCPROW_OWNER_PID layout (24 bytes)
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// MIB_UDPROW_OWNER_PID layout (12 bytes)
type mibUDPRowOwnerPID struct {
	LocalAddr uint32
	LocalPort uint32
	OwningPID uint32
}

// ProcessInfo identifies the Windows process owning a socket.
type ProcessInfo struct {
	PID  uint32
	Name string
	Path string
}

type cachedProc struct {
	info      ProcessInfo
	expiresAt time.Time
}

// ProcessResolver resolves local socket endpoints to owning Windows processes.
type ProcessResolver struct {
	mu    sync.RWMutex
	cache map[uint32]cachedProc
}

// NewProcessResolver creates a ProcessResolver with short-lived PID caching.
func NewProcessResolver() *ProcessResolver {
	return &ProcessResolver{
		cache: make(map[uint32]cachedProc),
	}
}

// LookupTCP finds the process owning an IPv4 TCP socket by local IP/port (and optional remote).
func (pr *ProcessResolver) LookupTCP(localIP net.IP, localPort uint16) ProcessInfo {
	v4 := localIP.To4()
	if v4 == nil {
		return ProcessInfo{Name: "Unknown"}
	}
	wantIP := binary.LittleEndian.Uint32(v4)
	wantPort := uint32(htons(localPort))

	var size uint32
	r, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableOwnerPIDAll,
		0,
	)
	if r != errorInsufficientBuffer || size == 0 {
		return ProcessInfo{Name: "Unknown"}
	}
	// Allocate extra room in case new sockets opened between calls.
	size += 4096
	buf := make([]byte, size)
	r, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableOwnerPIDAll,
		0,
	)
	if r != 0 {
		return ProcessInfo{Name: "Unknown"}
	}
	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	base := uintptr(unsafe.Pointer(&buf[0])) + 4

	var fallbackPID uint32
	for i := uint32(0); i < numEntries; i++ {
		if 4+uintptr(i+1)*rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibTCPRowOwnerPID)(unsafe.Pointer(base + uintptr(i)*rowSize))
		if (row.LocalPort & 0xFFFF) == wantPort {
			if row.LocalAddr == wantIP {
				return pr.ResolvePID(row.OwningPID)
			}
			if row.LocalAddr == 0 {
				fallbackPID = row.OwningPID
			}
		}
	}
	if fallbackPID != 0 {
		return pr.ResolvePID(fallbackPID)
	}
	return ProcessInfo{Name: "Unknown"}
}

// LookupUDP finds the process owning an IPv4 UDP socket by local IP/port.
func (pr *ProcessResolver) LookupUDP(localIP net.IP, localPort uint16) ProcessInfo {
	v4 := localIP.To4()
	if v4 == nil {
		return ProcessInfo{Name: "Unknown"}
	}
	wantIP := binary.LittleEndian.Uint32(v4)
	wantPort := uint32(htons(localPort))

	var size uint32
	r, _, _ := procGetExtendedUdpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		udpTableOwnerPID,
		0,
	)
	if r != errorInsufficientBuffer || size == 0 {
		return ProcessInfo{Name: "Unknown"}
	}
	size += 4096
	buf := make([]byte, size)
	r, _, _ = procGetExtendedUdpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		udpTableOwnerPID,
		0,
	)
	if r != 0 {
		return ProcessInfo{Name: "Unknown"}
	}
	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibUDPRowOwnerPID{})
	base := uintptr(unsafe.Pointer(&buf[0])) + 4

	var fallbackPID uint32
	for i := uint32(0); i < numEntries; i++ {
		if 4+uintptr(i+1)*rowSize > uintptr(len(buf)) {
			break
		}
		row := (*mibUDPRowOwnerPID)(unsafe.Pointer(base + uintptr(i)*rowSize))
		if (row.LocalPort & 0xFFFF) == wantPort {
			if row.LocalAddr == wantIP {
				return pr.ResolvePID(row.OwningPID)
			}
			if row.LocalAddr == 0 {
				fallbackPID = row.OwningPID
			}
		}
	}
	if fallbackPID != 0 {
		return pr.ResolvePID(fallbackPID)
	}
	return ProcessInfo{Name: "Unknown"}
}

// ResolvePID maps a PID to its executable basename and full path.
func (pr *ProcessResolver) ResolvePID(pid uint32) ProcessInfo {
	if pid == 0 {
		return ProcessInfo{PID: 0, Name: "System Idle"}
	}
	if pid == 4 {
		return ProcessInfo{PID: 4, Name: "System"}
	}
	now := time.Now()
	pr.mu.RLock()
	if cp, ok := pr.cache[pid]; ok && now.Before(cp.expiresAt) {
		pr.mu.RUnlock()
		return cp.info
	}
	pr.mu.RUnlock()

	info := ProcessInfo{PID: pid, Name: "Unknown"}
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err == nil {
		defer windows.CloseHandle(handle)
		buf := make([]uint16, 1024)
		sz := uint32(len(buf))
		if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &sz); err == nil && sz > 0 {
			fullPath := windows.UTF16ToString(buf[:sz])
			info.Path = fullPath
			info.Name = filepath.Base(fullPath)
		}
	}

	pr.mu.Lock()
	if len(pr.cache) > 2048 {
		for k, v := range pr.cache {
			if now.After(v.expiresAt) {
				delete(pr.cache, k)
			}
		}
	}
	pr.cache[pid] = cachedProc{info: info, expiresAt: now.Add(10 * time.Second)}
	pr.mu.Unlock()
	return info
}

// PhysicalNICInfo describes the detected real physical internet interface.
type PhysicalNICInfo struct {
	Index uint32
	Name  string
}

// isVirtualAdapterName identifies TUN/VPN/hypervisor adapters that must not be treated as the physical NIC.
func isVirtualAdapterName(name string) bool {
	lower := strings.ToLower(name)
	virtualKeywords := []string{
		"singbox", "wintun", "myproxifier", "clash", "mihomo", "flclash",
		"nekobox", "v2ray", "xray", "tailscale", "wireguard", "zerotier",
		"openvpn", "tap-windows", "vethernet", "hyper-v", "wsl", "vmware",
		"virtualbox", "vbox", "loopback", "teredo", "isatap", "tun",
	}
	for _, kw := range virtualKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

// GetDefaultPhysicalInterface queries Windows routing table & interfaces to find the real physical NIC,
// explicitly skipping virtual TUN adapters like singbox_tun / Clash / Wintun.
func GetDefaultPhysicalInterface() PhysicalNICInfo {
	ifaces, _ := net.Interfaces()
	nameByIdx := make(map[uint32]string, len(ifaces))
	for _, ifc := range ifaces {
		nameByIdx[uint32(ifc.Index)] = ifc.Name
	}

	// 1. Inspect IPv4 default routes (0.0.0.0/0) via GetIpForwardTable, preferring lowest-metric physical NIC.
	if rows := readIPv4ForwardTable(); len(rows) > 0 {
		bestIdx := uint32(0)
		bestMetric := ^uint32(0)
		for _, r := range rows {
			if r.ForwardDest != 0 || r.ForwardMask != 0 {
				continue
			}
			name := nameByIdx[r.ForwardIfIndex]
			if name == "" || isVirtualAdapterName(name) {
				continue
			}
			if r.ForwardMetric1 < bestMetric {
				bestMetric = r.ForwardMetric1
				bestIdx = r.ForwardIfIndex
			}
		}
		if bestIdx != 0 {
			return PhysicalNICInfo{Index: bestIdx, Name: nameByIdx[bestIdx]}
		}
	}

	// 2. Fallback: pick first up, non-loopback, non-virtual interface with an IPv4 address.
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 || isVirtualAdapterName(ifc.Name) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil && !ipNet.IP.IsLoopback() && !ipNet.IP.IsLinkLocalUnicast() {
				return PhysicalNICInfo{Index: uint32(ifc.Index), Name: ifc.Name}
			}
		}
	}

	// 3. Last resort: GetBestInterface(1.1.1.1)
	dest := binary.LittleEndian.Uint32([]byte{1, 1, 1, 1})
	var bestIfIndex uint32
	r, _, _ := procGetBestInterface.Call(
		uintptr(dest),
		uintptr(unsafe.Pointer(&bestIfIndex)),
	)
	if r == 0 && bestIfIndex != 0 {
		return PhysicalNICInfo{Index: bestIfIndex, Name: nameByIdx[bestIfIndex]}
	}
	return PhysicalNICInfo{}
}

// GetDefaultPhysicalInterfaceIndex returns only the interface index of the detected physical NIC.
func GetDefaultPhysicalInterfaceIndex() uint32 {
	return GetDefaultPhysicalInterface().Index
}

// GetLocalProtectedIPs collects local interface IPv4 addresses and default gateway next-hops
// so /32 rule routes never accidentally hijack the local machine or LAN router.
func GetLocalProtectedIPs() map[string]bool {
	protected := make(map[string]bool)
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if v4 := ipNet.IP.To4(); v4 != nil {
					protected[v4.String()] = true
				}
			}
		}
	}
	for _, r := range readIPv4ForwardTable() {
		if r.ForwardDest == 0 && r.ForwardMask == 0 && r.ForwardNextHop != 0 {
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], r.ForwardNextHop)
			protected[net.IP(b[:]).String()] = true
		}
	}
	return protected
}

func readIPv4ForwardTable() []mibIPForwardRow {
	var size uint32
	r, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if r != errorInsufficientBuffer || size == 0 {
		return nil
	}
	size += 1024
	buf := make([]byte, size)
	r, _, _ = procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if r != 0 {
		return nil
	}
	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibIPForwardRow{})
	base := uintptr(unsafe.Pointer(&buf[0])) + 4
	rows := make([]mibIPForwardRow, 0, numEntries)
	for i := uint32(0); i < numEntries; i++ {
		if 4+uintptr(i+1)*rowSize > uintptr(len(buf)) {
			break
		}
		row := *(*mibIPForwardRow)(unsafe.Pointer(base + uintptr(i)*rowSize))
		rows = append(rows, row)
	}
	return rows
}

func htons(p uint16) uint16 {
	return (p << 8) | (p >> 8)
}
