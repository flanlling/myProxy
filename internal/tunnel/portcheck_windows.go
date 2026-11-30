//go:build windows

package tunnel

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"myproxifier/internal/config"
)

// PortConflict describes a local TCP port required by an SSH tunnel that is currently bound by another process.
type PortConflict struct {
	Port        int    `json:"port"`
	BindAddr    string `json:"bindAddr"`
	PID         uint32 `json:"pid"`
	ProcessName string `json:"processName"`
}

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

var (
	modIPHLPAPI             = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIPHLPAPI.NewProc("GetExtendedTcpTable")
)

// CheckPortConflicts inspects Windows listening TCP sockets and reports any -D or -L port
// already occupied by another process (excluding the current MyProxifier process).
func CheckPortConflicts(cfg config.TunnelConfig) []PortConflict {
	wanted := make(map[int]string)
	if cfg.ExposeLocalSocks && cfg.LocalSocksAddr != "" {
		if host, portStr, err := net.SplitHostPort(cfg.LocalSocksAddr); err == nil {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
				wanted[p] = host
			}
		}
	}
	for _, fw := range cfg.LocalForwards {
		if fw.LocalPort > 0 {
			bind := fw.BindAddr
			if bind == "" {
				bind = "127.0.0.1"
			}
			wanted[fw.LocalPort] = bind
		}
	}
	if len(wanted) == 0 {
		return []PortConflict{}
	}

	listeners := listListeningTCPv4()
	selfPID := uint32(os.Getpid())
	conflicts := make([]PortConflict, 0)
	seenPort := make(map[int]bool)

	for _, row := range listeners {
		port := int(ntohs(uint16(row.LocalPort)))
		bindAddr, need := wanted[port]
		if !need || seenPort[port] || row.OwningPID == selfPID || row.OwningPID == 0 {
			continue
		}
		seenPort[port] = true
		conflicts = append(conflicts, PortConflict{
			Port:        port,
			BindAddr:    bindAddr,
			PID:         row.OwningPID,
			ProcessName: lookupProcessName(row.OwningPID),
		})
	}
	return conflicts
}

func listListeningTCPv4() []mibTCPRowOwnerPID {
	const (
		afInet                  = 2
		tcpTableOwnerPIDListen  = 3
	)
	var size uint32
	_, _, _ = procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDListen, 0)
	if size == 0 {
		return nil
	}
	buf := make([]byte, size)
	ret, _, _ := procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afInet,
		tcpTableOwnerPIDListen,
		0,
	)
	if ret != 0 {
		return nil
	}
	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	if count == 0 {
		return nil
	}
	rowSize := unsafe.Sizeof(mibTCPRowOwnerPID{})
	if uintptr(len(buf)) < 4+uintptr(count)*rowSize {
		return nil
	}
	rows := make([]mibTCPRowOwnerPID, count)
	base := uintptr(unsafe.Pointer(&buf[4]))
	for i := uint32(0); i < count; i++ {
		rows[i] = *(*mibTCPRowOwnerPID)(unsafe.Pointer(base + uintptr(i)*rowSize))
	}
	return rows
}

func ntohs(v uint16) uint16 {
	return (v>>8)&0xff | (v&0xff)<<8
}

func lookupProcessName(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "unknown"
	}
	defer windows.CloseHandle(h)
	var buf [windows.MAX_PATH]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "unknown"
	}
	full := windows.UTF16ToString(buf[:size])
	name := filepath.Base(strings.TrimSpace(full))
	if name == "" {
		return "unknown"
	}
	return name
}
