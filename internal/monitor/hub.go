package monitor

import (
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// LogEntry represents one line in the Proxifier live output log.
type LogEntry struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Level     string    `json:"level"`    // info | warn | error | debug
	Category  string    `json:"category"` // system | tunnel | proxy | connection | rule | dns
	Message   string    `json:"message"`
}

// ConnectionInfo represents an active or recently closed connection.
type ConnectionInfo struct {
	ID          int64      `json:"id"`
	PID         uint32     `json:"pid"`
	ProcessName string     `json:"processName"`
	ProcessPath string     `json:"processPath"`
	Protocol    string     `json:"protocol"` // TCP | UDP
	SrcAddr     string     `json:"srcAddr"`
	DstIP       string     `json:"dstIp"`
	DstHost     string     `json:"dstHost"`
	DstPort     uint16     `json:"dstPort"`
	RuleName    string     `json:"ruleName"`
	Action      string     `json:"action"`
	TargetName  string     `json:"targetName"`
	State       string     `json:"state"` // active | closed | blocked | error
	BytesSent   int64      `json:"bytesSent"`
	BytesRecv   int64      `json:"bytesRecv"`
	StartTime   time.Time  `json:"startTime"`
	EndTime     *time.Time `json:"endTime,omitempty"`
	LastError   string     `json:"lastError,omitempty"`

	cancel func()
}

// TunnelStatus reports the live runtime state of a configured SSH tunnel.
type TunnelStatus struct {
	ID             string     `json:"id"`
	Name           string     `json:"name"`
	Host           string     `json:"host"`
	Port           int        `json:"port"`
	Username       string     `json:"username"`
	State                string     `json:"state"` // disconnected | connecting | connected | reconnecting | error
	LocalSocksAddr       string     `json:"localSocksAddr,omitempty"`
	ActiveForwards       []string   `json:"activeForwards,omitempty"`
	ActiveRemoteForwards []string   `json:"activeRemoteForwards,omitempty"`
	ConnectedAt          *time.Time `json:"connectedAt,omitempty"`
	ReconnectCount int        `json:"reconnectCount"`
	ActiveChannels int64      `json:"activeChannels"`
	BytesSent      int64      `json:"bytesSent"`
	BytesRecv      int64      `json:"bytesRecv"`
	LatencyMs      int64      `json:"latencyMs"`
	Fingerprint    string     `json:"fingerprint,omitempty"`
	LastError      string     `json:"lastError,omitempty"`
}

// V2RayStatus reports the live runtime state of the embedded/sidecar Xray-core engine.
type V2RayStatus struct {
	Running        bool       `json:"running"`
	CoreFound      bool       `json:"coreFound"`
	CorePath       string     `json:"corePath,omitempty"`
	PID            uint32     `json:"pid"`
	ActiveNodeID   string     `json:"activeNodeId,omitempty"`
	ActiveNodeName string     `json:"activeNodeName,omitempty"`
	ActiveProtocol string     `json:"activeProtocol,omitempty"`
	ActiveEndpoint string     `json:"activeEndpoint,omitempty"`
	LocalSocksAddr string     `json:"localSocksAddr,omitempty"`
	LocalHTTPAddr  string     `json:"localHttpAddr,omitempty"`
	StartedAt      *time.Time `json:"startedAt,omitempty"`
	LastError      string     `json:"lastError,omitempty"`
}

// TrafficStats holds aggregate throughput & connection counters.
type TrafficStats struct {
	Intercepting      bool  `json:"intercepting"`
	ActiveConnections int   `json:"activeConnections"`
	TotalConnections  int64 `json:"totalConnections"`
	BlockedCount      int64 `json:"blockedCount"`
	TotalBytesSent    int64 `json:"totalBytesSent"`
	TotalBytesRecv    int64 `json:"totalBytesRecv"`
	TxBytesPerSec     int64 `json:"txBytesPerSec"`
	RxBytesPerSec     int64 `json:"rxBytesPerSec"`
	ConnectedTunnels  int   `json:"connectedTunnels"`
	V2RayRunning      bool  `json:"v2rayRunning"`
}

// SpeedPoint is one 1-second sample of global upload/download throughput.
type SpeedPoint struct {
	Timestamp int64 `json:"ts"`
	Tx        int64 `json:"tx"`
	Rx        int64 `json:"rx"`
}

// ProcessTrafficStat summarizes cumulative connections and bytes per process name.
type ProcessTrafficStat struct {
	ProcessName string `json:"processName"`
	Connections int64  `json:"connections"`
	BytesSent   int64  `json:"bytesSent"`
	BytesRecv   int64  `json:"bytesRecv"`
}

// Snapshot is pushed periodically to WebSocket / Wails UI subscribers.
type Snapshot struct {
	Stats        TrafficStats         `json:"stats"`
	Connections  []ConnectionInfo     `json:"connections"`
	Tunnels      []TunnelStatus       `json:"tunnels"`
	V2Ray        V2RayStatus          `json:"v2ray"`
	SpeedHistory []SpeedPoint         `json:"speedHistory,omitempty"`
	TopProcesses []ProcessTrafficStat `json:"topProcesses,omitempty"`
}

// Event is an envelope pushed over the real-time event stream.
type Event struct {
	Type    string      `json:"type"` // "snapshot" | "log"
	Payload interface{} `json:"payload"`
}

// Hub aggregates live connections, logs, tunnel statuses, and bandwidth metrics.
type Hub struct {
	mu           sync.RWMutex
	nextConnID   atomic.Int64
	nextLogID    atomic.Int64
	intercepting atomic.Bool

	active       map[int64]*ConnectionInfo
	history      []ConnectionInfo
	logs         []LogEntry
	tunnels      map[string]TunnelStatus
	v2ray        V2RayStatus
	speedHistory []SpeedPoint
	procStats    map[string]*ProcessTrafficStat

	totalConns   atomic.Int64
	blockedCount atomic.Int64
	totalSent    atomic.Int64
	totalRecv    atomic.Int64
	txRate       atomic.Int64
	rxRate       atomic.Int64

	subMu       sync.RWMutex
	subscribers map[chan Event]struct{}

	stopCh chan struct{}
}

// NewHub creates and starts the monitoring hub.
func NewHub() *Hub {
	h := &Hub{
		active:       make(map[int64]*ConnectionInfo),
		history:      make([]ConnectionInfo, 0, 200),
		logs:         make([]LogEntry, 0, 1000),
		tunnels:      make(map[string]TunnelStatus),
		speedHistory: make([]SpeedPoint, 0, 60),
		procStats:    make(map[string]*ProcessTrafficStat),
		subscribers:  make(map[chan Event]struct{}),
		stopCh:       make(chan struct{}),
	}
	go h.metricsLoop()
	return h
}

// Close stops the background metrics ticker.
func (h *Hub) Close() {
	select {
	case <-h.stopCh:
	default:
		close(h.stopCh)
	}
}

// SetIntercepting updates the global interception flag.
func (h *Hub) SetIntercepting(v bool) {
	h.intercepting.Store(v)
}

// IsIntercepting reports whether transparent interception is active.
func (h *Hub) IsIntercepting() bool {
	return h.intercepting.Load()
}

// Subscribe registers a subscriber channel for live events.
func (h *Hub) Subscribe() chan Event {
	ch := make(chan Event, 64)
	h.subMu.Lock()
	h.subscribers[ch] = struct{}{}
	h.subMu.Unlock()
	return ch
}

// Unsubscribe removes a subscriber channel.
func (h *Hub) Unsubscribe(ch chan Event) {
	h.subMu.Lock()
	delete(h.subscribers, ch)
	h.subMu.Unlock()
}

// Broadcast emits a custom real-time event (e.g. "update_progress", "update_available", "profile_updated")
// to all Wails & WebSocket subscribers.
func (h *Hub) Broadcast(evType string, payload interface{}) {
	h.broadcast(Event{Type: evType, Payload: payload})
}

func (h *Hub) broadcast(ev Event) {
	h.subMu.RLock()
	defer h.subMu.RUnlock()
	for ch := range h.subscribers {
		select {
		case ch <- ev:
		default:
			// Drop if slow consumer; next snapshot will reconcile state.
		}
	}
}

// Log appends a log entry and broadcasts it.
func (h *Hub) Log(level, category, format string, args ...interface{}) {
	entry := LogEntry{
		ID:        h.nextLogID.Add(1),
		Timestamp: time.Now(),
		Level:     level,
		Category:  category,
		Message:   fmt.Sprintf(format, args...),
	}
	h.mu.Lock()
	const maxLogs = 1500
	if len(h.logs) >= maxLogs {
		copy(h.logs, h.logs[100:])
		h.logs = h.logs[:len(h.logs)-100]
	}
	h.logs = append(h.logs, entry)
	h.mu.Unlock()

	h.broadcast(Event{Type: "log", Payload: entry})
}

// GetLogs returns the most recent n log entries (or all if n <= 0).
func (h *Hub) GetLogs(n int) []LogEntry {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if n <= 0 || n >= len(h.logs) {
		out := make([]LogEntry, len(h.logs))
		copy(out, h.logs)
		return out
	}
	out := make([]LogEntry, n)
	copy(out, h.logs[len(h.logs)-n:])
	return out
}

// ClearLogs removes all buffered log entries.
func (h *Hub) ClearLogs() {
	h.mu.Lock()
	h.logs = h.logs[:0]
	h.mu.Unlock()
}

// StartConnection registers a new active connection and returns its ID.
func (h *Hub) StartConnection(info ConnectionInfo, cancel func()) int64 {
	id := h.nextConnID.Add(1)
	info.ID = id
	if info.StartTime.IsZero() {
		info.StartTime = time.Now()
	}
	if info.State == "" {
		info.State = "active"
	}
	info.cancel = cancel

	h.totalConns.Add(1)
	if info.State == "blocked" {
		h.blockedCount.Add(1)
		now := time.Now()
		info.EndTime = &now
		h.mu.Lock()
		h.appendHistoryLocked(info)
		h.mu.Unlock()
		return id
	}

	h.mu.Lock()
	h.active[id] = &info
	if info.ProcessName != "" {
		ps, ok := h.procStats[info.ProcessName]
		if !ok {
			ps = &ProcessTrafficStat{ProcessName: info.ProcessName}
			h.procStats[info.ProcessName] = ps
		}
		ps.Connections++
	}
	h.mu.Unlock()
	return id
}

// UpdateConnectionMeta updates host/rule/target details after SNI/Host sniffing.
func (h *Hub) UpdateConnectionMeta(id int64, dstHost, ruleName, action, targetName string) {
	h.mu.Lock()
	if c, ok := h.active[id]; ok {
		if dstHost != "" {
			c.DstHost = dstHost
		}
		if ruleName != "" {
			c.RuleName = ruleName
		}
		if action != "" {
			c.Action = action
		}
		if targetName != "" {
			c.TargetName = targetName
		}
	}
	h.mu.Unlock()
}

// AddConnectionTraffic records sent/received bytes for a connection.
func (h *Hub) AddConnectionTraffic(id int64, sent, recv int64) {
	if sent > 0 {
		h.totalSent.Add(sent)
	}
	if recv > 0 {
		h.totalRecv.Add(recv)
	}
	h.mu.Lock()
	if c, ok := h.active[id]; ok {
		c.BytesSent += sent
		c.BytesRecv += recv
		if c.ProcessName != "" {
			ps, pok := h.procStats[c.ProcessName]
			if !pok {
				ps = &ProcessTrafficStat{ProcessName: c.ProcessName}
				h.procStats[c.ProcessName] = ps
			}
			ps.BytesSent += sent
			ps.BytesRecv += recv
		}
	}
	h.mu.Unlock()
}

// AddGlobalTraffic records bytes for non-connection-tracked streams (e.g. local SOCKS5 port).
func (h *Hub) AddGlobalTraffic(sent, recv int64) {
	if sent > 0 {
		h.totalSent.Add(sent)
	}
	if recv > 0 {
		h.totalRecv.Add(recv)
	}
}

// FinishConnection marks an active connection as closed/error/blocked and moves it to history.
func (h *Hub) FinishConnection(id int64, state string, errMsg string) {
	h.mu.Lock()
	c, ok := h.active[id]
	if ok {
		delete(h.active, id)
		now := time.Now()
		c.EndTime = &now
		if state == "" {
			state = "closed"
		}
		c.State = state
		c.LastError = errMsg
		c.cancel = nil
		if state == "blocked" {
			h.blockedCount.Add(1)
		}
		h.appendHistoryLocked(*c)
	}
	h.mu.Unlock()
}

// KillConnection terminates an active connection if possible.
func (h *Hub) KillConnection(id int64) bool {
	h.mu.RLock()
	var cancel func()
	if c, ok := h.active[id]; ok {
		cancel = c.cancel
	}
	h.mu.RUnlock()
	if cancel != nil {
		cancel()
		return true
	}
	return false
}

// ClearHistory clears closed connections from the connection table.
func (h *Hub) ClearHistory() {
	h.mu.Lock()
	h.history = h.history[:0]
	h.mu.Unlock()
}

func (h *Hub) appendHistoryLocked(info ConnectionInfo) {
	const maxHistory = 200
	if len(h.history) >= maxHistory {
		copy(h.history, h.history[20:])
		h.history = h.history[:len(h.history)-20]
	}
	h.history = append(h.history, info)
}

// SetTunnelStatus updates the live status of a tunnel.
func (h *Hub) SetTunnelStatus(st TunnelStatus) {
	h.mu.Lock()
	h.tunnels[st.ID] = st
	h.mu.Unlock()
}

// RemoveTunnelStatus removes a deleted tunnel from the status table.
func (h *Hub) RemoveTunnelStatus(id string) {
	h.mu.Lock()
	delete(h.tunnels, id)
	h.mu.Unlock()
}

// SetV2RayStatus updates the live status of the managed Xray/V2Ray core.
func (h *Hub) SetV2RayStatus(st V2RayStatus) {
	h.mu.Lock()
	h.v2ray = st
	h.mu.Unlock()
}

// Snapshot builds a point-in-time Snapshot of connections, tunnels, and stats.
func (h *Hub) Snapshot() Snapshot {
	h.mu.RLock()
	conns := make([]ConnectionInfo, 0, len(h.active)+len(h.history))
	for _, c := range h.active {
		cp := *c
		cp.cancel = nil
		conns = append(conns, cp)
	}
	activeCount := len(h.active)
	for i := len(h.history) - 1; i >= 0; i-- {
		conns = append(conns, h.history[i])
	}

	tunnels := make([]TunnelStatus, 0, len(h.tunnels))
	connectedTunnels := 0
	for _, t := range h.tunnels {
		tunnels = append(tunnels, t)
		if t.State == "connected" {
			connectedTunnels++
		}
	}
	v2st := h.v2ray
	speedHist := make([]SpeedPoint, len(h.speedHistory))
	copy(speedHist, h.speedHistory)
	topProcs := make([]ProcessTrafficStat, 0, len(h.procStats))
	for _, ps := range h.procStats {
		topProcs = append(topProcs, *ps)
	}
	h.mu.RUnlock()

	sort.Slice(topProcs, func(i, j int) bool {
		ti := topProcs[i].BytesSent + topProcs[i].BytesRecv
		tj := topProcs[j].BytesSent + topProcs[j].BytesRecv
		if ti != tj {
			return ti > tj
		}
		return topProcs[i].Connections > topProcs[j].Connections
	})
	if len(topProcs) > 8 {
		topProcs = topProcs[:8]
	}

	sort.Slice(conns, func(i, j int) bool {
		if (conns[i].State == "active") != (conns[j].State == "active") {
			return conns[i].State == "active"
		}
		return conns[i].ID > conns[j].ID
	})
	sort.Slice(tunnels, func(i, j int) bool {
		return tunnels[i].Name < tunnels[j].Name
	})

	return Snapshot{
		Stats: TrafficStats{
			Intercepting:      h.intercepting.Load(),
			ActiveConnections: activeCount,
			TotalConnections:  h.totalConns.Load(),
			BlockedCount:      h.blockedCount.Load(),
			TotalBytesSent:    h.totalSent.Load(),
			TotalBytesRecv:    h.totalRecv.Load(),
			TxBytesPerSec:     h.txRate.Load(),
			RxBytesPerSec:     h.rxRate.Load(),
			ConnectedTunnels:  connectedTunnels,
			V2RayRunning:      v2st.Running,
		},
		Connections:  conns,
		Tunnels:      tunnels,
		V2Ray:        v2st,
		SpeedHistory: speedHist,
		TopProcesses: topProcs,
	}
}

func (h *Hub) metricsLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	var prevSent, prevRecv int64
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			curSent := h.totalSent.Load()
			curRecv := h.totalRecv.Load()
			tx := curSent - prevSent
			rx := curRecv - prevRecv
			h.txRate.Store(tx)
			h.rxRate.Store(rx)
			prevSent = curSent
			prevRecv = curRecv

			h.mu.Lock()
			if len(h.speedHistory) >= 60 {
				copy(h.speedHistory, h.speedHistory[1:])
				h.speedHistory = h.speedHistory[:59]
			}
			h.speedHistory = append(h.speedHistory, SpeedPoint{
				Timestamp: time.Now().Unix(),
				Tx:        tx,
				Rx:        rx,
			})
			h.mu.Unlock()

			h.broadcast(Event{Type: "snapshot", Payload: h.Snapshot()})
		}
	}
}
