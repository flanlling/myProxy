package api

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/websocket"

	"myproxifier/internal/app"
	"myproxifier/internal/config"
	"myproxifier/internal/updater"
)

// Server exposes the Service over HTTP JSON + WebSocket (and optionally serves embedded UI assets)
// for headless/web mode or local browser debugging.
type Server struct {
	svc      *app.Service
	srv      *http.Server
	upgrader websocket.Upgrader
}

// NewServer constructs an HTTP/WebSocket API server.
func NewServer(addr string, svc *app.Service, staticAssets fs.FS) *Server {
	s := &Server{
		svc: svc,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/system", s.handleSystem)
	mux.HandleFunc("/api/autostart", s.handleAutoStart)
	mux.HandleFunc("/api/sysproxy", s.handleSysProxy)
	mux.HandleFunc("/pac.js", s.handlePAC)
	mux.HandleFunc("/api/profiles", s.handleNamedProfiles)
	mux.HandleFunc("/api/profiles/switch", s.handleSwitchProfile)
	mux.HandleFunc("/api/processes", s.handleRunningProcesses)
	mux.HandleFunc("/api/diagnostics", s.handleDiagnostics)
	mux.HandleFunc("/api/window/show", s.handleShowWindow)
	mux.HandleFunc("/api/sync/push", s.handleSyncPush)
	mux.HandleFunc("/api/sync/pull", s.handleSyncPull)
	mux.HandleFunc("/api/interception/toggle", s.handleToggleInterception)
	mux.HandleFunc("/api/profile", s.handleProfile)
	mux.HandleFunc("/api/profile/export", s.handleExportProfile)
	mux.HandleFunc("/api/profile/import", s.handleImportProfile)
	mux.HandleFunc("/api/profile/reload", s.handleReloadProfile)
	mux.HandleFunc("/api/update/check", s.handleCheckUpdate)
	mux.HandleFunc("/api/update/apply", s.handleApplyUpdate)
	mux.HandleFunc("/api/update/geo", s.handleUpdateGeo)
	mux.HandleFunc("/api/general", s.handleGeneral)
	mux.HandleFunc("/api/proxies", s.handleProxies)
	mux.HandleFunc("/api/proxies/test", s.handleTestProxy)
	mux.HandleFunc("/api/tunnels", s.handleTunnels)
	mux.HandleFunc("/api/tunnels/action", s.handleTunnelAction)
	mux.HandleFunc("/api/tunnels/test", s.handleTestTunnel)
	mux.HandleFunc("/api/tunnels/parse", s.handleParseSSH)
	mux.HandleFunc("/api/tunnels/import-ssh-config", s.handleImportSSHConfig)
	mux.HandleFunc("/api/tunnels/conflicts", s.handleTunnelConflicts)
	mux.HandleFunc("/api/tunnels/group", s.handleTunnelGroup)
	mux.HandleFunc("/api/v2ray/settings", s.handleV2RaySettings)
	mux.HandleFunc("/api/v2ray/failover", s.handleV2RayFailover)
	mux.HandleFunc("/api/v2ray/allow-lan", s.handleV2RayAllowLAN)
	mux.HandleFunc("/api/lan-ips", s.handleLANIPs)
	mux.HandleFunc("/api/v2ray/nodes", s.handleV2RayNodes)
	mux.HandleFunc("/api/v2ray/import", s.handleV2RayImport)
	mux.HandleFunc("/api/v2ray/export", s.handleV2RayExport)
	mux.HandleFunc("/api/v2ray/subs", s.handleV2RaySubs)
	mux.HandleFunc("/api/v2ray/subs/refresh", s.handleV2RaySubRefresh)
	mux.HandleFunc("/api/v2ray/action", s.handleV2RayAction)
	mux.HandleFunc("/api/v2ray/test", s.handleV2RayTest)
	mux.HandleFunc("/api/v2ray/test-all", s.handleV2RayTestAll)
	mux.HandleFunc("/api/v2ray/test-real", s.handleV2RayTestReal)
	mux.HandleFunc("/api/v2ray/test-all-real", s.handleV2RayTestAllReal)
	mux.HandleFunc("/api/v2ray/select-fastest", s.handleV2RaySelectFastest)
	mux.HandleFunc("/api/routing/preset", s.handleRoutingPreset)
	mux.HandleFunc("/api/rules", s.handleRules)
	mux.HandleFunc("/api/rules/reorder", s.handleReorderRules)
	mux.HandleFunc("/api/snapshot", s.handleSnapshot)
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/connections/kill", s.handleKillConn)
	mux.HandleFunc("/api/connections/clear", s.handleClearHistory)
	mux.HandleFunc("/api/ws", s.handleWS)

	if staticAssets != nil {
		mux.Handle("/", http.FileServer(http.FS(staticAssets)))
	}

	s.srv = &http.Server{
		Addr:              addr,
		Handler:           corsMiddleware(mux),
		ReadHeaderTimeout: 10 * time.Second,
	}
	return s
}

// Start runs the HTTP server in a background goroutine.
func (s *Server) Start() {
	go func() {
		_ = s.srv.ListenAndServe()
	}()
}

// Close shuts down the HTTP server gracefully.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

func (s *Server) handleSystem(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.GetSystemInfo())
}

func (s *Server) handleAutoStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.SetAutoStart(body.Enabled)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleSysProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]string{"mode": s.svc.GetSystemProxyMode()})
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.SetSystemProxyMode(req.Mode)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handlePAC(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(s.svc.GetPACScript()))
}

func (s *Server) handleNamedProfiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.svc.ListNamedProfiles())
	case http.MethodPost:
		var req struct {
			Name string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		list, err := s.svc.SaveNamedProfile(req.Name)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, list)
	case http.MethodDelete:
		name := r.URL.Query().Get("name")
		list, err := s.svc.DeleteNamedProfile(name)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, list)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSwitchProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.SwitchNamedProfile(req.Name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleRunningProcesses(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.ListRunningProcesses())
}

func (s *Server) handleDiagnostics(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.RunNetworkDiagnostics())
}

func (s *Server) handleShowWindow(w http.ResponseWriter, r *http.Request) {
	s.svc.ShowWindow()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSyncPush(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg config.WebDAVSyncConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if err := s.svc.PushCloudSync(cfg); err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSyncPull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var cfg config.WebDAVSyncConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.PullCloudSync(cfg)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleToggleInterception(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	on, err := s.svc.ToggleInterception()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]interface{}{"intercepting": on, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"intercepting": on})
}

func (s *Server) handleProfile(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.GetProfile())
}

func (s *Server) handleReloadProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, err := s.svc.ReloadProfileFromDisk()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleCheckUpdate(w http.ResponseWriter, r *http.Request) {
	info, err := s.svc.CheckForUpdates()
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleApplyUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var info updater.UpdateInfo
	_ = json.NewDecoder(r.Body).Decode(&info)
	if err := s.svc.ApplyAppUpdate(info); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleUpdateGeo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	res, err := s.svc.UpdateGeoData()
	if err != nil {
		writeErr(w, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleExportProfile(w http.ResponseWriter, r *http.Request) {
	includeSecrets := r.URL.Query().Get("secrets") == "1" || r.URL.Query().Get("secrets") == "true"
	yamlText, err := s.svc.ExportProfileYAML(includeSecrets)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-yaml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="myproxifier-profile.yaml"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(yamlText))
}

func (s *Server) handleImportProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		YAML string `json:"yaml"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.ImportProfileYAML(req.YAML)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleV2RaySettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AutoStart      bool   `json:"autoStart"`
		CorePath       string `json:"corePath"`
		LocalSocksAddr string `json:"localSocksAddr"`
		LocalHTTPAddr  string `json:"localHttpAddr"`
		BypassCN       bool   `json:"bypassCn"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.SaveV2RaySettings(req.AutoStart, req.CorePath, req.LocalSocksAddr, req.LocalHTTPAddr, req.BypassCN)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleV2RayNodes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var node config.V2RayNode
		if err := json.NewDecoder(r.Body).Decode(&node); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		p, err := s.svc.SaveV2RayNode(node)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		p, err := s.svc.DeleteV2RayNode(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleV2RayImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Raw string `json:"raw"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	res, err := s.svc.ImportV2RayLinks(req.Raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleV2RayExport(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	text, err := s.svc.ExportV2RayLinks(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"links": text})
}

func (s *Server) handleV2RaySubs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var sub config.V2RaySubscription
		if err := json.NewDecoder(r.Body).Decode(&sub); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		p, err := s.svc.SaveV2RaySubscription(sub)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		p, err := s.svc.DeleteV2RaySubscription(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleV2RaySubRefresh(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	res, err := s.svc.RefreshV2RaySubscription(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleV2RayAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // start | stop
		NodeID string `json:"nodeId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	if req.Action == "stop" {
		if err := s.svc.StopV2Ray(); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, s.svc.GetProfile())
		return
	}
	p, err := s.svc.StartV2Ray(req.NodeID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleV2RayTest(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	writeJSON(w, http.StatusOK, s.svc.TestV2RayNode(id))
}

func (s *Server) handleV2RayTestAll(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.TestAllV2RayNodes())
}

func (s *Server) handleV2RayTestReal(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	writeJSON(w, http.StatusOK, s.svc.TestV2RayNodeReal(id))
}

func (s *Server) handleV2RayTestAllReal(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.TestAllV2RayNodesReal())
}

func (s *Server) handleV2RaySelectFastest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	p, err := s.svc.SelectFastestV2RayNode()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleV2RayFailover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		AutoFailover        bool   `json:"autoFailover"`
		FailoverIntervalSec int    `json:"failoverIntervalSec"`
		LatencyTestURL      string `json:"latencyTestUrl"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.SaveV2RayFailoverSettings(req.AutoFailover, req.FailoverIntervalSec, req.LatencyTestURL)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleV2RayAllowLAN(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Allow bool `json:"allow"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.SetV2RayAllowLAN(req.Allow)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleLANIPs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.GetLANAddresses())
}

func (s *Server) handleRoutingPreset(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]string{"preset": s.svc.GetRoutingPreset()})
		return
	}
	var req struct {
		Preset string `json:"preset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.ApplyRoutingPreset(req.Preset)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleGeneral(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var g config.GeneralConfig
	if err := json.NewDecoder(r.Body).Decode(&g); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.UpdateGeneral(g)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleProxies(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var item config.ProxyConfig
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		p, err := s.svc.SaveProxy(item)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		p, err := s.svc.DeleteProxy(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleTestProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy  config.ProxyConfig `json:"proxy"`
		Target string             `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, s.svc.TestProxy(req.Proxy, req.Target))
}

func (s *Server) handleTunnels(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var item config.TunnelConfig
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		p, err := s.svc.SaveTunnel(item)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		p, err := s.svc.DeleteTunnel(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleTunnelAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"` // connect | disconnect
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var err error
	if req.Action == "connect" {
		err = s.svc.ConnectTunnel(req.ID)
	} else {
		err = s.svc.DisconnectTunnel(req.ID)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleTestTunnel(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Tunnel config.TunnelConfig `json:"tunnel"`
		Target string              `json:"target"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, s.svc.TestTunnel(req.Tunnel, req.Target))
}

func (s *Server) handleParseSSH(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Command string `json:"command"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	cfg, err := s.svc.ParseSSHCommand(req.Command)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

func (s *Server) handleImportSSHConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Path string `json:"path"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	res, err := s.svc.ImportOpenSSHConfig(req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTunnelConflicts(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	writeJSON(w, http.StatusOK, s.svc.CheckTunnelPortConflicts(id))
}

func (s *Server) handleTunnelGroup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Group  string `json:"group"`
		Action string `json:"action"` // start | stop
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	var err error
	if req.Action == "start" {
		err = s.svc.StartTunnelGroup(req.Group)
	} else {
		err = s.svc.StopTunnelGroup(req.Group)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var item config.RuleConfig
		if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		p, err := s.svc.SaveRule(item)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		p, err := s.svc.DeleteRule(id)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, p)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleReorderRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, err)
		return
	}
	p, err := s.svc.ReorderRules(req.IDs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.svc.GetSnapshot())
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		s.svc.ClearLogs()
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, http.StatusOK, s.svc.GetLogs(limit))
}

func (s *Server) handleKillConn(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	writeJSON(w, http.StatusOK, map[string]bool{"killed": s.svc.KillConnection(id)})
}

func (s *Server) handleClearHistory(w http.ResponseWriter, r *http.Request) {
	s.svc.ClearConnectionHistory()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	// Send initial snapshot immediately
	_ = conn.WriteJSON(map[string]interface{}{
		"type":    "snapshot",
		"payload": s.svc.GetSnapshot(),
	})

	sub := s.svc.Hub().Subscribe()
	defer s.svc.Hub().Unsubscribe(sub)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()

	for {
		select {
		case <-done:
			return
		case ev := <-sub:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := conn.WriteJSON(ev); err != nil {
				return
			}
		}
	}
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}
