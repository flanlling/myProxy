import type {
  CheckResult,
  DiagnosticReport,
  GeneralConfig,
  GeoUpdateResult,
  ImportNodesResult,
  ImportTunnelsResult,
  LogEntry,
  PortConflict,
  Profile,
  ProxyConfig,
  RuleConfig,
  RunningProcess,
  Snapshot,
  SystemInfo,
  TunnelConfig,
  UpdateInfo,
  UpdateProgress,
  V2RayNode,
  V2RaySubscription,
  WebDAVSyncConfig,
} from './types';

declare global {
  interface Window {
    go?: {
      app?: {
        Service?: Record<string, (...args: any[]) => Promise<any>>;
      };
    };
    runtime?: {
      EventsOn?: (event: string, cb: (...args: any[]) => void) => () => void;
    };
  }
}

export const isWails = (): boolean => Boolean(window.go?.app?.Service);

function wailsSvc() {
  return window.go?.app?.Service;
}

async function httpJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...init,
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  getSystemInfo(): Promise<SystemInfo> {
    if (isWails()) return wailsSvc()!.GetSystemInfo();
    return httpJson('/api/system');
  },
  setAutoStart(enabled: boolean): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SetAutoStart(enabled);
    return httpJson('/api/autostart', {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    });
  },
  checkForUpdates(): Promise<UpdateInfo> {
    if (isWails()) return wailsSvc()!.CheckForUpdates();
    return httpJson('/api/update/check');
  },
  applyAppUpdate(info: UpdateInfo): Promise<void> {
    if (isWails()) return wailsSvc()!.ApplyAppUpdate(info);
    return httpJson('/api/update/apply', {
      method: 'POST',
      body: JSON.stringify(info),
    });
  },
  updateGeoData(): Promise<GeoUpdateResult> {
    if (isWails()) return wailsSvc()!.UpdateGeoData();
    return httpJson('/api/update/geo', { method: 'POST' });
  },
  reloadProfileFromDisk(): Promise<Profile> {
    if (isWails()) return wailsSvc()!.ReloadProfileFromDisk();
    return httpJson('/api/profile/reload', { method: 'POST' });
  },
  setSystemProxyMode(mode: 'off' | 'global' | 'pac'): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SetSystemProxyMode(mode);
    return httpJson('/api/sysproxy', {
      method: 'POST',
      body: JSON.stringify({ mode }),
    });
  },
  listNamedProfiles(): Promise<string[]> {
    if (isWails()) return wailsSvc()!.ListNamedProfiles();
    return httpJson('/api/profiles');
  },
  saveNamedProfile(name: string): Promise<string[]> {
    if (isWails()) return wailsSvc()!.SaveNamedProfile(name);
    return httpJson('/api/profiles', {
      method: 'POST',
      body: JSON.stringify({ name }),
    });
  },
  switchNamedProfile(name: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SwitchNamedProfile(name);
    return httpJson('/api/profiles/switch', {
      method: 'POST',
      body: JSON.stringify({ name }),
    });
  },
  deleteNamedProfile(name: string): Promise<string[]> {
    if (isWails()) return wailsSvc()!.DeleteNamedProfile(name);
    return httpJson(`/api/profiles?name=${encodeURIComponent(name)}`, { method: 'DELETE' });
  },
  listRunningProcesses(): Promise<RunningProcess[]> {
    if (isWails()) return wailsSvc()!.ListRunningProcesses();
    return httpJson('/api/processes');
  },
  runNetworkDiagnostics(): Promise<DiagnosticReport> {
    if (isWails()) return wailsSvc()!.RunNetworkDiagnostics();
    return httpJson('/api/diagnostics');
  },
  pushCloudSync(cfg: WebDAVSyncConfig): Promise<void> {
    if (isWails()) return wailsSvc()!.PushCloudSync(cfg);
    return httpJson('/api/sync/push', {
      method: 'POST',
      body: JSON.stringify(cfg),
    });
  },
  pullCloudSync(cfg: WebDAVSyncConfig): Promise<Profile> {
    if (isWails()) return wailsSvc()!.PullCloudSync(cfg);
    return httpJson('/api/sync/pull', {
      method: 'POST',
      body: JSON.stringify(cfg),
    });
  },
  toggleInterception(): Promise<{ intercepting: boolean }> {
    if (isWails()) {
      return wailsSvc()!.ToggleInterception().then((on: boolean) => ({ intercepting: on }));
    }
    return httpJson('/api/interception/toggle', { method: 'POST' });
  },
  getProfile(): Promise<Profile> {
    if (isWails()) return wailsSvc()!.GetProfile();
    return httpJson('/api/profile');
  },
  updateGeneral(g: GeneralConfig): Promise<Profile> {
    if (isWails()) return wailsSvc()!.UpdateGeneral(g);
    return httpJson('/api/general', { method: 'POST', body: JSON.stringify(g) });
  },
  saveProxy(p: ProxyConfig): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SaveProxy(p);
    return httpJson('/api/proxies', { method: 'POST', body: JSON.stringify(p) });
  },
  deleteProxy(id: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.DeleteProxy(id);
    return httpJson(`/api/proxies?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  testProxy(proxy: ProxyConfig, target = 'www.google.com:80'): Promise<CheckResult> {
    if (isWails()) return wailsSvc()!.TestProxy(proxy, target);
    return httpJson('/api/proxies/test', {
      method: 'POST',
      body: JSON.stringify({ proxy, target }),
    });
  },
  saveTunnel(t: TunnelConfig): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SaveTunnel(t);
    return httpJson('/api/tunnels', { method: 'POST', body: JSON.stringify(t) });
  },
  deleteTunnel(id: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.DeleteTunnel(id);
    return httpJson(`/api/tunnels?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  connectTunnel(id: string): Promise<void> {
    if (isWails()) return wailsSvc()!.ConnectTunnel(id);
    return httpJson('/api/tunnels/action', {
      method: 'POST',
      body: JSON.stringify({ id, action: 'connect' }),
    });
  },
  disconnectTunnel(id: string): Promise<void> {
    if (isWails()) return wailsSvc()!.DisconnectTunnel(id);
    return httpJson('/api/tunnels/action', {
      method: 'POST',
      body: JSON.stringify({ id, action: 'disconnect' }),
    });
  },
  testTunnel(tunnel: TunnelConfig, target = ''): Promise<CheckResult> {
    if (isWails()) return wailsSvc()!.TestTunnel(tunnel, target);
    return httpJson('/api/tunnels/test', {
      method: 'POST',
      body: JSON.stringify({ tunnel, target }),
    });
  },
  parseSSHCommand(command: string): Promise<TunnelConfig> {
    if (isWails()) return wailsSvc()!.ParseSSHCommand(command);
    return httpJson('/api/tunnels/parse', {
      method: 'POST',
      body: JSON.stringify({ command }),
    });
  },
  importSSHFile(): Promise<TunnelConfig> {
    if (isWails()) return wailsSvc()!.ImportSSHFile();
    return Promise.reject(new Error('浏览器模式请粘贴 SSH 命令或脚本内容进行解析'));
  },
  importOpenSSHConfig(customPath = ''): Promise<ImportTunnelsResult> {
    if (isWails()) return wailsSvc()!.ImportOpenSSHConfig(customPath);
    return httpJson('/api/tunnels/import-ssh-config', {
      method: 'POST',
      body: JSON.stringify({ path: customPath }),
    });
  },
  checkTunnelPortConflicts(id: string): Promise<PortConflict[]> {
    if (isWails()) return wailsSvc()!.CheckTunnelPortConflicts(id);
    return httpJson(`/api/tunnels/conflicts?id=${encodeURIComponent(id)}`);
  },
  startTunnelGroup(group: string): Promise<void> {
    if (isWails()) return wailsSvc()!.StartTunnelGroup(group);
    return httpJson('/api/tunnels/group', {
      method: 'POST',
      body: JSON.stringify({ group, action: 'start' }),
    });
  },
  stopTunnelGroup(group: string): Promise<void> {
    if (isWails()) return wailsSvc()!.StopTunnelGroup(group);
    return httpJson('/api/tunnels/group', {
      method: 'POST',
      body: JSON.stringify({ group, action: 'stop' }),
    });
  },
  pickFile(title: string, pattern: string): Promise<string> {
    if (isWails()) return wailsSvc()!.PickFile(title, pattern);
    return Promise.reject(new Error('浏览器模式请手动输入路径'));
  },
  saveRule(r: RuleConfig): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SaveRule(r);
    return httpJson('/api/rules', { method: 'POST', body: JSON.stringify(r) });
  },
  deleteRule(id: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.DeleteRule(id);
    return httpJson(`/api/rules?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  reorderRules(ids: string[]): Promise<Profile> {
    if (isWails()) return wailsSvc()!.ReorderRules(ids);
    return httpJson('/api/rules/reorder', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    });
  },
  exportProfileYAML(includeSecrets = true): Promise<string> {
    if (isWails()) return wailsSvc()!.ExportProfileYAML(includeSecrets);
    return fetch(`/api/profile/export?secrets=${includeSecrets ? '1' : '0'}`).then(async (r) => {
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      return r.text();
    });
  },
  importProfileYAML(yamlText: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.ImportProfileYAML(yamlText);
    return httpJson('/api/profile/import', {
      method: 'POST',
      body: JSON.stringify({ yaml: yamlText }),
    });
  },
  exportProfileDialog(includeSecrets = true): Promise<string> {
    if (isWails()) return wailsSvc()!.ExportProfileDialog(includeSecrets);
    return Promise.reject(new Error('浏览器模式请使用下载备份文件'));
  },
  importProfileDialog(): Promise<Profile> {
    if (isWails()) return wailsSvc()!.ImportProfileDialog();
    return Promise.reject(new Error('浏览器模式请使用上传 YAML 文件'));
  },
  // --- V2Ray / Xray APIs ---
  saveV2RaySettings(
    autoStart: boolean,
    corePath: string,
    localSocksAddr: string,
    localHttpAddr: string,
    bypassCn: boolean
  ): Promise<Profile> {
    if (isWails()) {
      return wailsSvc()!.SaveV2RaySettings(autoStart, corePath, localSocksAddr, localHttpAddr, bypassCn);
    }
    return httpJson('/api/v2ray/settings', {
      method: 'POST',
      body: JSON.stringify({ autoStart, corePath, localSocksAddr, localHttpAddr, bypassCn }),
    });
  },
  saveV2RayNode(node: V2RayNode): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SaveV2RayNode(node);
    return httpJson('/api/v2ray/nodes', { method: 'POST', body: JSON.stringify(node) });
  },
  deleteV2RayNode(id: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.DeleteV2RayNode(id);
    return httpJson(`/api/v2ray/nodes?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  importV2RayLinks(raw: string): Promise<ImportNodesResult> {
    if (isWails()) return wailsSvc()!.ImportV2RayLinks(raw);
    return httpJson('/api/v2ray/import', { method: 'POST', body: JSON.stringify({ raw }) });
  },
  importV2RayFile(): Promise<ImportNodesResult> {
    if (isWails()) return wailsSvc()!.ImportV2RayFile();
    return Promise.reject(new Error('浏览器模式请粘贴分享链接或 JSON 内容'));
  },
  exportV2RayLinks(nodeId = ''): Promise<string> {
    if (isWails()) return wailsSvc()!.ExportV2RayLinks(nodeId);
    return httpJson<{ links: string }>(`/api/v2ray/export?id=${encodeURIComponent(nodeId)}`).then(
      (r) => r.links
    );
  },
  saveV2RaySubscription(sub: V2RaySubscription): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SaveV2RaySubscription(sub);
    return httpJson('/api/v2ray/subs', { method: 'POST', body: JSON.stringify(sub) });
  },
  deleteV2RaySubscription(id: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.DeleteV2RaySubscription(id);
    return httpJson(`/api/v2ray/subs?id=${encodeURIComponent(id)}`, { method: 'DELETE' });
  },
  refreshV2RaySubscription(id: string): Promise<ImportNodesResult> {
    if (isWails()) return wailsSvc()!.RefreshV2RaySubscription(id);
    return httpJson(`/api/v2ray/subs/refresh?id=${encodeURIComponent(id)}`, { method: 'POST' });
  },
  startV2Ray(nodeId: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.StartV2Ray(nodeId);
    return httpJson('/api/v2ray/action', {
      method: 'POST',
      body: JSON.stringify({ action: 'start', nodeId }),
    });
  },
  stopV2Ray(): Promise<void> {
    if (isWails()) return wailsSvc()!.StopV2Ray();
    return httpJson('/api/v2ray/action', {
      method: 'POST',
      body: JSON.stringify({ action: 'stop' }),
    });
  },
  testV2RayNode(id: string): Promise<CheckResult> {
    if (isWails()) return wailsSvc()!.TestV2RayNode(id);
    return httpJson(`/api/v2ray/test?id=${encodeURIComponent(id)}`, { method: 'POST' });
  },
  testAllV2RayNodes(): Promise<Record<string, CheckResult>> {
    if (isWails()) return wailsSvc()!.TestAllV2RayNodes();
    return httpJson('/api/v2ray/test-all', { method: 'POST' });
  },
  testV2RayNodeReal(id: string): Promise<CheckResult> {
    if (isWails()) return wailsSvc()!.TestV2RayNodeReal(id);
    return httpJson(`/api/v2ray/test-real?id=${encodeURIComponent(id)}`, { method: 'POST' });
  },
  testAllV2RayNodesReal(): Promise<Record<string, CheckResult>> {
    if (isWails()) return wailsSvc()!.TestAllV2RayNodesReal();
    return httpJson('/api/v2ray/test-all-real', { method: 'POST' });
  },
  selectFastestV2RayNode(): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SelectFastestV2RayNode();
    return httpJson('/api/v2ray/select-fastest', { method: 'POST' });
  },
  saveV2RayFailoverSettings(
    autoFailover: boolean,
    failoverIntervalSec: number,
    latencyTestUrl: string
  ): Promise<Profile> {
    if (isWails()) {
      return wailsSvc()!.SaveV2RayFailoverSettings(autoFailover, failoverIntervalSec, latencyTestUrl);
    }
    return httpJson('/api/v2ray/failover', {
      method: 'POST',
      body: JSON.stringify({ autoFailover, failoverIntervalSec, latencyTestUrl }),
    });
  },
  setV2RayAllowLAN(allow: boolean): Promise<Profile> {
    if (isWails()) return wailsSvc()!.SetV2RayAllowLAN(allow);
    return httpJson('/api/v2ray/allow-lan', {
      method: 'POST',
      body: JSON.stringify({ allow }),
    });
  },
  getLANAddresses(): Promise<string[]> {
    if (isWails()) return wailsSvc()!.GetLANAddresses();
    return httpJson('/api/lan-ips');
  },
  getRoutingPreset(): Promise<string> {
    if (isWails()) return wailsSvc()!.GetRoutingPreset();
    return httpJson<{ preset: string }>('/api/routing/preset').then((r) => r.preset);
  },
  applyRoutingPreset(preset: string): Promise<Profile> {
    if (isWails()) return wailsSvc()!.ApplyRoutingPreset(preset);
    return httpJson('/api/routing/preset', {
      method: 'POST',
      body: JSON.stringify({ preset }),
    });
  },
  getSnapshot(): Promise<Snapshot> {
    if (isWails()) return wailsSvc()!.GetSnapshot();
    return httpJson('/api/snapshot');
  },
  getLogs(limit = 300): Promise<LogEntry[]> {
    if (isWails()) return wailsSvc()!.GetLogs(limit);
    return httpJson(`/api/logs?limit=${limit}`);
  },
  clearLogs(): Promise<void> {
    if (isWails()) return wailsSvc()!.ClearLogs();
    return httpJson('/api/logs', { method: 'DELETE' });
  },
  killConnection(id: number): Promise<boolean> {
    if (isWails()) return wailsSvc()!.KillConnection(id);
    return httpJson<{ killed: boolean }>(`/api/connections/kill?id=${id}`, { method: 'POST' }).then(
      (r) => r.killed
    );
  },
  clearConnectionHistory(): Promise<void> {
    if (isWails()) return wailsSvc()!.ClearConnectionHistory();
    return httpJson('/api/connections/clear', { method: 'POST' });
  },
  subscribeEvents(
    onSnapshot: (s: Snapshot) => void,
    onLog: (l: LogEntry) => void,
    onProfileUpdated?: (p: Profile) => void,
    onUpdateAvailable?: (info: UpdateInfo) => void,
    onUpdateProgress?: (progress: UpdateProgress) => void
  ): () => void {
    if (isWails() && window.runtime?.EventsOn) {
      const offSnap = window.runtime.EventsOn('monitor:snapshot', onSnapshot);
      const offLog = window.runtime.EventsOn('monitor:log', onLog);
      const offProf = onProfileUpdated
        ? window.runtime.EventsOn('profile:updated', onProfileUpdated)
        : undefined;
      const offUpdAvail = onUpdateAvailable
        ? window.runtime.EventsOn('monitor:update_available', onUpdateAvailable)
        : undefined;
      const offUpdProg = onUpdateProgress
        ? window.runtime.EventsOn('monitor:update_progress', onUpdateProgress)
        : undefined;
      return () => {
        offSnap?.();
        offLog?.();
        offProf?.();
        offUpdAvail?.();
        offUpdProg?.();
      };
    }
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/api/ws`);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === 'snapshot') onSnapshot(msg.payload);
        else if (msg.type === 'log') onLog(msg.payload);
        else if (msg.type === 'profile_updated' && onProfileUpdated) onProfileUpdated(msg.payload);
        else if (msg.type === 'update_available' && onUpdateAvailable) onUpdateAvailable(msg.payload);
        else if (msg.type === 'update_progress' && onUpdateProgress) onUpdateProgress(msg.payload);
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  },
};

export function formatBytes(n: number): string {
  if (!n || n <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let idx = 0;
  let v = n;
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024;
    idx++;
  }
  return `${v >= 100 || idx === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[idx]}`;
}

export function formatSpeed(bps: number): string {
  return `${formatBytes(bps)}/s`;
}

export function formatTime(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  return d.toLocaleTimeString('zh-CN', { hour12: false });
}
