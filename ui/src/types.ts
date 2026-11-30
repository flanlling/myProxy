export interface SystemInfo {
  version: string;
  isAdmin: boolean;
  wintunFound: boolean;
  xrayFound: boolean;
  autoStartEnabled: boolean;
  systemProxyMode?: 'off' | 'global' | 'pac';
  profilePath: string;
  intercepting: boolean;
}

export interface RunningProcess {
  name: string;
  count: number;
}

export interface WebDAVSyncConfig {
  url: string;
  username: string;
  password: string;
  passphrase: string;
  remoteFile: string;
}

export interface GeneralConfig {
  launchAtStartup: boolean;
  hotReloadConfig: boolean;
  autoCheckUpdate: boolean;
  globalHotkeyEnabled?: boolean;
  systemProxyMode?: 'off' | 'global' | 'pac';
  activeProfileName?: string;
  autoStartInterception: boolean;
  autoStartTunnels: boolean;
  routeMode: 'rules' | 'global';
  tunName: string;
  tunAddress: string;
  tunMtu: number;
  bypassLan: boolean;
  dnsSniff: boolean;
  fakeIpEnabled: boolean;
  fakeIpCidr: string;
  upstreamDns: string;
  dohEnabled?: boolean;
  dohUrl?: string;
  customHosts?: string;
  domainDns?: string;
  uiListenAddr: string;
  minimizeToTray: boolean;
  logLevel: string;
  webdav?: WebDAVSyncConfig;
}

export interface PortForwardConfig {
  bindAddr: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
}

export interface TunnelConfig {
  id: string;
  name: string;
  group?: string;
  enabled: boolean;
  autoConnect: boolean;
  host: string;
  port: number;
  username: string;
  authType: 'key' | 'password';
  privateKeyPath: string;
  passphrase: string;
  password: string;
  exposeLocalSocks: boolean;
  localSocksAddr: string;
  localForwards: PortForwardConfig[];
  remoteForwards?: PortForwardConfig[];
  upstreamType?: '' | 'v2ray' | 'proxy' | 'tunnel';
  upstreamId?: string;
  keepaliveInterval: number;
  keepaliveMaxMissed: number;
  autoReconnect: boolean;
  reconnectDelaySec: number;
  hostKeyPolicy: 'tofu' | 'strict' | 'insecure';
  knownHostFingerprint: string;
}

export interface ProxyConfig {
  id: string;
  name: string;
  type: 'socks5' | 'http';
  host: string;
  port: number;
  username: string;
  password: string;
}

export interface V2RayNode {
  id: string;
  name: string;
  protocol: 'vmess' | 'vless' | 'trojan' | 'shadowsocks' | 'raw';
  address: string;
  port: number;
  uuid: string;
  alterId: number;
  security: string;
  flow: string;
  network: string;
  headerType: string;
  host: string;
  path: string;
  tls: string;
  sni: string;
  fingerprint: string;
  alpn: string;
  allowInsecure: boolean;
  publicKey: string;
  shortId: string;
  spiderX: string;
  subId?: string;
  rawOutboundJson?: string;
}

export interface V2RaySubscription {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  autoUpdateHours?: number;
  filterExclude?: string;
  updatedAt?: string;
  nodeCount: number;
}

export interface V2RayConfig {
  autoStart: boolean;
  corePath: string;
  localSocksAddr: string;
  localHttpAddr: string;
  activeNodeId: string;
  bypassCn: boolean;
  allowLan?: boolean;
  autoFailover?: boolean;
  failoverIntervalSec?: number;
  latencyTestUrl?: string;
  nodes: V2RayNode[];
  subscriptions: V2RaySubscription[];
}

export interface V2RayStatus {
  running: boolean;
  coreFound: boolean;
  corePath?: string;
  pid: number;
  activeNodeId?: string;
  activeNodeName?: string;
  activeProtocol?: string;
  activeEndpoint?: string;
  localSocksAddr?: string;
  localHttpAddr?: string;
  startedAt?: string;
  lastError?: string;
}

export interface ImportNodesResult {
  added: number;
  profile: Profile;
}

export interface RuleConfig {
  id: string;
  name: string;
  enabled: boolean;
  applications: string;
  targetHosts: string;
  targetPorts: string;
  action: 'direct' | 'block' | 'proxy' | 'tunnel' | 'v2ray';
  targetId: string;
  isDefault?: boolean;
}

export interface Profile {
  version: string;
  general: GeneralConfig;
  v2ray: V2RayConfig;
  tunnels: TunnelConfig[];
  proxies: ProxyConfig[];
  rules: RuleConfig[];
}

export interface CheckResult {
  ok: boolean;
  latencyMs: number;
  target: string;
  message: string;
  error?: string;
}

export interface LogEntry {
  id: number;
  timestamp: string;
  level: 'info' | 'warn' | 'error' | 'debug';
  category: string;
  message: string;
}

export interface ConnectionInfo {
  id: number;
  pid: number;
  processName: string;
  processPath: string;
  protocol: string;
  srcAddr: string;
  dstIp: string;
  dstHost: string;
  dstPort: number;
  ruleName: string;
  action: string;
  targetName: string;
  state: 'active' | 'closed' | 'blocked' | 'error';
  bytesSent: number;
  bytesRecv: number;
  startTime: string;
  endTime?: string;
  lastError?: string;
}

export interface PortConflict {
  port: number;
  bindAddr: string;
  pid: number;
  processName: string;
}

export interface ImportTunnelsResult {
  added: number;
  profile: Profile;
}

export interface TunnelStatus {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  state: 'disconnected' | 'connecting' | 'connected' | 'reconnecting' | 'error';
  localSocksAddr?: string;
  activeForwards?: string[];
  activeRemoteForwards?: string[];
  connectedAt?: string;
  reconnectCount: number;
  activeChannels: number;
  bytesSent: number;
  bytesRecv: number;
  latencyMs: number;
  fingerprint?: string;
  lastError?: string;
}

export interface TrafficStats {
  intercepting: boolean;
  activeConnections: number;
  totalConnections: number;
  blockedCount: number;
  totalBytesSent: number;
  totalBytesRecv: number;
  txBytesPerSec: number;
  rxBytesPerSec: number;
  connectedTunnels: number;
  v2rayRunning: boolean;
}

export interface SpeedPoint {
  ts: number;
  tx: number;
  rx: number;
}

export interface ProcessTrafficStat {
  processName: string;
  connections: number;
  bytesSent: number;
  bytesRecv: number;
}

export interface DiagnosticItem {
  name: string;
  status: 'ok' | 'warn' | 'error';
  detail: string;
  suggestion?: string;
}

export interface DiagnosticReport {
  checkedAt: string;
  summary: string;
  items: DiagnosticItem[];
}

export interface Snapshot {
  stats: TrafficStats;
  connections: ConnectionInfo[];
  tunnels: TunnelStatus[];
  v2ray: V2RayStatus;
  speedHistory?: SpeedPoint[];
  topProcesses?: ProcessTrafficStat[];
}

export interface UpdateInfo {
  currentVersion: string;
  latestVersion: string;
  hasUpdate: boolean;
  releaseName: string;
  releaseNotes: string;
  publishedAt: string;
  downloadUrl: string;
  assetName: string;
  assetSize: number;
  sha256Url?: string;
  htmlUrl: string;
}

export interface UpdateProgress {
  stage: 'checking' | 'downloading' | 'verifying' | 'extracting' | 'applying' | 'done' | 'error';
  percent: number;
  downloaded: number;
  total: number;
  message: string;
}

export interface GeoUpdateResult {
  geoIpPath: string;
  geoIpSize: number;
  geoSitePath: string;
  geoSiteSize: number;
  reloaded: boolean;
  message: string;
}
