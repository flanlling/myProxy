import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  FolderSync,
  Globe,
  PlusCircle,
  Power,
  Radio,
  Settings,
  Shield,
  Terminal,
  Trash2,
  XCircle,
} from 'lucide-react';
import { api, formatBytes, formatSpeed, formatTime } from './api';
import { BackupModal } from './components/BackupModal';
import { ProxiesView } from './components/ProxiesView';
import { RulesView } from './components/RulesView';
import { SettingsView } from './components/SettingsView';
import { TunnelsView } from './components/TunnelsView';
import { V2RayView } from './components/V2RayView';
import type {
  ConnectionInfo,
  DiagnosticReport,
  LogEntry,
  Profile,
  RuleConfig,
  Snapshot,
  SystemInfo,
  UpdateInfo,
  UpdateProgress,
} from './types';

type Tab = 'monitor' | 'v2ray' | 'tunnels' | 'proxies' | 'rules' | 'settings';

export default function App() {
  const [tab, setTab] = useState<Tab>('monitor');
  const [sysInfo, setSysInfo] = useState<SystemInfo | null>(null);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [snapshot, setSnapshot] = useState<Snapshot>({
    stats: {
      intercepting: false,
      activeConnections: 0,
      totalConnections: 0,
      blockedCount: 0,
      totalBytesSent: 0,
      totalBytesRecv: 0,
      txBytesPerSec: 0,
      rxBytesPerSec: 0,
      connectedTunnels: 0,
      v2rayRunning: false,
    },
    connections: [],
    tunnels: [],
    v2ray: {
      running: false,
      coreFound: false,
      pid: 0,
    },
  });
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [connFilter, setConnFilter] = useState('');
  const [logFilter, setLogFilter] = useState('');
  const [autoScrollLog, setAutoScrollLog] = useState(true);
  const [togglingIntercept, setTogglingIntercept] = useState(false);
  const [ruleDraft, setRuleDraft] = useState<RuleConfig | null>(null);
  const [backupOpen, setBackupOpen] = useState(false);
  const [availableUpdate, setAvailableUpdate] = useState<UpdateInfo | null>(null);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgress | null>(null);
  const [diagOpen, setDiagOpen] = useState(false);
  const [diagRunning, setDiagRunning] = useState(false);
  const [diagReport, setDiagReport] = useState<DiagnosticReport | null>(null);
  const [toast, setToast] = useState<{ msg: string; ok: boolean } | null>(null);

  const handleRunDiagnostics = async () => {
    setDiagOpen(true);
    setDiagRunning(true);
    try {
      const report = await api.runNetworkDiagnostics();
      setDiagReport(report);
    } catch (e: any) {
      notify(e.message || '网络诊断执行失败', false);
    } finally {
      setDiagRunning(false);
    }
  };

  const logEndRef = useRef<HTMLDivElement | null>(null);

  const notify = (msg: string, ok = true) => {
    setToast({ msg, ok });
  };

  useEffect(() => {
    if (!toast) return;
    const t = setTimeout(() => setToast(null), 3500);
    return () => clearTimeout(t);
  }, [toast]);

  const normalizeProf = (v: Profile): Profile => ({
    ...v,
    v2ray: {
      ...(v.v2ray || {
        autoStart: true,
        corePath: '',
        localSocksAddr: '127.0.0.1:10808',
        localHttpAddr: '127.0.0.1:10809',
        activeNodeId: '',
        bypassCn: true,
        nodes: [],
        subscriptions: [],
      }),
      nodes: v.v2ray?.nodes || [],
      subscriptions: v.v2ray?.subscriptions || [],
    },
    tunnels: v.tunnels || [],
    proxies: v.proxies || [],
    rules: v.rules || [],
  });

  const derivePreset = (p: Profile | null): string => {
    if (!p) return 'bypass_cn';
    if (p.general?.routeMode === 'rules') return 'rules_only';
    const def = (p.rules || []).find((r) => r.isDefault);
    if (def?.action === 'v2ray') {
      return p.v2ray?.bypassCn ? 'bypass_cn' : 'global_v2ray';
    }
    return 'direct';
  };

  useEffect(() => {
    Promise.all([
      api.getSystemInfo().then((v) => v && setSysInfo(v)),
      api.getProfile().then((v) => v && setProfile(normalizeProf(v))),
      api.getSnapshot().then((v) => v && v.stats && setSnapshot({
        ...v,
        connections: v.connections || [],
        tunnels: v.tunnels || [],
      })),
      api.getLogs(400).then((v) => setLogs(v || [])),
    ]).catch((err) => notify(`初始化加载失败: ${err.message}`, false));

    const unsub = api.subscribeEvents(
      (snap) => {
        if (snap && snap.stats) {
          setSnapshot({
            ...snap,
            connections: snap.connections || [],
            tunnels: snap.tunnels || [],
          });
        }
      },
      (entry) => {
        if (!entry) return;
        setLogs((prev) => {
          const next = [...prev, entry];
          return next.length > 1000 ? next.slice(next.length - 800) : next;
        });
      },
      (updatedProf) => {
        if (updatedProf) setProfile(normalizeProf(updatedProf));
        api.getSystemInfo().then((v) => v && setSysInfo(v)).catch(() => {});
      },
      (updInfo) => {
        if (updInfo) {
          setAvailableUpdate(updInfo);
          if (updInfo.hasUpdate) {
            notify(`发现新版本 ${updInfo.latestVersion}，可在「全局设置」一键热更新`);
          }
        }
      },
      (prog) => {
        if (prog) setUpdateProgress(prog);
      }
    );
    return () => unsub();
  }, []);

  const handlePresetChange = async (preset: string) => {
    try {
      const next = await api.applyRoutingPreset(preset);
      setProfile(normalizeProf(next));
      const names: Record<string, string> = {
        bypass_cn: '绕过大陆 (V2Ray + 公司内网)',
        global_v2ray: '全局代理 (V2Ray 全部流量)',
        rules_only: '仅规则模式 (精准 /32 路由)',
        direct: '全局直连 (仅监控)',
      };
      notify(`路由模式已切换：${names[preset] || preset}`);
    } catch (e: any) {
      notify(e.message || '切换路由失败', false);
    }
  };

  useEffect(() => {
    if (autoScrollLog && tab === 'monitor') {
      logEndRef.current?.scrollIntoView({ behavior: 'auto' });
    }
  }, [logs, autoScrollLog, tab]);

  const handleToggleInterception = async () => {
    setTogglingIntercept(true);
    try {
      const res = await api.toggleInterception();
      setSnapshot((prev) => ({
        ...prev,
        stats: { ...prev.stats, intercepting: res.intercepting },
      }));
      setSysInfo((prev) => (prev ? { ...prev, intercepting: res.intercepting } : prev));
      notify(res.intercepting ? '系统透明流量拦截已开启' : '透明流量拦截已停止，网络已恢复默认直连');
    } catch (e: any) {
      notify(e.message || '切换拦截状态失败', false);
    } finally {
      setTogglingIntercept(false);
    }
  };

  const handleQuickRuleFromConn = (c: ConnectionInfo) => {
    const defaultTunnel = profile?.tunnels[0]?.id || '';
    const defaultProxy = profile?.proxies[0]?.id || '';
    setRuleDraft({
      id: '',
      name: `${c.processName || 'App'} 规则`,
      enabled: true,
      applications: c.processName || 'Any',
      targetHosts: c.dstHost || 'Any',
      targetPorts: 'Any',
      action: defaultTunnel ? 'tunnel' : defaultProxy ? 'proxy' : 'direct',
      targetId: defaultTunnel || defaultProxy || '',
    });
    setTab('rules');
  };

  const filteredConns = (snapshot?.connections || []).filter((c) => {
    if (!connFilter.trim()) return true;
    const q = connFilter.toLowerCase();
    return (
      (c.processName || '').toLowerCase().includes(q) ||
      (c.dstHost || '').toLowerCase().includes(q) ||
      (c.dstIp || '').toLowerCase().includes(q) ||
      (c.ruleName || '').toLowerCase().includes(q) ||
      (c.targetName || '').toLowerCase().includes(q)
    );
  });

  const filteredLogs = (logs || []).filter((l) => {
    if (!logFilter.trim()) return true;
    const q = logFilter.toLowerCase();
    return (l.message || '').toLowerCase().includes(q) || (l.category || '').toLowerCase().includes(q);
  });

  const renderConnActionBadge = (c: ConnectionInfo) => {
    if (c.state === 'blocked' || c.action === 'block') {
      return <span className="badge red">Block</span>;
    }
    if (c.action === 'tunnel') {
      return <span className="badge blue">{c.targetName}</span>;
    }
    if (c.action === 'v2ray') {
      return <span className="badge amber">{c.targetName}</span>;
    }
    if (c.action === 'proxy') {
      return <span className="badge purple">{c.targetName}</span>;
    }
    return <span className="badge green">Direct</span>;
  };

  return (
    <div className="app-shell">
      {/* Top Bar */}
      <header className="topbar">
        <div className="brand">
          <img
            src="/icon.png"
            alt="MyProxifier"
            style={{ width: 30, height: 30, borderRadius: 7, display: 'block' }}
          />
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span className="brand-title">MyProxifier</span>
              <span className="brand-ver">v{sysInfo?.version || '1.0.0'}</span>
              {sysInfo && (
                <span className={`badge ${sysInfo.isAdmin ? 'green' : 'amber'}`}>
                  {sysInfo.isAdmin ? '管理员' : '普通权限'}
                </span>
              )}
              {availableUpdate?.hasUpdate && (
                <button
                  className="badge blue"
                  style={{ cursor: 'pointer', border: '1px solid rgba(56, 189, 248, 0.45)' }}
                  onClick={() => setTab('settings')}
                  title={`点击前往一键热更新至 ${availableUpdate.latestVersion}`}
                >
                  ↑ {availableUpdate.latestVersion}
                </button>
              )}
            </div>
          </div>
        </div>

        <div className="topbar-metrics">
          <div className="metric-pill shrinkable" title={snapshot.v2ray?.activeNodeName || '未启动'}>
            <span className={`status-dot ${snapshot.v2ray?.running ? 'green' : 'gray'}`} />
            <span>V2Ray</span>
            <strong style={{ color: snapshot.v2ray?.running ? '#4ade80' : undefined }}>
              {snapshot.v2ray?.running ? snapshot.v2ray.activeNodeName || '运行中' : '未启动'}
            </strong>
          </div>
          <div className="metric-pill">
            <span className={`status-dot ${snapshot.stats.connectedTunnels > 0 ? 'green' : 'gray'}`} />
            <span>SSH</span>
            <strong style={{ color: snapshot.stats.connectedTunnels > 0 ? '#4ade80' : undefined }}>
              {snapshot.stats.connectedTunnels}/{profile?.tunnels?.length ?? 0}
            </strong>
          </div>
          <div className="metric-pill">
            <ArrowUp size={11} color="#38bdf8" />
            <strong>{formatSpeed(snapshot.stats.txBytesPerSec)}</strong>
            <span style={{ color: 'var(--border-strong)' }}>|</span>
            <ArrowDown size={11} color="#4ade80" />
            <strong>{formatSpeed(snapshot.stats.rxBytesPerSec)}</strong>
          </div>
        </div>

        <div className="topbar-actions">
          <select
            className="select"
            style={{ width: 132, padding: '5px 8px', fontSize: 12 }}
            value={derivePreset(profile)}
            onChange={(e) => handlePresetChange(e.target.value)}
            title="一键切换路由模式（右键系统托盘亦可切换）"
          >
            <option value="bypass_cn">路由：绕过大陆</option>
            <option value="global_v2ray">路由：全局代理</option>
            <option value="rules_only">路由：仅规则</option>
            <option value="direct">路由：全局直连</option>
          </select>
          <button className="btn" onClick={() => setBackupOpen(true)} title="一键导出或导入完整配置">
            <FolderSync size={14} /> 导入/导出
          </button>
          <button
            className={`intercept-btn ${snapshot.stats.intercepting ? 'on' : 'off'}`}
            disabled={togglingIntercept}
            onClick={handleToggleInterception}
          >
            <span className={`status-dot ${snapshot.stats.intercepting ? 'green' : 'gray'}`} />
            <Power size={14} />
            {togglingIntercept
              ? '切换中...'
              : snapshot.stats.intercepting
              ? '拦截：运行中'
              : '开启拦截'}
          </button>
        </div>
      </header>

      {/* Non-admin hint */}
      {sysInfo && !sysInfo.isAdmin && (
        <div className="warning-banner">
          <AlertTriangle size={14} />
          <span>
            当前未以管理员身份运行：内置 <strong>SSH 隧道与本地 SOCKS5 端口</strong> 可正常使用，但开启系统级
            Wintun 透明拦截请右键以“管理员身份运行”。
          </span>
        </div>
      )}

      {/* Main Workspace */}
      <div className="workspace">
        <aside className="sidebar">
          <button
            className={`nav-item ${tab === 'monitor' ? 'active' : ''}`}
            onClick={() => setTab('monitor')}
          >
            <span className="nav-item-left">
              <Activity size={16} /> 实时监控
            </span>
            <span className="nav-badge">{snapshot.stats.activeConnections}</span>
          </button>

          <button
            className={`nav-item ${tab === 'v2ray' ? 'active' : ''}`}
            onClick={() => setTab('v2ray')}
          >
            <span className="nav-item-left">
              <Radio size={16} /> V2Ray 节点
            </span>
            <span className="nav-badge">
              {snapshot.v2ray?.running ? '● ' : ''}
              {profile?.v2ray?.nodes?.length ?? 0}
            </span>
          </button>

          <button
            className={`nav-item ${tab === 'tunnels' ? 'active' : ''}`}
            onClick={() => setTab('tunnels')}
          >
            <span className="nav-item-left">
              <Terminal size={16} /> SSH 隧道
            </span>
            <span className="nav-badge">
              {snapshot.stats.connectedTunnels}/{profile?.tunnels?.length ?? 0}
            </span>
          </button>

          <button
            className={`nav-item ${tab === 'proxies' ? 'active' : ''}`}
            onClick={() => setTab('proxies')}
          >
            <span className="nav-item-left">
              <Globe size={16} /> 代理服务器
            </span>
            <span className="nav-badge">{profile?.proxies?.length ?? 0}</span>
          </button>

          <button
            className={`nav-item ${tab === 'rules' ? 'active' : ''}`}
            onClick={() => setTab('rules')}
          >
            <span className="nav-item-left">
              <Shield size={16} /> 分流规则
            </span>
            <span className="nav-badge">{profile?.rules?.length ?? 0}</span>
          </button>

          <button
            className={`nav-item ${tab === 'settings' ? 'active' : ''}`}
            onClick={() => setTab('settings')}
          >
            <span className="nav-item-left">
              <Settings size={16} /> 全局设置
            </span>
          </button>

          <div
            style={{
              marginTop: 'auto',
              padding: '10px 8px',
              borderTop: '1px solid var(--border)',
              fontSize: 11.5,
              color: 'var(--text-muted)',
              display: 'flex',
              flexDirection: 'column',
              gap: 4,
            }}
          >
            <div>总连接：{snapshot.stats.totalConnections}</div>
            <div>已阻断：{snapshot.stats.blockedCount}</div>
            <div>
              累计：↑{formatBytes(snapshot.stats.totalBytesSent)} / ↓
              {formatBytes(snapshot.stats.totalBytesRecv)}
            </div>
          </div>
        </aside>

        <main className="content">
          {tab === 'monitor' && (
            <div className="monitor-split">
              {/* Connections Table */}
              <div className="panel monitor-top">
                <div className="panel-header">
                  <div className="panel-title">
                    <Activity size={15} color="#38bdf8" />
                    <span>活动与近期连接 ({filteredConns.length})</span>
                  </div>
                  <div className="panel-tools">
                    <button className="btn sm" onClick={handleRunDiagnostics} title="一键检测网卡冲突、V2Ray真连接、SSH端口与DNS状态">
                      一键网络诊断
                    </button>
                    <input
                      className="input sm"
                      placeholder="过滤进程 / 域名 / IP / 规则..."
                      value={connFilter}
                      onChange={(e) => setConnFilter(e.target.value)}
                    />
                    <button
                      className="btn sm"
                      onClick={() => api.clearConnectionHistory().then(() => notify('已清理历史连接'))}
                    >
                      <Trash2 size={12} /> 清理已关闭
                    </button>
                  </div>
                </div>
                {((snapshot.speedHistory && snapshot.speedHistory.length > 1) ||
                  (snapshot.topProcesses && snapshot.topProcesses.length > 0)) && (
                  <div className="panel-subbar" style={{ gap: 14, padding: '6px 14px' }}>
                    {snapshot.speedHistory && snapshot.speedHistory.length > 1 && (() => {
                      const pts = snapshot.speedHistory;
                      const maxVal = Math.max(1024, ...pts.map((p) => Math.max(p.tx, p.rx)));
                      const w = 180;
                      const h = 24;
                      const toLine = (fn: (p: typeof pts[0]) => number) =>
                        pts
                          .map((p, idx) => {
                            const x = (idx / Math.max(1, pts.length - 1)) * w;
                            const y = h - (fn(p) / maxVal) * (h - 2) - 1;
                            return `${x.toFixed(1)},${y.toFixed(1)}`;
                          })
                          .join(' ');
                      return (
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }} title="最近 60 秒实时上传(蓝)/下载(绿)速率曲线">
                          <span className="muted" style={{ fontSize: 11 }}>60s 速率</span>
                          <svg width={w} height={h} style={{ background: '#0b1120', borderRadius: 4, border: '1px solid var(--border)' }}>
                            <polyline fill="none" stroke="#4ade80" strokeWidth="1.5" points={toLine((p) => p.rx)} />
                            <polyline fill="none" stroke="#38bdf8" strokeWidth="1.5" points={toLine((p) => p.tx)} />
                          </svg>
                        </div>
                      );
                    })()}
                    {snapshot.topProcesses && snapshot.topProcesses.length > 0 && (
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap', minWidth: 0, flex: 1 }}>
                        <span className="muted" style={{ fontSize: 11, flexShrink: 0 }}>流量排行:</span>
                        {snapshot.topProcesses.slice(0, 5).map((ps) => (
                          <span
                            key={ps.processName}
                            className="forward-chip"
                            style={{ cursor: 'pointer' }}
                            onClick={() => setConnFilter(ps.processName)}
                            title={`${ps.processName}: ${ps.connections} 连接, ↑${formatBytes(ps.bytesSent)} ↓${formatBytes(ps.bytesRecv)}`}
                          >
                            {ps.processName} {formatBytes(ps.bytesSent + ps.bytesRecv)}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}
                <div className="panel-body">
                  {filteredConns.length === 0 ? (
                    <div className="empty-state" style={{ padding: 28 }}>
                      <div>暂无连接记录。开启“透明拦截”后，所有匹配的进程流量将实时显示在此处。</div>
                    </div>
                  ) : (
                    <table>
                      <thead>
                        <tr>
                          <th style={{ width: 64 }}>状态</th>
                          <th>进程</th>
                          <th>目标主机 / 地址</th>
                          <th>命中规则</th>
                          <th>出口</th>
                          <th>流量 (↑ / ↓)</th>
                          <th style={{ width: 78 }}>时间</th>
                          <th style={{ width: 90 }}>操作</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredConns.map((c) => (
                          <tr key={c.id} style={{ opacity: c.state === 'active' ? 1 : 0.72 }}>
                            <td className="nowrap">
                              <span
                                className={`status-dot ${
                                  c.state === 'active'
                                    ? 'green'
                                    : c.state === 'blocked'
                                    ? 'red'
                                    : c.state === 'error'
                                    ? 'amber'
                                    : 'gray'
                                }`}
                                title={c.lastError || c.state}
                              />{' '}
                              <span className="muted" style={{ fontSize: 11 }}>
                                {c.protocol}
                              </span>
                            </td>
                            <td className="nowrap" title={c.processPath}>
                              <span style={{ fontWeight: 600 }}>{c.processName}</span>{' '}
                              <span className="mono muted">({c.pid})</span>
                            </td>
                            <td className="mono cell-ellipsis" title={c.dstHost ? `${c.dstHost}:${c.dstPort} (${c.dstIp})` : `${c.dstIp}:${c.dstPort}`}>
                              {c.dstHost ? (
                                <>
                                  <span>{c.dstHost}:{c.dstPort}</span>{' '}
                                  <span className="muted">({c.dstIp})</span>
                                </>
                              ) : (
                                <span>{c.dstIp}:{c.dstPort}</span>
                              )}
                            </td>
                            <td className="nowrap">{c.ruleName}</td>
                            <td className="cell-ellipsis" style={{ maxWidth: 180 }} title={c.targetName}>
                              {renderConnActionBadge(c)}
                            </td>
                            <td className="mono nowrap">
                              ↑{formatBytes(c.bytesSent)} / ↓{formatBytes(c.bytesRecv)}
                            </td>
                            <td className="mono muted nowrap">{formatTime(c.startTime)}</td>
                            <td className="nowrap">
                              <div style={{ display: 'flex', gap: 4 }}>
                                {c.state === 'active' && (
                                  <button
                                    className="btn sm danger"
                                    title="断开此连接"
                                    onClick={() => api.killConnection(c.id)}
                                  >
                                    <XCircle size={12} />
                                  </button>
                                )}
                                <button
                                  className="btn sm"
                                  title="为此进程快速创建规则"
                                  onClick={() => handleQuickRuleFromConn(c)}
                                >
                                  <PlusCircle size={12} />
                                </button>
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>

              {/* Output Log */}
              <div className="panel monitor-bottom">
                <div className="panel-header">
                  <div className="panel-title">
                    <Terminal size={15} color="#94a3b8" />
                    <span>实时日志 ({filteredLogs.length})</span>
                  </div>
                  <div className="panel-tools">
                    <input
                      className="input sm"
                      placeholder="过滤日志关键字..."
                      value={logFilter}
                      onChange={(e) => setLogFilter(e.target.value)}
                    />
                    <label className="checkbox-row" style={{ fontSize: 12 }}>
                      <input
                        type="checkbox"
                        checked={autoScrollLog}
                        onChange={(e) => setAutoScrollLog(e.target.checked)}
                      />
                      自动滚动
                    </label>
                    <button
                      className="btn sm"
                      onClick={() => {
                        api.clearLogs();
                        setLogs([]);
                      }}
                    >
                      <Trash2 size={12} /> 清空
                    </button>
                  </div>
                </div>
                <div className="panel-body">
                  <div className="log-list">
                    {filteredLogs.map((l) => (
                      <div key={l.id} className={`log-row ${l.level}`}>
                        <span className="log-time">[{formatTime(l.timestamp)}]</span>
                        <span className="log-cat">[{l.category}]</span>
                        <span className="log-msg">{l.message}</span>
                      </div>
                    ))}
                    <div ref={logEndRef} />
                  </div>
                </div>
              </div>
            </div>
          )}

          {tab === 'v2ray' && profile && (
            <V2RayView
              profile={profile}
              status={snapshot.v2ray}
              onProfileChange={setProfile}
              onNotify={notify}
            />
          )}

          {tab === 'tunnels' && profile && (
            <TunnelsView
              profile={profile}
              statuses={snapshot.tunnels}
              onProfileChange={setProfile}
              onNotify={notify}
            />
          )}

          {tab === 'proxies' && profile && (
            <ProxiesView
              profile={profile}
              onProfileChange={setProfile}
              onNotify={notify}
            />
          )}

          {tab === 'rules' && profile && (
            <RulesView
              profile={profile}
              onProfileChange={setProfile}
              onNotify={notify}
              initialDraft={ruleDraft}
              onConsumeDraft={() => setRuleDraft(null)}
            />
          )}

          {tab === 'settings' && profile && (
            <SettingsView
              profile={profile}
              systemInfo={sysInfo}
              availableUpdate={availableUpdate}
              updateProgress={updateProgress}
              onUpdateInfoChange={setAvailableUpdate}
              onProfileChange={setProfile}
              onRefreshSystemInfo={() => {
                api.getSystemInfo().then((v) => v && setSysInfo(v)).catch(() => {});
              }}
              onNotify={notify}
              onOpenBackup={() => setBackupOpen(true)}
            />
          )}
        </main>
      </div>

      {backupOpen && (
        <BackupModal
          onClose={() => setBackupOpen(false)}
          onImported={(next) => {
            setProfile({
              ...next,
              v2ray: {
                ...(next.v2ray || {}),
                nodes: next.v2ray?.nodes || [],
                subscriptions: next.v2ray?.subscriptions || [],
              },
              tunnels: next.tunnels || [],
              proxies: next.proxies || [],
              rules: next.rules || [],
            });
          }}
          onNotify={notify}
        />
      )}

      {diagOpen && (
        <div className="modal-backdrop" onClick={() => setDiagOpen(false)}>
          <div className="modal" style={{ maxWidth: 640 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>一键网络诊断（Network Doctor）</span>
              <button className="btn sm" onClick={() => setDiagOpen(false)}>关闭</button>
            </div>
            <div className="modal-body">
              {diagRunning ? (
                <div className="empty-state" style={{ padding: 28 }}>正在检测网卡、V2Ray 真连接、SSH 端口冲突与 DNS 解析...</div>
              ) : diagReport ? (
                <>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5 }}>
                    <strong>{diagReport.summary}</strong>
                    <span className="muted mono">{diagReport.checkedAt}</span>
                  </div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    {diagReport.items.map((it, idx) => (
                      <div
                        key={idx}
                        style={{
                          background: '#0f172a',
                          border: '1px solid var(--border)',
                          borderRadius: 8,
                          padding: '9px 12px',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: 4,
                        }}
                      >
                        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                          <strong style={{ fontSize: 13 }}>{it.name}</strong>
                          <span className={`badge ${it.status === 'ok' ? 'green' : it.status === 'warn' ? 'amber' : 'red'}`}>
                            {it.status === 'ok' ? '正常' : it.status === 'warn' ? '告警' : '异常'}
                          </span>
                        </div>
                        <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{it.detail}</div>
                        {it.suggestion && (
                          <div style={{ fontSize: 11.5, color: '#fbbf24' }}>建议：{it.suggestion}</div>
                        )}
                      </div>
                    ))}
                  </div>
                </>
              ) : null}
            </div>
            <div className="modal-footer">
              <span className="muted" style={{ fontSize: 11.5 }}>检测不会修改现有代理配置</span>
              <button className="btn primary" disabled={diagRunning} onClick={handleRunDiagnostics}>
                重新诊断
              </button>
            </div>
          </div>
        </div>
      )}

      {toast && <div className={`toast ${toast.ok ? 'ok' : 'err'}`}>{toast.msg}</div>}
    </div>
  );
}
