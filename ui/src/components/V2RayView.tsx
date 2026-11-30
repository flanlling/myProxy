import React, { useState } from 'react';
import {
  Copy,
  Edit3,
  FolderOpen,
  Link2,
  Play,
  Plus,
  Radio,
  RefreshCw,
  Rss,
  Settings,
  Square,
  Trash2,
  Zap,
} from 'lucide-react';
import { api, isWails } from '../api';
import type {
  CheckResult,
  Profile,
  V2RayNode,
  V2RayStatus,
  V2RaySubscription,
} from '../types';

interface Props {
  profile: Profile;
  status: V2RayStatus;
  onProfileChange: (p: Profile) => void;
  onNotify: (msg: string, ok?: boolean) => void;
}

const emptyNode = (): V2RayNode => ({
  id: '',
  name: '',
  protocol: 'vless',
  address: '',
  port: 443,
  uuid: '',
  alterId: 0,
  security: 'none',
  flow: '',
  network: 'tcp',
  headerType: 'none',
  host: '',
  path: '',
  tls: 'tls',
  sni: '',
  fingerprint: 'chrome',
  alpn: '',
  allowInsecure: false,
  publicKey: '',
  shortId: '',
  spiderX: '/',
});

const emptySub = (): V2RaySubscription => ({
  id: '',
  name: '',
  url: '',
  enabled: true,
  autoUpdateHours: 12,
  filterExclude: '过期|剩余流量|官网|到期',
  nodeCount: 0,
});

export const V2RayView: React.FC<Props> = ({
  profile,
  status,
  onProfileChange,
  onNotify,
}) => {
  const [filter, setFilter] = useState('');
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState('');
  const [subsOpen, setSubsOpen] = useState(false);
  const [subDraft, setSubDraft] = useState<V2RaySubscription>(emptySub());
  const [coreCfgOpen, setCoreCfgOpen] = useState(false);
  const [editing, setEditing] = useState<V2RayNode | null>(null);
  const [latencies, setLatencies] = useState<Record<string, CheckResult>>({});
  const [testingAll, setTestingAll] = useState(false);
  const [testingReal, setTestingReal] = useState(false);
  const [selectingFastest, setSelectingFastest] = useState(false);
  const [refreshingSubId, setRefreshingSubId] = useState<string | null>(null);
  const [busyNodeId, setBusyNodeId] = useState<string | null>(null);

  const v2 = profile.v2ray || {
    autoStart: true,
    corePath: '',
    localSocksAddr: '127.0.0.1:10808',
    localHttpAddr: '127.0.0.1:10809',
    activeNodeId: '',
    bypassCn: true,
    autoFailover: false,
    failoverIntervalSec: 60,
    latencyTestUrl: 'https://www.gstatic.com/generate_204',
    nodes: [],
    subscriptions: [],
  };

  const [coreForm, setCoreForm] = useState({
    autoStart: v2.autoStart,
    corePath: v2.corePath || '',
    localSocksAddr: v2.localSocksAddr || '127.0.0.1:10808',
    localHttpAddr: v2.localHttpAddr || '127.0.0.1:10809',
    bypassCn: v2.bypassCn,
    allowLan: Boolean(v2.allowLan),
    autoFailover: Boolean(v2.autoFailover),
    failoverIntervalSec: v2.failoverIntervalSec || 60,
    latencyTestUrl: v2.latencyTestUrl || 'https://www.gstatic.com/generate_204',
  });
  const [lanIps, setLanIps] = useState<string[]>([]);

  React.useEffect(() => {
    api.getLANAddresses().then((ips) => setLanIps(ips || [])).catch(() => {});
  }, [coreCfgOpen]);

  React.useEffect(() => {
    setCoreForm({
      autoStart: v2.autoStart,
      corePath: v2.corePath || '',
      localSocksAddr: v2.localSocksAddr || '127.0.0.1:10808',
      localHttpAddr: v2.localHttpAddr || '127.0.0.1:10809',
      bypassCn: v2.bypassCn,
      allowLan: Boolean(v2.allowLan),
      autoFailover: Boolean(v2.autoFailover),
      failoverIntervalSec: v2.failoverIntervalSec || 60,
      latencyTestUrl: v2.latencyTestUrl || 'https://www.gstatic.com/generate_204',
    });
  }, [
    v2.autoStart,
    v2.corePath,
    v2.localSocksAddr,
    v2.localHttpAddr,
    v2.bypassCn,
    v2.allowLan,
    v2.autoFailover,
    v2.failoverIntervalSec,
    v2.latencyTestUrl,
  ]);

  const nodes = v2.nodes || [];
  const subs = v2.subscriptions || [];
  const subNameMap = new Map(subs.map((s) => [s.id, s.name]));

  const filteredNodes = nodes.filter((n) => {
    if (!filter.trim()) return true;
    const q = filter.toLowerCase();
    return (
      n.name.toLowerCase().includes(q) ||
      n.address.toLowerCase().includes(q) ||
      n.protocol.toLowerCase().includes(q) ||
      (n.subId && (subNameMap.get(n.subId) || '').toLowerCase().includes(q))
    );
  });

  const handleImportText = async () => {
    if (!importText.trim()) {
      onNotify('请粘贴 vmess://、vless://、trojan://、ss:// 链接或 Xray JSON', false);
      return;
    }
    try {
      const res = await api.importV2RayLinks(importText);
      onProfileChange(res.profile);
      setImportText('');
      setImportOpen(false);
      onNotify(`成功导入 ${res.added} 个 V2Ray 节点`);
    } catch (e: any) {
      onNotify(e.message || '导入失败', false);
    }
  };

  const handleImportClipboard = async () => {
    try {
      const clip = await navigator.clipboard.readText();
      if (!clip.trim()) {
        onNotify('剪贴板为空', false);
        return;
      }
      const res = await api.importV2RayLinks(clip);
      onProfileChange(res.profile);
      onNotify(`已从剪贴板导入 ${res.added} 个 V2Ray 节点`);
    } catch (e: any) {
      setImportOpen(true);
      onNotify(e.message || '请直接在导入框粘贴链接', false);
    }
  };

  const handleImportFile = async () => {
    try {
      const res = await api.importV2RayFile();
      if (res.added > 0) {
        onProfileChange(res.profile);
        setImportOpen(false);
        onNotify(`已从文件导入 ${res.added} 个 V2Ray 节点`);
      }
    } catch (e: any) {
      onNotify(e.message || '文件导入失败', false);
    }
  };

  const handleActivateNode = async (n: V2RayNode) => {
    setBusyNodeId(n.id);
    try {
      const next = await api.startV2Ray(n.id);
      onProfileChange(next);
      onNotify(`V2Ray 已切换并启动节点 [${n.name}]`);
    } catch (e: any) {
      onNotify(e.message || '启动 V2Ray 失败', false);
    } finally {
      setBusyNodeId(null);
    }
  };

  const handleStopCore = async () => {
    try {
      await api.stopV2Ray();
      onNotify('V2Ray 核心已停止');
    } catch (e: any) {
      onNotify(e.message || '停止失败', false);
    }
  };

  const handleTestNode = async (n: V2RayNode) => {
    try {
      const res = await api.testV2RayNode(n.id);
      setLatencies((prev) => ({ ...prev, [n.id]: res }));
    } catch (e: any) {
      onNotify(e.message || '测速失败', false);
    }
  };

  const handleTestAll = async () => {
    setTestingAll(true);
    try {
      const res = await api.testAllV2RayNodes();
      setLatencies(res);
      const okCount = Object.values(res).filter((r) => r.ok).length;
      onNotify(`TCP 批量测速完成：${okCount} / ${nodes.length} 个节点连通`);
    } catch (e: any) {
      onNotify(e.message || '批量测速失败', false);
    } finally {
      setTestingAll(false);
    }
  };

  const handleTestAllReal = async () => {
    setTestingReal(true);
    try {
      const res = await api.testAllV2RayNodesReal();
      setLatencies(res);
      const okCount = Object.values(res).filter((r) => r.ok).length;
      onNotify(`HTTP 204 真连接测速完成：${okCount} / ${nodes.length} 个节点真正可用`);
    } catch (e: any) {
      onNotify(e.message || '真连接测速失败', false);
    } finally {
      setTestingReal(false);
    }
  };

  const handleSelectFastest = async () => {
    setSelectingFastest(true);
    try {
      const next = await api.selectFastestV2RayNode();
      onProfileChange(next);
      onNotify('已按真连接延迟自动切换至最快可用节点');
    } catch (e: any) {
      onNotify(e.message || '自动优选失败', false);
    } finally {
      setSelectingFastest(false);
    }
  };

  const handleCopyLinks = async (nodeId = '') => {
    try {
      const links = await api.exportV2RayLinks(nodeId);
      await navigator.clipboard.writeText(links);
      onNotify(nodeId ? '已复制节点分享链接' : '已复制全部节点分享链接到剪贴板');
    } catch (e: any) {
      onNotify(e.message || '导出分享链接失败', false);
    }
  };

  const handleSaveNode = async () => {
    if (!editing) return;
    if (!editing.address.trim() || !editing.port) {
      onNotify('请填写服务器地址和端口', false);
      return;
    }
    const payload = {
      ...editing,
      name: editing.name.trim() || `${editing.protocol.toUpperCase()} ${editing.address}:${editing.port}`,
    };
    try {
      const next = await api.saveV2RayNode(payload);
      onProfileChange(next);
      setEditing(null);
      onNotify(`已保存节点 [${payload.name}]`);
    } catch (e: any) {
      onNotify(e.message || '保存失败', false);
    }
  };

  const handleDeleteNode = async (n: V2RayNode) => {
    try {
      const next = await api.deleteV2RayNode(n.id);
      onProfileChange(next);
      onNotify(`已删除节点 [${n.name}]`);
    } catch (e: any) {
      onNotify(e.message || '删除失败', false);
    }
  };

  const handleAddSub = async () => {
    if (!subDraft.url.trim()) {
      onNotify('请填写订阅地址 URL', false);
      return;
    }
    try {
      const next = await api.saveV2RaySubscription({
        ...subDraft,
        name: subDraft.name.trim() || 'V2Ray 订阅',
      });
      onProfileChange(next);
      setSubDraft(emptySub());
      onNotify('订阅已添加，点击右侧“更新”即可拉取节点');
    } catch (e: any) {
      onNotify(e.message || '保存订阅失败', false);
    }
  };

  const handleRefreshSub = async (s: V2RaySubscription) => {
    setRefreshingSubId(s.id);
    try {
      const res = await api.refreshV2RaySubscription(s.id);
      onProfileChange(res.profile);
      onNotify(`订阅 [${s.name}] 已更新，共获取 ${res.added} 个节点`);
    } catch (e: any) {
      onNotify(e.message || '拉取订阅失败', false);
    } finally {
      setRefreshingSubId(null);
    }
  };

  const handleDeleteSub = async (s: V2RaySubscription) => {
    try {
      const next = await api.deleteV2RaySubscription(s.id);
      onProfileChange(next);
      onNotify(`已删除订阅 [${s.name}] 及其导入的节点`);
    } catch (e: any) {
      onNotify(e.message || '删除订阅失败', false);
    }
  };

  const handleSaveCoreSettings = async () => {
    try {
      await api.saveV2RaySettings(
        coreForm.autoStart,
        coreForm.corePath,
        coreForm.localSocksAddr,
        coreForm.localHttpAddr,
        coreForm.bypassCn
      );
      await api.setV2RayAllowLAN(coreForm.allowLan);
      const next = await api.saveV2RayFailoverSettings(
        coreForm.autoFailover,
        coreForm.failoverIntervalSec,
        coreForm.latencyTestUrl
      );
      onProfileChange(next);
      setCoreCfgOpen(false);
      onNotify('V2Ray 核心、局域网共享与故障转移设置已保存');
    } catch (e: any) {
      onNotify(e.message || '保存设置失败', false);
    }
  };

  const handlePickCoreExe = async () => {
    try {
      const p = await api.pickFile('选择 xray.exe 或 v2ray.exe 内核', '*.exe');
      if (p) setCoreForm({ ...coreForm, corePath: p });
    } catch (e: any) {
      onNotify(e.message, false);
    }
  };

  return (
    <div className="panel" style={{ flex: 1 }}>
      {/* Header Row 1: Title + Search + Primary Add */}
      <div className="panel-header">
        <div className="panel-title">
          <Radio size={16} color="#38bdf8" />
          <span>V2Ray / Xray 节点管理</span>
          <span className="badge gray">{nodes.length} 个节点</span>
        </div>
        <div className="panel-tools">
          <input
            className="input sm"
            style={{ width: 220 }}
            placeholder="搜索节点 / 地址 / 协议..."
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <button className="btn primary" onClick={() => setEditing(emptyNode())}>
            <Plus size={14} /> 新建节点
          </button>
        </div>
      </div>

      {/* Header Row 2: Action Toolbar + Live Core Status */}
      <div className="panel-subbar">
        <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
          <button className="btn sm" onClick={handleImportClipboard} title="直接从剪贴板导入分享链接">
            <Link2 size={13} /> 剪贴板导入
          </button>
          <button className="btn sm" onClick={() => setImportOpen(true)}>
            <Plus size={13} /> 批量导入
          </button>
          <button className="btn sm" onClick={() => setSubsOpen(true)}>
            <Rss size={13} /> 订阅 ({subs.length})
          </button>
          <button className="btn sm" disabled={testingAll || nodes.length === 0} onClick={handleTestAll} title="快速 TCP 端口连通测速">
            <Zap size={13} /> {testingAll ? '测速中...' : 'TCP 测速'}
          </button>
          <button className="btn sm" disabled={testingReal || nodes.length === 0} onClick={handleTestAllReal} title="经 Xray 实际请求 HTTP 204 真连接测速">
            <Zap size={13} color="#4ade80" /> {testingReal ? '真测中...' : '真连接测速'}
          </button>
          <button className="btn sm" disabled={selectingFastest || nodes.length === 0} onClick={handleSelectFastest} title="自动实测并切换到真连接最快节点">
            <RefreshCw size={13} /> {selectingFastest ? '优选中...' : '一键优选'}
          </button>
          <button className="btn sm" disabled={nodes.length === 0} onClick={() => handleCopyLinks('')}>
            <Copy size={13} /> 导出链接
          </button>
          <button className="btn sm" onClick={() => setCoreCfgOpen(true)}>
            <Settings size={13} /> 核心设置
          </button>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span className={`badge ${status?.running ? 'green' : 'gray'}`}>
            <span className={`status-dot ${status?.running ? 'green' : 'gray'}`} />
            {status?.running ? `Xray 运行中 (PID ${status.pid})` : 'Xray 未启动'}
          </span>
          {status?.running && (
            <>
              <span className="badge blue mono" title="本地 SOCKS5 入站">
                S5 {status.localSocksAddr}
              </span>
              {status.localHttpAddr && (
                <span className="badge purple mono" title="本地 HTTP 入站">
                  HTTP {status.localHttpAddr}
                </span>
              )}
            </>
          )}
          {!status?.coreFound && (
            <span className="badge amber">未找到 xray.exe</span>
          )}
          {status?.lastError && (
            <span className="badge red cell-ellipsis" style={{ maxWidth: 220 }} title={status.lastError}>
              错误: {status.lastError}
            </span>
          )}
          {status?.running ? (
            <button className="btn sm danger" onClick={handleStopCore}>
              <Square size={11} /> 停止核心
            </button>
          ) : (
            v2.activeNodeId && (
              <button
                className="btn sm success"
                onClick={() => api.startV2Ray(v2.activeNodeId).then(onProfileChange).catch((e) => onNotify(e.message, false))}
              >
                <Play size={11} /> 启动上次节点
              </button>
            )
          )}
        </div>
      </div>

      {/* Nodes Table */}
      <div className="panel-body">
        {filteredNodes.length === 0 ? (
          <div className="empty-state">
            <Radio size={36} strokeWidth={1.5} />
            <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>暂无 V2Ray 节点</div>
            <div style={{ maxWidth: 520 }}>
              支持一键导入 V2RayN 分享链接（<code>vmess://</code>、<code>vless://</code> 含 REALITY/Vision、
              <code>trojan://</code>、<code>ss://</code>）、远程订阅 URL 或原生 Xray <code>config.json</code>。
              启动节点后即可在“分流规则”中选择 <strong>V2Ray（当前活动节点）</strong> 作为出口！
            </div>
            <div style={{ display: 'flex', gap: 10, marginTop: 6 }}>
              <button className="btn primary" onClick={() => setImportOpen(true)}>
                <Link2 size={14} /> 粘贴导入分享链接
              </button>
              <button className="btn" onClick={() => setSubsOpen(true)}>
                <Rss size={14} /> 添加 V2RayN 订阅
              </button>
            </div>
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th style={{ width: 68 }}>状态</th>
                <th style={{ width: 90 }}>协议</th>
                <th>节点名称</th>
                <th>服务器地址</th>
                <th style={{ width: 130 }}>传输 / 安全</th>
                <th style={{ width: 74 }}>延迟</th>
                <th style={{ width: 205 }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {filteredNodes.map((n) => {
                const isActive = status?.running && status?.activeNodeId === n.id;
                const lat = latencies[n.id];
                const protoLabel = n.protocol === 'shadowsocks' ? 'SS' : n.protocol.toUpperCase();
                const transportLabel = [
                  (n.network || 'tcp').toUpperCase(),
                  n.tls ? n.tls.toUpperCase() : '',
                  n.flow ? 'Vision' : '',
                ]
                  .filter(Boolean)
                  .join(' · ');
                return (
                  <tr key={n.id}>
                    <td className="nowrap">
                      {isActive ? (
                        <span className="badge green">
                          <span className="status-dot green" /> 活动
                        </span>
                      ) : v2.activeNodeId === n.id ? (
                        <span className="badge blue">已选</span>
                      ) : (
                        <span className="muted">-</span>
                      )}
                    </td>
                    <td className="nowrap">
                      <span className="badge purple">{protoLabel}</span>
                    </td>
                    <td className="cell-ellipsis" style={{ maxWidth: 230 }} title={n.name}>
                      <span style={{ fontWeight: 600 }}>{n.name}</span>
                      {n.subId && (
                        <span className="muted" style={{ fontSize: 11, marginLeft: 6 }}>
                          [{subNameMap.get(n.subId) || '订阅'}]
                        </span>
                      )}
                    </td>
                    <td className="mono cell-ellipsis" style={{ maxWidth: 220 }} title={`${n.address}:${n.port}`}>
                      {n.address}:{n.port}
                    </td>
                    <td className="mono muted nowrap" title={n.flow || transportLabel}>
                      {transportLabel}
                    </td>
                    <td className="nowrap">
                      {lat ? (
                        lat.ok ? (
                          <span className={`badge ${lat.latencyMs < 200 ? 'green' : 'amber'}`}>
                            {lat.latencyMs}ms
                          </span>
                        ) : (
                          <span className="badge red" title={lat.error}>超时</span>
                        )
                      ) : (
                        <span className="muted">-</span>
                      )}
                    </td>
                    <td className="nowrap">
                      <div style={{ display: 'flex', gap: 4 }}>
                        <button
                          className={`btn sm ${isActive ? 'danger' : 'success'}`}
                          disabled={busyNodeId === n.id}
                          onClick={() => (isActive ? handleStopCore() : handleActivateNode(n))}
                        >
                          {isActive ? <Square size={11} /> : <Play size={11} />}
                          {isActive ? '停止' : busyNodeId === n.id ? '启动' : '启用'}
                        </button>
                        <button className="btn sm" onClick={() => handleTestNode(n)} title="TCP 测速">
                          <Zap size={11} />
                        </button>
                        <button className="btn sm" onClick={() => handleCopyLinks(n.id)} title="复制分享链接">
                          <Copy size={11} />
                        </button>
                        <button className="btn sm" onClick={() => setEditing({ ...n })} title="编辑">
                          <Edit3 size={11} />
                        </button>
                        <button className="btn sm danger" onClick={() => handleDeleteNode(n)} title="删除">
                          <Trash2 size={11} />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>

      {/* Batch Import Modal */}
      {importOpen && (
        <div className="modal-backdrop" onClick={() => setImportOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>批量导入 V2RayN 分享链接或 Xray JSON</span>
              <button className="btn sm" onClick={() => setImportOpen(false)}>关闭</button>
            </div>
            <div className="modal-body">
              {isWails() && (
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: 10, background: '#0f172a', borderRadius: 8, border: '1px solid var(--border)' }}>
                  <span className="muted">从本地文件导入（支持分享链接 .txt 或 V2RayN/Xray config.json）</span>
                  <button className="btn sm" onClick={handleImportFile}>
                    <FolderOpen size={13} /> 选择文件
                  </button>
                </div>
              )}
              <div className="field">
                <label>粘贴一条或多条分享链接（支持 Base64 订阅内容或原生 Xray JSON）</label>
                <textarea
                  className="textarea"
                  style={{ minHeight: 150 }}
                  placeholder={'vmess://...\nvless://uuid@host:443?security=reality&pbk=...#节点名\ntrojan://pass@host:443#节点名\nss://...'}
                  value={importText}
                  onChange={(e) => setImportText(e.target.value)}
                />
              </div>
            </div>
            <div className="modal-footer">
              <span className="muted" style={{ fontSize: 11.5 }}>
                兼容 V2RayN 导出的所有主流协议链接
              </span>
              <button className="btn primary" onClick={handleImportText}>
                解析并导入节点
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Subscriptions Modal */}
      {subsOpen && (
        <div className="modal-backdrop" onClick={() => setSubsOpen(false)}>
          <div className="modal" style={{ maxWidth: 680 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>V2RayN 订阅管理</span>
              <button className="btn sm" onClick={() => setSubsOpen(false)}>关闭</button>
            </div>
            <div className="modal-body">
              <div className="form-grid">
                <div className="field">
                  <label>订阅名称</label>
                  <input
                    className="input"
                    placeholder="例如：机场主力订阅"
                    value={subDraft.name}
                    onChange={(e) => setSubDraft({ ...subDraft, name: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>订阅 URL</label>
                  <div className="input-row">
                    <input
                      className="input mono"
                      placeholder="https://..."
                      value={subDraft.url}
                      onChange={(e) => setSubDraft({ ...subDraft, url: e.target.value })}
                    />
                    <button className="btn primary" onClick={handleAddSub}>添加</button>
                  </div>
                </div>
                <div className="field">
                  <label>自动定时刷新间隔（小时，0=不自动）</label>
                  <input
                    type="number"
                    className="input mono"
                    value={subDraft.autoUpdateHours ?? 12}
                    onChange={(e) => setSubDraft({ ...subDraft, autoUpdateHours: Number(e.target.value) || 0 })}
                  />
                </div>
                <div className="field">
                  <label>排除节点关键词（竖线分隔）</label>
                  <input
                    className="input"
                    placeholder="过期|剩余流量|官网|到期"
                    value={subDraft.filterExclude || ''}
                    onChange={(e) => setSubDraft({ ...subDraft, filterExclude: e.target.value })}
                  />
                </div>
              </div>

              {subs.length === 0 ? (
                <div className="empty-state" style={{ padding: 20 }}>暂无订阅</div>
              ) : (
                <table>
                  <thead>
                    <tr>
                      <th>名称</th>
                      <th>节点数</th>
                      <th>上次更新</th>
                      <th style={{ width: 140 }}>操作</th>
                    </tr>
                  </thead>
                  <tbody>
                    {subs.map((s) => (
                      <tr key={s.id}>
                        <td>
                          <div style={{ fontWeight: 600 }}>{s.name}</div>
                          <div className="mono muted" style={{ fontSize: 11, maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                            {s.url}
                          </div>
                        </td>
                        <td className="mono">{s.nodeCount}</td>
                        <td className="mono muted">{s.updatedAt || '未更新'}</td>
                        <td>
                          <div style={{ display: 'flex', gap: 6 }}>
                            <button
                              className="btn sm primary"
                              disabled={refreshingSubId === s.id}
                              onClick={() => handleRefreshSub(s)}
                            >
                              <RefreshCw size={11} /> {refreshingSubId === s.id ? '拉取中' : '更新'}
                            </button>
                            <button className="btn sm danger" onClick={() => handleDeleteSub(s)}>
                              <Trash2 size={11} />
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
        </div>
      )}

      {/* Core Settings Modal */}
      {coreCfgOpen && (
        <div className="modal-backdrop" onClick={() => setCoreCfgOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>V2Ray / Xray 核心设置</span>
              <button className="btn sm" onClick={() => setCoreCfgOpen(false)}>关闭</button>
            </div>
            <div className="modal-body">
              <div className="form-grid">
                <div className="field full">
                  <label>xray.exe 路径（留空则自动查找同目录或 PATH 中的 xray.exe）</label>
                  <div className="input-row">
                    <input
                      className="input mono"
                      placeholder={status?.corePath || '自动检测 dist/xray.exe'}
                      value={coreForm.corePath}
                      onChange={(e) => setCoreForm({ ...coreForm, corePath: e.target.value })}
                    />
                    {isWails() && (
                      <button className="btn" onClick={handlePickCoreExe}>
                        <FolderOpen size={14} /> 浏览
                      </button>
                    )}
                  </div>
                </div>
                <div className="field">
                  <label>本地 SOCKS5 监听地址</label>
                  <input
                    className="input mono"
                    value={coreForm.localSocksAddr}
                    onChange={(e) => setCoreForm({ ...coreForm, localSocksAddr: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>本地 HTTP 监听地址</label>
                  <input
                    className="input mono"
                    value={coreForm.localHttpAddr}
                    onChange={(e) => setCoreForm({ ...coreForm, localHttpAddr: e.target.value })}
                  />
                </div>
                <div className="field full">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={coreForm.bypassCn}
                      onChange={(e) => setCoreForm({ ...coreForm, bypassCn: e.target.checked })}
                    />
                    在 Xray 内核中自动绕过大陆 IP 与域名（需同目录存在 geoip.dat / geosite.dat）
                  </label>
                </div>
                <div className="field full">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={coreForm.autoStart}
                      onChange={(e) => setCoreForm({ ...coreForm, autoStart: e.target.checked })}
                    />
                    软件启动时自动启动上次选中的 V2Ray 节点
                  </label>
                </div>
                <div className="field full">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={coreForm.allowLan}
                      onChange={(e) => setCoreForm({ ...coreForm, allowLan: e.target.checked })}
                    />
                    允许局域网设备共享代理（监听 <code>0.0.0.0</code>，手机/测试机可直连本机代理端口）
                  </label>
                  {coreForm.allowLan && lanIps.length > 0 && (
                    <div className="muted mono" style={{ fontSize: 11.5, marginTop: 4 }}>
                      局域网连接地址：{lanIps.map((ip) => `${ip}:${(coreForm.localHttpAddr.split(':')[1] || '10809')} (HTTP) / ${ip}:${(coreForm.localSocksAddr.split(':')[1] || '10808')} (SOCKS5)`).join('  |  ')}
                    </div>
                  )}
                </div>
                <div className="field full">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={coreForm.autoFailover}
                      onChange={(e) => setCoreForm({ ...coreForm, autoFailover: e.target.checked })}
                    />
                    开启断线自动故障转移（连续 2 次真连接探测失败自动切换至最快备用节点）
                  </label>
                </div>
                <div className="field">
                  <label>健康探测间隔（秒）</label>
                  <input
                    type="number"
                    className="input mono"
                    value={coreForm.failoverIntervalSec}
                    onChange={(e) =>
                      setCoreForm({ ...coreForm, failoverIntervalSec: Number(e.target.value) || 60 })
                    }
                  />
                </div>
                <div className="field">
                  <label>真连接测试 URL (HTTP 204)</label>
                  <input
                    className="input mono"
                    value={coreForm.latencyTestUrl}
                    onChange={(e) => setCoreForm({ ...coreForm, latencyTestUrl: e.target.value })}
                  />
                </div>
              </div>
            </div>
            <div className="modal-footer">
              <span className="muted" style={{ fontSize: 11.5 }}>保存后若核心运行中会自动热重启应用</span>
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn" onClick={() => setCoreCfgOpen(false)}>取消</button>
                <button className="btn primary" onClick={handleSaveCoreSettings}>保存设置</button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Node Editor Modal */}
      {editing && (
        <div className="modal-backdrop" onClick={() => setEditing(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>{editing.id ? '编辑 V2Ray 节点' : '新建 V2Ray 节点'}</span>
              <button className="btn sm" onClick={() => setEditing(null)}>关闭</button>
            </div>
            <div className="modal-body">
              <div className="form-grid">
                <div className="field">
                  <label>节点名称</label>
                  <input
                    className="input"
                    value={editing.name}
                    onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>协议</label>
                  <select
                    className="select"
                    value={editing.protocol}
                    onChange={(e) =>
                      setEditing({ ...editing, protocol: e.target.value as V2RayNode['protocol'] })
                    }
                  >
                    <option value="vless">VLESS (支持 Vision / REALITY)</option>
                    <option value="vmess">VMess</option>
                    <option value="trojan">Trojan</option>
                    <option value="shadowsocks">Shadowsocks</option>
                  </select>
                </div>
                <div className="field">
                  <label>服务器地址</label>
                  <input
                    className="input mono"
                    value={editing.address}
                    onChange={(e) => setEditing({ ...editing, address: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>端口</label>
                  <input
                    type="number"
                    className="input mono"
                    value={editing.port}
                    onChange={(e) => setEditing({ ...editing, port: Number(e.target.value) || 443 })}
                  />
                </div>
                <div className="field full">
                  <label>
                    {editing.protocol === 'trojan' || editing.protocol === 'shadowsocks'
                      ? '密码 (Password)'
                      : '用户 ID (UUID)'}
                  </label>
                  <input
                    className="input mono"
                    value={editing.uuid}
                    onChange={(e) => setEditing({ ...editing, uuid: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>加密方式 (Security / Method)</label>
                  <input
                    className="input mono"
                    placeholder={editing.protocol === 'vless' ? 'none' : editing.protocol === 'shadowsocks' ? 'aes-256-gcm' : 'auto'}
                    value={editing.security}
                    onChange={(e) => setEditing({ ...editing, security: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>传输协议 (Network)</label>
                  <select
                    className="select"
                    value={editing.network || 'tcp'}
                    onChange={(e) => setEditing({ ...editing, network: e.target.value })}
                  >
                    <option value="tcp">TCP</option>
                    <option value="ws">WebSocket (ws)</option>
                    <option value="grpc">gRPC</option>
                    <option value="httpupgrade">HTTPUpgrade</option>
                    <option value="xhttp">XHTTP</option>
                  </select>
                </div>
                <div className="field">
                  <label>传输安全 (TLS / REALITY)</label>
                  <select
                    className="select"
                    value={editing.tls || ''}
                    onChange={(e) => setEditing({ ...editing, tls: e.target.value })}
                  >
                    <option value="">无 (none)</option>
                    <option value="tls">TLS</option>
                    <option value="reality">REALITY</option>
                  </select>
                </div>
                <div className="field">
                  <label>SNI / 伪装域名</label>
                  <input
                    className="input mono"
                    value={editing.sni}
                    onChange={(e) => setEditing({ ...editing, sni: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>Path / gRPC ServiceName</label>
                  <input
                    className="input mono"
                    value={editing.path}
                    onChange={(e) => setEditing({ ...editing, path: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>Host 伪装头</label>
                  <input
                    className="input mono"
                    value={editing.host}
                    onChange={(e) => setEditing({ ...editing, host: e.target.value })}
                  />
                </div>
                {editing.protocol === 'vless' && (
                  <div className="field">
                    <label>Flow（如 xtls-rprx-vision）</label>
                    <input
                      className="input mono"
                      value={editing.flow}
                      onChange={(e) => setEditing({ ...editing, flow: e.target.value })}
                    />
                  </div>
                )}
                {editing.tls === 'reality' && (
                  <>
                    <div className="field full">
                      <label>REALITY PublicKey (pbk)</label>
                      <input
                        className="input mono"
                        value={editing.publicKey}
                        onChange={(e) => setEditing({ ...editing, publicKey: e.target.value })}
                      />
                    </div>
                    <div className="field">
                      <label>REALITY ShortId (sid)</label>
                      <input
                        className="input mono"
                        value={editing.shortId}
                        onChange={(e) => setEditing({ ...editing, shortId: e.target.value })}
                      />
                    </div>
                    <div className="field">
                      <label>uTLS Fingerprint (fp)</label>
                      <input
                        className="input mono"
                        placeholder="chrome"
                        value={editing.fingerprint}
                        onChange={(e) => setEditing({ ...editing, fingerprint: e.target.value })}
                      />
                    </div>
                  </>
                )}
                <div className="field full">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={editing.allowInsecure}
                      onChange={(e) => setEditing({ ...editing, allowInsecure: e.target.checked })}
                    />
                    跳过 TLS 证书校验 (allowInsecure)
                  </label>
                </div>
              </div>
            </div>
            <div className="modal-footer">
              <button className="btn" onClick={() => setEditing(null)}>取消</button>
              <button className="btn primary" onClick={handleSaveNode}>保存节点</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
