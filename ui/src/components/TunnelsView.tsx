import React, { useState } from 'react';
import {
  FileCode,
  FolderOpen,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  Square,
  Terminal,
  Trash2,
  Edit3,
  Zap,
} from 'lucide-react';
import { api, formatBytes, isWails } from '../api';
import type { CheckResult, PortConflict, PortForwardConfig, Profile, TunnelConfig, TunnelStatus } from '../types';

interface Props {
  profile: Profile;
  statuses: TunnelStatus[];
  onProfileChange: (p: Profile) => void;
  onNotify: (msg: string, ok?: boolean) => void;
}

const emptyTunnel = (): TunnelConfig => ({
  id: '',
  name: '',
  group: '',
  enabled: true,
  autoConnect: true,
  host: '',
  port: 22,
  username: 'root',
  authType: 'key',
  privateKeyPath: '',
  passphrase: '',
  password: '',
  exposeLocalSocks: true,
  localSocksAddr: '127.0.0.1:11080',
  localForwards: [],
  remoteForwards: [],
  upstreamType: '',
  upstreamId: '',
  keepaliveInterval: 60,
  keepaliveMaxMissed: 3,
  autoReconnect: true,
  reconnectDelaySec: 5,
  hostKeyPolicy: 'tofu',
  knownHostFingerprint: '',
});

const parseBatchForwardLines = (text: string): { items: PortForwardConfig[]; errors: string[] } => {
  const items: PortForwardConfig[] = [];
  const errors: string[] = [];
  const lines = text.split(/\r?\n/);
  for (const rawLine of lines) {
    let line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    line = line.replace(/^-L\s*/i, '').replace(/^["']|["'],?$/g, '').trim();
    if (!line) continue;
    const parts = line.split(':');
    let bindAddr = '127.0.0.1';
    let localPortStr = '';
    let remoteHost = '';
    let remotePortStr = '';
    if (parts.length === 3) {
      [localPortStr, remoteHost, remotePortStr] = parts;
    } else if (parts.length === 4) {
      [bindAddr, localPortStr, remoteHost, remotePortStr] = parts;
      if (!bindAddr) bindAddr = '127.0.0.1';
      if (bindAddr === '*') bindAddr = '0.0.0.0';
    } else {
      errors.push(`格式无效: ${rawLine}`);
      continue;
    }
    const localPort = Number(localPortStr);
    const remotePort = Number(remotePortStr);
    if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535 || !remoteHost.trim() || !Number.isInteger(remotePort) || remotePort < 1 || remotePort > 65535) {
      errors.push(`端口或主机无效: ${rawLine}`);
      continue;
    }
    items.push({
      bindAddr: bindAddr.trim(),
      localPort,
      remoteHost: remoteHost.trim(),
      remotePort,
    });
  }
  return { items, errors };
};

export const TunnelsView: React.FC<Props> = ({
  profile,
  statuses,
  onProfileChange,
  onNotify,
}) => {
  const [editing, setEditing] = useState<TunnelConfig | null>(null);
  const [importOpen, setImportOpen] = useState(false);
  const [sshCmdText, setSshCmdText] = useState('');
  const [batchForwardOpen, setBatchForwardOpen] = useState(false);
  const [batchForwardText, setBatchForwardText] = useState('');
  const [selectedGroup, setSelectedGroup] = useState<string>('__all__');
  const [conflictsByTunnel, setConflictsByTunnel] = useState<Record<string, PortConflict[]>>({});
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<CheckResult | null>(null);

  const statusMap = new Map<string, TunnelStatus>();
  statuses.forEach((s) => statusMap.set(s.id, s));

  const groups = Array.from(
    new Set(profile.tunnels.map((t) => (t.group || '').trim()).filter(Boolean))
  );
  const visibleTunnels =
    selectedGroup === '__all__'
      ? profile.tunnels
      : profile.tunnels.filter((t) => (t.group || '').trim() === selectedGroup);

  const handleImportSSHConfig = async () => {
    try {
      const res = await api.importOpenSSHConfig('');
      onProfileChange(res.profile);
      onNotify(`已从 ~/.ssh/config 导入 ${res.added} 条 SSH 隧道配置`);
    } catch (e: any) {
      onNotify(e.message || '导入 ~/.ssh/config 失败', false);
    }
  };

  const handleCheckConflicts = async (t: TunnelConfig) => {
    try {
      const list = await api.checkTunnelPortConflicts(t.id);
      setConflictsByTunnel((prev) => ({ ...prev, [t.id]: list || [] }));
      if (!list || list.length === 0) {
        onNotify(`隧道 [${t.name}] 所有本地端口均空闲，无冲突`);
      } else {
        const desc = list.map((c) => `:${c.port}(${c.processName} PID ${c.pid})`).join(', ');
        onNotify(`发现 ${list.length} 个本地端口占用冲突：${desc}`, false);
      }
    } catch (e: any) {
      onNotify(e.message || '端口冲突检测失败', false);
    }
  };

  const handleGroupAction = async (group: string, start: boolean) => {
    try {
      if (start) {
        await api.startTunnelGroup(group);
        onNotify(`已批量连接分组 [${group}]`);
      } else {
        await api.stopTunnelGroup(group);
        onNotify(`已批量断开分组 [${group}]`);
      }
    } catch (e: any) {
      onNotify(e.message || '分组操作失败', false);
    }
  };

  const openNew = () => {
    setTestResult(null);
    setBatchForwardOpen(false);
    setBatchForwardText('');
    setEditing(emptyTunnel());
  };

  const openEdit = (t: TunnelConfig) => {
    setTestResult(null);
    setBatchForwardOpen(false);
    setBatchForwardText('');
    setEditing({
      ...t,
      group: t.group || '',
      localForwards: (t.localForwards || []).map((fw) => ({ ...fw })),
      remoteForwards: (t.remoteForwards || []).map((fw) => ({ ...fw })),
    });
  };

  const handleSave = async () => {
    if (!editing) return;
    if (!editing.host.trim() || !editing.username.trim()) {
      onNotify('请填写 SSH 服务器地址和用户名', false);
      return;
    }
    const cleanForwards = (editing.localForwards || [])
      .filter((fw) => fw.localPort > 0 && fw.remoteHost.trim() && fw.remotePort > 0)
      .map((fw) => ({
        bindAddr: fw.bindAddr.trim() || '127.0.0.1',
        localPort: Number(fw.localPort),
        remoteHost: fw.remoteHost.trim(),
        remotePort: Number(fw.remotePort),
      }));
    const cleanRemoteForwards = (editing.remoteForwards || [])
      .filter((fw) => fw.remotePort > 0 && fw.localPort > 0)
      .map((fw) => ({
        bindAddr: fw.bindAddr.trim() || '127.0.0.1',
        remotePort: Number(fw.remotePort),
        remoteHost: fw.remoteHost.trim() || '127.0.0.1',
        localPort: Number(fw.localPort),
      }));
    const payload = {
      ...editing,
      group: (editing.group || '').trim(),
      localForwards: cleanForwards,
      remoteForwards: cleanRemoteForwards,
      name: editing.name.trim() || `${editing.username}@${editing.host}:${editing.port}`,
    };
    try {
      const next = await api.saveTunnel(payload);
      onProfileChange(next);
      setEditing(null);
      onNotify(`SSH 隧道 [${payload.name}] 已保存`);
    } catch (e: any) {
      onNotify(e.message || '保存失败', false);
    }
  };

  const handleDelete = async (t: TunnelConfig) => {
    try {
      const next = await api.deleteTunnel(t.id);
      onProfileChange(next);
      onNotify(`已删除 SSH 隧道 [${t.name}]`);
    } catch (e: any) {
      onNotify(e.message || '删除失败', false);
    }
  };

  const handleConnectToggle = async (t: TunnelConfig, connectedOrBusy: boolean) => {
    try {
      if (connectedOrBusy) {
        await api.disconnectTunnel(t.id);
        onNotify(`已断开隧道 [${t.name}]`);
      } else {
        await api.connectTunnel(t.id);
        onNotify(`正在连接隧道 [${t.name}]...`);
      }
    } catch (e: any) {
      onNotify(e.message || '操作失败', false);
    }
  };

  const handleTest = async (t: TunnelConfig) => {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await api.testTunnel(t, '');
      setTestResult(res);
      onNotify(res.ok ? res.message : `测试失败: ${res.error}`, res.ok);
    } catch (e: any) {
      onNotify(e.message || '测试失败', false);
    } finally {
      setTesting(false);
    }
  };

  const handlePickKey = async () => {
    if (!editing) return;
    try {
      const path = await api.pickFile('选择 SSH 私钥文件 (id_ed25519 / id_rsa)', '*.*');
      if (path) setEditing({ ...editing, privateKeyPath: path, authType: 'key' });
    } catch (e: any) {
      onNotify(e.message, false);
    }
  };

  const handleImportFile = async () => {
    try {
      const parsed = await api.importSSHFile();
      if (parsed && parsed.host) {
        setImportOpen(false);
        setTestResult(null);
        setBatchForwardOpen(false);
        setEditing({
          ...parsed,
          localForwards: parsed.localForwards || [],
        });
        const fwCount = parsed.localForwards?.length || 0;
        onNotify(
          fwCount > 0
            ? `已解析 SSH 隧道及 ${fwCount} 条 -L 端口转发规则，请确认后保存`
            : '已从脚本解析 SSH 隧道参数，请确认后保存'
        );
      }
    } catch (e: any) {
      onNotify(e.message || '导入失败', false);
    }
  };

  const handleParseCommand = async () => {
    if (!sshCmdText.trim()) {
      onNotify('请粘贴 ssh 命令、.ps1 或 .bat 脚本内容', false);
      return;
    }
    try {
      const parsed = await api.parseSSHCommand(sshCmdText);
      setImportOpen(false);
      setSshCmdText('');
      setTestResult(null);
      setBatchForwardOpen(false);
      setEditing({
        ...parsed,
        localForwards: parsed.localForwards || [],
      });
      const fwCount = parsed.localForwards?.length || 0;
      onNotify(
        fwCount > 0
          ? `已解析 SSH 配置及 ${fwCount} 条 -L 端口转发规则，请核对私钥路径后保存`
          : '已解析 SSH 命令，请核对私钥路径后保存'
      );
    } catch (e: any) {
      onNotify(e.message || '解析失败', false);
    }
  };

  const handleAddForwardRow = () => {
    if (!editing) return;
    setEditing({
      ...editing,
      localForwards: [
        ...(editing.localForwards || []),
        { bindAddr: '127.0.0.1', localPort: 0, remoteHost: '127.0.0.1', remotePort: 0 },
      ],
    });
  };

  const handleUpdateForwardRow = (idx: number, patch: Partial<PortForwardConfig>) => {
    if (!editing) return;
    const next = (editing.localForwards || []).map((fw, i) =>
      i === idx ? { ...fw, ...patch } : fw
    );
    setEditing({ ...editing, localForwards: next });
  };

  const handleRemoveForwardRow = (idx: number) => {
    if (!editing) return;
    setEditing({
      ...editing,
      localForwards: (editing.localForwards || []).filter((_, i) => i !== idx),
    });
  };

  const handleApplyBatchForwards = () => {
    if (!editing || !batchForwardText.trim()) return;
    const { items, errors } = parseBatchForwardLines(batchForwardText);
    if (items.length === 0) {
      onNotify(errors[0] || '未解析到有效的端口转发条目', false);
      return;
    }
    setEditing({
      ...editing,
      localForwards: [...(editing.localForwards || []), ...items],
    });
    setBatchForwardText('');
    setBatchForwardOpen(false);
    onNotify(
      errors.length > 0
        ? `已追加 ${items.length} 条端口转发（忽略 ${errors.length} 条无效行）`
        : `已追加 ${items.length} 条本地端口转发`
    );
  };

  const renderStateBadge = (state?: string) => {
    switch (state) {
      case 'connected':
        return (
          <span className="badge green">
            <span className="status-dot green" /> 已连接
          </span>
        );
      case 'connecting':
        return (
          <span className="badge blue">
            <span className="status-dot blue" /> 连接中
          </span>
        );
      case 'reconnecting':
        return (
          <span className="badge amber">
            <span className="status-dot amber" /> 重连中
          </span>
        );
      case 'error':
        return (
          <span className="badge red">
            <span className="status-dot red" /> 异常
          </span>
        );
      default:
        return (
          <span className="badge gray">
            <span className="status-dot gray" /> 未连接
          </span>
        );
    }
  };

  return (
    <div className="panel" style={{ flex: 1 }}>
      <div className="panel-header">
        <div className="panel-title">
          <Terminal size={16} color="#38bdf8" />
          <span>SSH 隧道管理（内置原生客户端）</span>
        </div>
        <div className="panel-tools">
          <button className="btn" onClick={handleImportSSHConfig} title="直接读取本机 ~/.ssh/config 导入所有 Host">
            <FolderOpen size={14} /> 导入 ~/.ssh/config
          </button>
          <button className="btn" onClick={() => setImportOpen(true)}>
            <FileCode size={14} /> 导入脚本 (.ps1 / .bat)
          </button>
          <button className="btn primary" onClick={openNew}>
            <Plus size={14} /> 新建 SSH 隧道
          </button>
        </div>
      </div>

      {groups.length > 0 && (
        <div className="panel-subbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <span className="muted" style={{ fontSize: 12 }}>分组：</span>
            <button
              className={`btn sm ${selectedGroup === '__all__' ? 'primary' : ''}`}
              onClick={() => setSelectedGroup('__all__')}
            >
              全部 ({profile.tunnels.length})
            </button>
            {groups.map((g) => (
              <button
                key={g}
                className={`btn sm ${selectedGroup === g ? 'primary' : ''}`}
                onClick={() => setSelectedGroup(g)}
              >
                {g} ({profile.tunnels.filter((t) => (t.group || '').trim() === g).length})
              </button>
            ))}
          </div>
          {selectedGroup !== '__all__' && (
            <div style={{ display: 'flex', gap: 6 }}>
              <button className="btn sm success" onClick={() => handleGroupAction(selectedGroup, true)}>
                <Play size={11} /> 整组连接
              </button>
              <button className="btn sm danger" onClick={() => handleGroupAction(selectedGroup, false)}>
                <Square size={11} /> 整组断开
              </button>
            </div>
          )}
        </div>
      )}

      <div className="panel-body">
        {profile.tunnels.length === 0 ? (
          <div className="empty-state">
            <Terminal size={36} strokeWidth={1.5} />
            <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>尚未配置 SSH 隧道</div>
            <div style={{ maxWidth: 480 }}>
              可直接点击“导入 SSH 脚本 (.ps1 / .bat)”导入类似 <code>SSH-Tunnel.ps1</code>、<code>Start-Tunnel.bat</code> 或 <code>sshd.bat</code> 的配置，或手动新建隧道。
              原生同时支持 <code>-D</code> 动态 SOCKS5 与多条 <code>-L</code> 本地端口转发。
            </div>
            <div style={{ display: 'flex', gap: 10, marginTop: 6 }}>
              <button className="btn" onClick={() => setImportOpen(true)}>
                <FileCode size={14} /> 导入 .ps1 / .bat / 命令
              </button>
              <button className="btn primary" onClick={openNew}>
                <Plus size={14} /> 新建隧道
              </button>
            </div>
          </div>
        ) : (
          <div className="tunnel-grid">
            {visibleTunnels.map((t) => {
              const st = statusMap.get(t.id);
              const conflicts = conflictsByTunnel[t.id] || [];
              const isBusy =
                st?.state === 'connected' ||
                st?.state === 'connecting' ||
                st?.state === 'reconnecting';
              return (
                <div
                  key={t.id}
                  className={`tunnel-card ${st?.state === 'connected' ? 'connected' : ''}`}
                >
                  <div className="tunnel-card-head">
                    <div>
                      <div style={{ fontWeight: 700, fontSize: 14, display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span>{t.name}</span>
                        {t.group && <span className="badge gray">{t.group}</span>}
                        {t.autoConnect && <span className="badge blue">自启</span>}
                        {(t.remoteForwards?.length || 0) > 0 && (
                          <span className="badge amber">-R {t.remoteForwards!.length}条</span>
                        )}
                        {t.upstreamType && (
                          <span className="badge purple" title="通过前置代理或跳板机串联连接">
                            链路:{t.upstreamType === 'v2ray' ? 'V2Ray' : t.upstreamType === 'tunnel' ? 'SSH跳板' : '代理'}
                          </span>
                        )}
                      </div>
                      <div className="mono muted" style={{ marginTop: 3 }}>
                        {t.username}@{t.host}:{t.port}
                      </div>
                    </div>
                    {renderStateBadge(st?.state)}
                  </div>

                  <div className="tunnel-meta">
                    <div>
                      认证方式：
                      <strong style={{ color: 'var(--text-primary)' }}>
                        {t.authType === 'key' ? '私钥文件' : '密码'}
                      </strong>
                    </div>
                    <div>
                      心跳保活：
                      <strong style={{ color: 'var(--text-primary)' }}>{t.keepaliveInterval}s</strong>
                    </div>
                    <div>
                      本地 SOCKS5：
                      <strong className="mono" style={{ color: t.exposeLocalSocks ? '#4ade80' : 'var(--text-muted)' }}>
                        {t.exposeLocalSocks ? st?.localSocksAddr || t.localSocksAddr : '未开启'}
                      </strong>
                    </div>
                    <div>
                      端口转发 (-L)：
                      <strong className="mono" style={{ color: (t.localForwards?.length || 0) > 0 ? '#38bdf8' : 'var(--text-muted)' }}>
                        {(t.localForwards?.length || 0) > 0
                          ? st?.state === 'connected'
                            ? `${st.activeForwards?.length ?? 0}/${t.localForwards.length} 活跃`
                            : `${t.localForwards.length} 条规则`
                          : '无'}
                      </strong>
                    </div>
                    <div>
                      活跃通道 / 延迟：
                      <strong className="mono" style={{ color: 'var(--text-primary)' }}>
                        {st?.activeChannels ?? 0} / {st?.latencyMs ? `${st.latencyMs}ms` : '-'}
                      </strong>
                    </div>
                    <div>
                      累计流量 / 重连：
                      <strong className="mono" style={{ color: 'var(--text-primary)' }}>
                        ↑{formatBytes(st?.bytesSent ?? 0)} ↓{formatBytes(st?.bytesRecv ?? 0)} ({st?.reconnectCount ?? 0})
                      </strong>
                    </div>
                  </div>

                  {(t.localForwards?.length || 0) > 0 && (
                    <div className="forward-list">
                      {t.localForwards.map((fw, idx) => {
                        const bind = fw.bindAddr || '127.0.0.1';
                        const fullLabel = `${bind}:${fw.localPort} -> ${fw.remoteHost}:${fw.remotePort}`;
                        const shortLabel = `${bind === '127.0.0.1' ? '' : bind}:${fw.localPort} → ${fw.remoteHost}:${fw.remotePort}`;
                        const isActive = st?.state === 'connected' && (st.activeForwards || []).includes(fullLabel);
                        return (
                          <span
                            key={`${fw.bindAddr}-${fw.localPort}-${fw.remoteHost}-${fw.remotePort}-${idx}`}
                            className={`forward-chip ${isActive ? 'active' : ''}`}
                            title={fullLabel}
                          >
                            {shortLabel}
                          </span>
                        );
                      })}
                    </div>
                  )}

                  {conflicts.length > 0 && (
                    <div
                      style={{
                        background: 'rgba(245, 158, 11, 0.14)',
                        color: '#fbbf24',
                        padding: '6px 9px',
                        borderRadius: 6,
                        fontSize: 11.5,
                      }}
                    >
                      端口冲突：{conflicts.map((c) => `:${c.port} 被 ${c.processName}(PID ${c.pid}) 占用`).join('；')}
                    </div>
                  )}

                  {st?.lastError && (
                    <div
                      style={{
                        background: 'var(--red-soft)',
                        color: '#fca5a5',
                        padding: '6px 9px',
                        borderRadius: 6,
                        fontSize: 11.5,
                        wordBreak: 'break-all',
                      }}
                    >
                      错误：{st.lastError}
                    </div>
                  )}

                  <div className="tunnel-card-foot">
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        className={`btn sm ${isBusy ? 'danger' : 'success'}`}
                        onClick={() => handleConnectToggle(t, isBusy)}
                      >
                        {isBusy ? <Square size={12} /> : <Play size={12} />}
                        {isBusy ? '断开' : '连接'}
                      </button>
                      <button
                        className="btn sm"
                        disabled={testing}
                        onClick={() => handleTest(t)}
                      >
                        <Zap size={12} /> 测试
                      </button>
                      <button
                        className="btn sm"
                        onClick={() => handleCheckConflicts(t)}
                        title="检查本地 -D / -L 端口是否被其他进程占用"
                      >
                        端口查重
                      </button>
                    </div>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button className="btn sm" onClick={() => openEdit(t)}>
                        <Edit3 size={12} /> 编辑
                      </button>
                      <button className="btn sm danger" onClick={() => handleDelete(t)}>
                        <Trash2 size={12} />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Import SSH command / .ps1 / .bat modal */}
      {importOpen && (
        <div className="modal-backdrop" onClick={() => setImportOpen(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>导入 SSH 命令或 .ps1 / .bat 启动脚本</span>
              <button className="btn sm" onClick={() => setImportOpen(false)}>关闭</button>
            </div>
            <div className="modal-body">
              {isWails() && (
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', padding: 12, background: '#0f172a', borderRadius: 8, border: '1px solid var(--border)' }}>
                  <div>
                    <div style={{ fontWeight: 600 }}>直接选择本地脚本文件（推荐）</div>
                    <div className="muted" style={{ fontSize: 12 }}>
                      支持 <code>.ps1</code>、<code>.bat</code>（自动跟踪 <code>-File</code> 目标脚本）并自动解析 <code>$PSScriptRoot</code> / 同目录私钥
                    </div>
                  </div>
                  <button className="btn primary" onClick={handleImportFile}>
                    <FolderOpen size={14} /> 选择 .ps1 / .bat / .sh
                  </button>
                </div>
              )}

              <div className="field">
                <label>或直接粘贴 SSH 命令 / PowerShell 脚本内容</label>
                <textarea
                  className="textarea"
                  style={{ minHeight: 110 }}
                  placeholder={'支持：\n1) ssh -D 127.0.0.1:11080 -L 5432:172.17.31.15:5432 -N root@host -p 22 -i key.pem\n2) 直接粘贴完整的 SSH-Tunnel.ps1（含 $tunnelArgs = @( "-L", ... ) 数组）'}
                  value={sshCmdText}
                  onChange={(e) => setSshCmdText(e.target.value)}
                />
              </div>
            </div>
            <div className="modal-footer">
              <span className="muted" style={{ fontSize: 11.5 }}>
                支持解析 -D / 多条 -L / -p / -i / -l / -o ServerAliveInterval 等参数
              </span>
              <button className="btn primary" onClick={handleParseCommand}>
                解析并填入配置
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Tunnel Editor Modal */}
      {editing && (
        <div className="modal-backdrop" onClick={() => setEditing(null)}>
          <div className="modal" style={{ maxWidth: 680 }} onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>{editing.id ? '编辑 SSH 隧道' : '新建 SSH 隧道'}</span>
              <button className="btn sm" onClick={() => setEditing(null)}>关闭</button>
            </div>
            <div className="modal-body">
              <div className="form-grid">
                <div className="field">
                  <label>隧道名称</label>
                  <input
                    className="input"
                    placeholder="例如：生产跳板机隧道"
                    value={editing.name}
                    onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>所属分组（可选，支持一键整组启停）</label>
                  <input
                    className="input"
                    placeholder="例如：开发环境 / 生产环境"
                    value={editing.group || ''}
                    onChange={(e) => setEditing({ ...editing, group: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>SSH 服务器地址 (Host)</label>
                  <input
                    className="input mono"
                    placeholder="1.2.3.4 或 ssh.example.com"
                    value={editing.host}
                    onChange={(e) => setEditing({ ...editing, host: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>端口 (Port)</label>
                  <input
                    type="number"
                    className="input mono"
                    value={editing.port}
                    onChange={(e) => setEditing({ ...editing, port: Number(e.target.value) || 22 })}
                  />
                </div>
                <div className="field">
                  <label>用户名 (Username)</label>
                  <input
                    className="input mono"
                    value={editing.username}
                    onChange={(e) => setEditing({ ...editing, username: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>认证方式</label>
                  <select
                    className="select"
                    value={editing.authType}
                    onChange={(e) =>
                      setEditing({ ...editing, authType: e.target.value as 'key' | 'password' })
                    }
                  >
                    <option value="key">SSH 私钥文件 (Ed25519 / RSA / ECDSA)</option>
                    <option value="password">用户名密码</option>
                  </select>
                </div>

                {editing.authType === 'key' ? (
                  <>
                    <div className="field full">
                      <label>私钥文件路径 (-i)</label>
                      <div className="input-row">
                        <input
                          className="input mono"
                          placeholder="C:\Users\you\.ssh\id_ed25519"
                          value={editing.privateKeyPath}
                          onChange={(e) =>
                            setEditing({ ...editing, privateKeyPath: e.target.value })
                          }
                        />
                        {isWails() && (
                          <button className="btn" onClick={handlePickKey}>
                            <KeyRound size={14} /> 浏览
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="field full">
                      <label>私钥口令 Passphrase（若私钥未加密请留空）</label>
                      <input
                        type="password"
                        className="input"
                        value={editing.passphrase}
                        onChange={(e) => setEditing({ ...editing, passphrase: e.target.value })}
                      />
                    </div>
                  </>
                ) : (
                  <div className="field full">
                    <label>SSH 密码（保存时使用 Windows DPAPI 加密）</label>
                    <input
                      type="password"
                      className="input"
                      value={editing.password}
                      onChange={(e) => setEditing({ ...editing, password: e.target.value })}
                    />
                  </div>
                )}

                <div className="field">
                  <label>心跳保活间隔（秒）</label>
                  <input
                    type="number"
                    className="input mono"
                    value={editing.keepaliveInterval}
                    onChange={(e) =>
                      setEditing({ ...editing, keepaliveInterval: Number(e.target.value) || 60 })
                    }
                  />
                </div>
                <div className="field">
                  <label>主机指纹校验策略</label>
                  <select
                    className="select"
                    value={editing.hostKeyPolicy}
                    onChange={(e) =>
                      setEditing({
                        ...editing,
                        hostKeyPolicy: e.target.value as 'tofu' | 'strict' | 'insecure',
                      })
                    }
                  >
                    <option value="tofu">首次信任并锁定指纹 (TOFU，推荐)</option>
                    <option value="strict">严格比对已存指纹</option>
                    <option value="insecure">不校验主机指纹</option>
                  </select>
                </div>

                <div className="field">
                  <label>前置代理 / 跳板机（代理链）</label>
                  <select
                    className="select"
                    value={editing.upstreamType || ''}
                    onChange={(e) =>
                      setEditing({
                        ...editing,
                        upstreamType: e.target.value as '' | 'v2ray' | 'proxy' | 'tunnel',
                        upstreamId: '',
                      })
                    }
                  >
                    <option value="">直连（不使用前置代理）</option>
                    <option value="v2ray">经由内置 V2Ray 代理连接</option>
                    <option value="proxy">经由代理服务器 (SOCKS5 / HTTP)</option>
                    <option value="tunnel">经由其他 SSH 隧道 (ProxyJump 多级跳板)</option>
                  </select>
                </div>
                {editing.upstreamType === 'proxy' && (
                  <div className="field">
                    <label>选择前置代理服务器</label>
                    <select
                      className="select"
                      value={editing.upstreamId || ''}
                      onChange={(e) => setEditing({ ...editing, upstreamId: e.target.value })}
                    >
                      <option value="">请选择代理服务器</option>
                      {profile.proxies.map((px) => (
                        <option key={px.id} value={px.id}>
                          {px.name} ({px.type}://{px.host}:{px.port})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                {editing.upstreamType === 'tunnel' && (
                  <div className="field">
                    <label>选择前置 SSH 跳板机隧道</label>
                    <select
                      className="select"
                      value={editing.upstreamId || ''}
                      onChange={(e) => setEditing({ ...editing, upstreamId: e.target.value })}
                    >
                      <option value="">请选择前置 SSH 隧道</option>
                      {profile.tunnels
                        .filter((other) => other.id !== editing.id)
                        .map((other) => (
                          <option key={other.id} value={other.id}>
                            {other.name} ({other.host}:{other.port})
                          </option>
                        ))}
                    </select>
                  </div>
                )}
                <div className="field full">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={editing.exposeLocalSocks}
                      onChange={(e) =>
                        setEditing({ ...editing, exposeLocalSocks: e.target.checked })
                      }
                    />
                    同时暴露本地 SOCKS5 动态端口（等价于 <code>ssh -D</code>，供其他软件共用）
                  </label>
                </div>

                {editing.exposeLocalSocks && (
                  <div className="field full">
                    <label>本地 SOCKS5 监听地址</label>
                    <input
                      className="input mono"
                      placeholder="127.0.0.1:11080"
                      value={editing.localSocksAddr}
                      onChange={(e) => setEditing({ ...editing, localSocksAddr: e.target.value })}
                    />
                  </div>
                )}

                <div className="field full">
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 }}>
                    <label style={{ margin: 0 }}>
                      本地端口转发（等价于多条 <code>ssh -L</code>，当前 {(editing.localForwards || []).length} 条）
                    </label>
                    <div style={{ display: 'flex', gap: 6 }}>
                      <button
                        type="button"
                        className="btn sm"
                        onClick={() => setBatchForwardOpen((v) => !v)}
                      >
                        {batchForwardOpen ? '收起批量粘贴' : '批量粘贴'}
                      </button>
                      <button
                        type="button"
                        className="btn sm primary"
                        onClick={handleAddForwardRow}
                      >
                        <Plus size={12} /> 添加转发
                      </button>
                    </div>
                  </div>

                  {batchForwardOpen && (
                    <div
                      style={{
                        background: '#0f172a',
                        border: '1px solid var(--border)',
                        borderRadius: 7,
                        padding: 8,
                        marginBottom: 8,
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 6,
                      }}
                    >
                      <textarea
                        className="textarea"
                        style={{ minHeight: 74 }}
                        placeholder={'每行一条，支持：\n5432:172.17.31.15:5432\n127.0.0.1:8080:localhost:8080\n-L 6379:172.17.31.15:6379'}
                        value={batchForwardText}
                        onChange={(e) => setBatchForwardText(e.target.value)}
                      />
                      <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 6 }}>
                        <button type="button" className="btn sm" onClick={() => setBatchForwardOpen(false)}>
                          取消
                        </button>
                        <button type="button" className="btn sm primary" onClick={handleApplyBatchForwards}>
                          追加到列表
                        </button>
                      </div>
                    </div>
                  )}

                  {(editing.localForwards || []).length > 0 ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 190, overflowY: 'auto', paddingRight: 2 }}>
                      <div className="forward-editor-row muted" style={{ fontSize: 11 }}>
                        <span>本地绑定 IP</span>
                        <span>本地端口</span>
                        <span>远端目标主机</span>
                        <span>远端端口</span>
                        <span />
                      </div>
                      {(editing.localForwards || []).map((fw, idx) => (
                        <div className="forward-editor-row" key={idx}>
                          <input
                            className="input mono"
                            placeholder="127.0.0.1"
                            value={fw.bindAddr}
                            onChange={(e) => handleUpdateForwardRow(idx, { bindAddr: e.target.value })}
                          />
                          <input
                            type="number"
                            className="input mono"
                            placeholder="5432"
                            value={fw.localPort || ''}
                            onChange={(e) =>
                              handleUpdateForwardRow(idx, { localPort: Number(e.target.value) || 0 })
                            }
                          />
                          <input
                            className="input mono"
                            placeholder="172.17.31.15 或 localhost"
                            value={fw.remoteHost}
                            onChange={(e) => handleUpdateForwardRow(idx, { remoteHost: e.target.value })}
                          />
                          <input
                            type="number"
                            className="input mono"
                            placeholder="5432"
                            value={fw.remotePort || ''}
                            onChange={(e) =>
                              handleUpdateForwardRow(idx, { remotePort: Number(e.target.value) || 0 })
                            }
                          />
                          <button
                            type="button"
                            className="btn sm danger"
                            title="删除该条转发"
                            onClick={() => handleRemoveForwardRow(idx)}
                            style={{ padding: '4px 6px', justifyContent: 'center' }}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="muted" style={{ fontSize: 11.5 }}>
                      暂未配置本地端口转发（导入含 <code>-L</code> 的脚本时会自动填充）
                    </div>
                  )}
                </div>

                <div className="field full">
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 4 }}>
                    <label style={{ margin: 0 }}>
                      远程端口转发（等价于 <code>ssh -R</code>，将本机服务暴露到远端，当前 {(editing.remoteForwards || []).length} 条）
                    </label>
                    <button
                      type="button"
                      className="btn sm"
                      onClick={() =>
                        setEditing({
                          ...editing,
                          remoteForwards: [
                            ...(editing.remoteForwards || []),
                            { bindAddr: '127.0.0.1', remotePort: 0, remoteHost: '127.0.0.1', localPort: 0 },
                          ],
                        })
                      }
                    >
                      <Plus size={12} /> 添加 -R 转发
                    </button>
                  </div>
                  {(editing.remoteForwards || []).length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                      <div className="forward-editor-row muted" style={{ fontSize: 11 }}>
                        <span>远端绑定 IP</span>
                        <span>远端端口</span>
                        <span>本机目标主机</span>
                        <span>本机端口</span>
                        <span />
                      </div>
                      {(editing.remoteForwards || []).map((rfw, idx) => (
                        <div className="forward-editor-row" key={idx}>
                          <input
                            className="input mono"
                            placeholder="127.0.0.1"
                            value={rfw.bindAddr}
                            onChange={(e) =>
                              setEditing({
                                ...editing,
                                remoteForwards: (editing.remoteForwards || []).map((x, i) =>
                                  i === idx ? { ...x, bindAddr: e.target.value } : x
                                ),
                              })
                            }
                          />
                          <input
                            type="number"
                            className="input mono"
                            placeholder="8080"
                            value={rfw.remotePort || ''}
                            onChange={(e) =>
                              setEditing({
                                ...editing,
                                remoteForwards: (editing.remoteForwards || []).map((x, i) =>
                                  i === idx ? { ...x, remotePort: Number(e.target.value) || 0 } : x
                                ),
                              })
                            }
                          />
                          <input
                            className="input mono"
                            placeholder="127.0.0.1"
                            value={rfw.remoteHost}
                            onChange={(e) =>
                              setEditing({
                                ...editing,
                                remoteForwards: (editing.remoteForwards || []).map((x, i) =>
                                  i === idx ? { ...x, remoteHost: e.target.value } : x
                                ),
                              })
                            }
                          />
                          <input
                            type="number"
                            className="input mono"
                            placeholder="3000"
                            value={rfw.localPort || ''}
                            onChange={(e) =>
                              setEditing({
                                ...editing,
                                remoteForwards: (editing.remoteForwards || []).map((x, i) =>
                                  i === idx ? { ...x, localPort: Number(e.target.value) || 0 } : x
                                ),
                              })
                            }
                          />
                          <button
                            type="button"
                            className="btn sm danger"
                            onClick={() =>
                              setEditing({
                                ...editing,
                                remoteForwards: (editing.remoteForwards || []).filter((_, i) => i !== idx),
                              })
                            }
                            style={{ padding: '4px 6px', justifyContent: 'center' }}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="field">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={editing.autoReconnect}
                      onChange={(e) => setEditing({ ...editing, autoReconnect: e.target.checked })}
                    />
                    断线自动重连
                  </label>
                </div>
                <div className="field">
                  <label className="checkbox-row">
                    <input
                      type="checkbox"
                      checked={editing.autoConnect}
                      onChange={(e) => setEditing({ ...editing, autoConnect: e.target.checked })}
                    />
                    软件启动时自动连接
                  </label>
                </div>
              </div>

              {testResult && (
                <div
                  style={{
                    padding: '8px 12px',
                    borderRadius: 6,
                    fontSize: 12,
                    background: testResult.ok ? 'var(--green-soft)' : 'var(--red-soft)',
                    color: testResult.ok ? '#86efac' : '#fca5a5',
                  }}
                >
                  {testResult.ok ? testResult.message : `连接失败: ${testResult.error}`}
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button className="btn" disabled={testing} onClick={() => handleTest(editing)}>
                <RefreshCw size={13} /> {testing ? '测试中...' : '测试 SSH 连通性'}
              </button>
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn" onClick={() => setEditing(null)}>取消</button>
                <button className="btn primary" onClick={handleSave}>保存隧道</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
