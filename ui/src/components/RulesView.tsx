import React, { useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  Edit3,
  FolderOpen,
  Plus,
  Shield,
  Trash2,
} from 'lucide-react';
import { api, isWails } from '../api';
import type { Profile, RuleConfig, RunningProcess } from '../types';

interface Props {
  profile: Profile;
  onProfileChange: (p: Profile) => void;
  onNotify: (msg: string, ok?: boolean) => void;
  initialDraft?: RuleConfig | null;
  onConsumeDraft?: () => void;
}

const emptyRule = (): RuleConfig => ({
  id: '',
  name: '',
  enabled: true,
  applications: 'Any',
  targetHosts: 'Any',
  targetPorts: 'Any',
  action: 'direct',
  targetId: '',
});

export const RulesView: React.FC<Props> = ({
  profile,
  onProfileChange,
  onNotify,
  initialDraft,
  onConsumeDraft,
}) => {
  const [editing, setEditing] = useState<RuleConfig | null>(initialDraft || null);
  const [runningProcs, setRunningProcs] = useState<RunningProcess[]>([]);

  const loadRunningProcs = async () => {
    try {
      const list = await api.listRunningProcesses();
      setRunningProcs(list || []);
    } catch {
      // ignore
    }
  };

  React.useEffect(() => {
    if (editing && !editing.isDefault && runningProcs.length === 0) {
      loadRunningProcs();
    }
  }, [editing]);

  const appendProcessToRule = (procName: string) => {
    if (!editing || !procName) return;
    const cur = editing.applications.trim();
    if (!cur || cur.toLowerCase() === 'any') {
      setEditing({ ...editing, applications: procName });
      return;
    }
    const parts = cur.split(';').map((s) => s.trim()).filter(Boolean);
    if (!parts.some((p) => p.toLowerCase() === procName.toLowerCase())) {
      parts.push(procName);
    }
    setEditing({ ...editing, applications: parts.join('; ') });
  };

  React.useEffect(() => {
    if (initialDraft) {
      setEditing(initialDraft);
      onConsumeDraft?.();
    }
  }, [initialDraft, onConsumeDraft]);

  const tunnelMap = new Map(profile.tunnels.map((t) => [t.id, t]));
  const proxyMap = new Map(profile.proxies.map((p) => [p.id, p]));

  const resolveActionLabel = (r: RuleConfig) => {
    switch (r.action) {
      case 'direct':
        return <span className="badge green">Direct 直连</span>;
      case 'block':
        return <span className="badge red">Block 阻断</span>;
      case 'tunnel': {
        const t = tunnelMap.get(r.targetId);
        return <span className="badge blue">SSH 隧道: {t ? t.name : r.targetId || '未选择'}</span>;
      }
      case 'v2ray':
        return <span className="badge amber">V2Ray (当前活动节点)</span>;
      case 'proxy': {
        const p = proxyMap.get(r.targetId);
        return <span className="badge purple">代理: {p ? p.name : r.targetId || '未选择'}</span>;
      }
      default:
        return <span className="badge gray">{r.action}</span>;
    }
  };

  const handleToggleEnabled = async (r: RuleConfig) => {
    if (r.isDefault) return;
    try {
      const next = await api.saveRule({ ...r, enabled: !r.enabled });
      onProfileChange(next);
    } catch (e: any) {
      onNotify(e.message || '更新失败', false);
    }
  };

  const handleMove = async (idx: number, delta: number) => {
    const nonDefault = profile.rules.filter((r) => !r.isDefault);
    const targetIdx = idx + delta;
    if (targetIdx < 0 || targetIdx >= nonDefault.length) return;
    const ids = nonDefault.map((r) => r.id);
    const [moved] = ids.splice(idx, 1);
    ids.splice(targetIdx, 0, moved);
    try {
      const next = await api.reorderRules(ids);
      onProfileChange(next);
    } catch (e: any) {
      onNotify(e.message || '排序失败', false);
    }
  };

  const handleSave = async () => {
    if (!editing) return;
    if ((editing.action === 'tunnel' || editing.action === 'proxy') && !editing.targetId) {
      onNotify('请选择对应的目标 SSH 隧道或代理服务器', false);
      return;
    }
    const payload = {
      ...editing,
      name: editing.name.trim() || `Rule (${editing.applications})`,
    };
    try {
      const next = await api.saveRule(payload);
      onProfileChange(next);
      setEditing(null);
      onNotify(`规则 [${payload.name}] 已保存并即时生效`);
    } catch (e: any) {
      onNotify(e.message || '保存失败', false);
    }
  };

  const handleDelete = async (r: RuleConfig) => {
    if (r.isDefault) return;
    try {
      const next = await api.deleteRule(r.id);
      onProfileChange(next);
      onNotify(`已删除规则 [${r.name}]`);
    } catch (e: any) {
      onNotify(e.message || '删除失败', false);
    }
  };

  const handlePickExe = async () => {
    if (!editing) return;
    try {
      const path = await api.pickFile('选择应用程序 (.exe)', '*.exe');
      if (path) {
        const exeName = path.split(/[\\/]/).pop() || path;
        const cur = editing.applications.trim();
        const nextVal = !cur || cur.toLowerCase() === 'any' ? exeName : `${cur}; ${exeName}`;
        setEditing({ ...editing, applications: nextVal });
      }
    } catch (e: any) {
      onNotify(e.message, false);
    }
  };

  const nonDefaultCount = profile.rules.filter((r) => !r.isDefault).length;

  return (
    <div className="panel" style={{ flex: 1 }}>
      <div className="panel-header">
        <div className="panel-title">
          <Shield size={16} color="#22c55e" />
          <span>分流规则（自上而下按优先级匹配）</span>
        </div>
        <div className="panel-tools">
          <button className="btn primary" onClick={() => setEditing(emptyRule())}>
            <Plus size={14} /> 新建规则
          </button>
        </div>
      </div>

      <div className="panel-body">
        <table>
          <thead>
            <tr>
              <th style={{ width: 54 }}>启用</th>
              <th style={{ width: 76 }}>优先级</th>
              <th>规则名称</th>
              <th>应用程序</th>
              <th>目标主机 / 域名 / CIDR</th>
              <th style={{ width: 110 }}>端口</th>
              <th>动作 / 出口</th>
              <th style={{ width: 130 }}>操作</th>
            </tr>
          </thead>
          <tbody>
            {profile.rules.map((r, idx) => (
              <tr key={r.id} style={{ opacity: r.enabled || r.isDefault ? 1 : 0.5 }}>
                <td>
                  <input
                    type="checkbox"
                    checked={r.enabled || Boolean(r.isDefault)}
                    disabled={r.isDefault}
                    onChange={() => handleToggleEnabled(r)}
                  />
                </td>
                <td>
                  {r.isDefault ? (
                    <span className="muted">兜底</span>
                  ) : (
                    <div style={{ display: 'flex', gap: 3 }}>
                      <button
                        className="btn sm"
                        disabled={idx === 0}
                        onClick={() => handleMove(idx, -1)}
                        title="上移优先级"
                      >
                        <ArrowUp size={11} />
                      </button>
                      <button
                        className="btn sm"
                        disabled={idx >= nonDefaultCount - 1}
                        onClick={() => handleMove(idx, 1)}
                        title="下移优先级"
                      >
                        <ArrowDown size={11} />
                      </button>
                    </div>
                  )}
                </td>
                <td style={{ fontWeight: 600 }}>
                  {r.name} {r.isDefault && <span className="badge gray">默认</span>}
                </td>
                <td className="mono">{r.applications}</td>
                <td className="mono" style={{ maxWidth: 260, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                  {r.targetHosts}
                </td>
                <td className="mono">{r.targetPorts}</td>
                <td>{resolveActionLabel(r)}</td>
                <td>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <button className="btn sm" onClick={() => setEditing({ ...r })}>
                      <Edit3 size={12} /> 编辑
                    </button>
                    {!r.isDefault && (
                      <button className="btn sm danger" onClick={() => handleDelete(r)}>
                        <Trash2 size={12} />
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {editing && (
        <div className="modal-backdrop" onClick={() => setEditing(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>{editing.id ? '编辑分流规则' : '新建分流规则'}</span>
              <button className="btn sm" onClick={() => setEditing(null)}>关闭</button>
            </div>
            <div className="modal-body">
              <div className="form-grid">
                <div className="field full">
                  <label>规则名称</label>
                  <input
                    className="input"
                    placeholder="例如：浏览器走 SSH 隧道"
                    value={editing.name}
                    disabled={editing.isDefault}
                    onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  />
                </div>

                {!editing.isDefault && (
                  <>
                    <div className="field full">
                      <label>应用程序（分号分隔，支持通配符如 chrome.exe; *git*; Any）</label>
                      <div className="input-row">
                        <input
                          className="input mono"
                          value={editing.applications}
                          onChange={(e) => setEditing({ ...editing, applications: e.target.value })}
                        />
                        {isWails() && (
                          <button className="btn" onClick={handlePickExe}>
                            <FolderOpen size={14} /> 选择 .exe
                          </button>
                        )}
                      </div>
                      <div className="input-row" style={{ marginTop: 4 }}>
                        <select
                          className="select"
                          value=""
                          onChange={(e) => appendProcessToRule(e.target.value)}
                        >
                          <option value="">+ 从当前正在运行的进程中快速添加...</option>
                          {runningProcs.map((p) => (
                            <option key={p.name} value={p.name}>
                              {p.name} {p.count > 1 ? `(${p.count})` : ''}
                            </option>
                          ))}
                        </select>
                        <button type="button" className="btn sm" onClick={loadRunningProcs}>
                          刷新进程
                        </button>
                      </div>
                    </div>

                    <div className="field full">
                      <label>目标主机（域名通配符、IP、IP段、CIDR，分号分隔，如 *.google.com; 10.0.0.0/8; Any）</label>
                      <input
                        className="input mono"
                        value={editing.targetHosts}
                        onChange={(e) => setEditing({ ...editing, targetHosts: e.target.value })}
                      />
                    </div>

                    <div className="field full">
                      <label>目标端口（如 80; 443; 8000-9000 或 Any）</label>
                      <input
                        className="input mono"
                        value={editing.targetPorts}
                        onChange={(e) => setEditing({ ...editing, targetPorts: e.target.value })}
                      />
                    </div>
                  </>
                )}

                <div className="field">
                  <label>执行动作</label>
                  <select
                    className="select"
                    value={editing.action}
                    onChange={(e) => {
                      const act = e.target.value as RuleConfig['action'];
                      let nextTarget = '';
                      if (act === 'tunnel' && profile.tunnels.length > 0) {
                        nextTarget = profile.tunnels[0].id;
                      } else if (act === 'proxy' && profile.proxies.length > 0) {
                        nextTarget = profile.proxies[0].id;
                      }
                      setEditing({ ...editing, action: act, targetId: nextTarget });
                    }}
                  >
                    <option value="direct">Direct（直连）</option>
                    <option value="v2ray">V2Ray（走当前活动的 V2Ray/Xray 节点）</option>
                    <option value="tunnel">SSH 隧道转发</option>
                    <option value="proxy">代理服务器转发</option>
                    <option value="block">Block（阻断）</option>
                  </select>
                </div>

                {editing.action === 'tunnel' && (
                  <div className="field">
                    <label>选择 SSH 隧道</label>
                    <select
                      className="select"
                      value={editing.targetId}
                      onChange={(e) => setEditing({ ...editing, targetId: e.target.value })}
                    >
                      <option value="">-- 请选择 SSH 隧道 --</option>
                      {profile.tunnels.map((t) => (
                        <option key={t.id} value={t.id}>
                          {t.name} ({t.username}@{t.host}:{t.port})
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {editing.action === 'proxy' && (
                  <div className="field">
                    <label>选择代理服务器</label>
                    <select
                      className="select"
                      value={editing.targetId}
                      onChange={(e) => setEditing({ ...editing, targetId: e.target.value })}
                    >
                      <option value="">-- 请选择代理服务器 --</option>
                      {profile.proxies.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.type}://{p.host}:{p.port})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </div>
            </div>
            <div className="modal-footer">
              <span className="muted" style={{ fontSize: 11.5 }}>规则保存后立即热更新，无需重启</span>
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn" onClick={() => setEditing(null)}>取消</button>
                <button className="btn primary" onClick={handleSave}>保存规则</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
