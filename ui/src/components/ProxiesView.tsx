import React, { useState } from 'react';
import { Edit3, Globe, Plus, Trash2, Zap } from 'lucide-react';
import { api } from '../api';
import type { CheckResult, Profile, ProxyConfig } from '../types';

interface Props {
  profile: Profile;
  onProfileChange: (p: Profile) => void;
  onNotify: (msg: string, ok?: boolean) => void;
}

const emptyProxy = (): ProxyConfig => ({
  id: '',
  name: '',
  type: 'socks5',
  host: '127.0.0.1',
  port: 1080,
  username: '',
  password: '',
});

export const ProxiesView: React.FC<Props> = ({ profile, onProfileChange, onNotify }) => {
  const [editing, setEditing] = useState<ProxyConfig | null>(null);
  const [checkResults, setCheckResults] = useState<Record<string, CheckResult>>({});
  const [testingId, setTestingId] = useState<string | null>(null);

  const handleSave = async () => {
    if (!editing) return;
    if (!editing.host.trim() || !editing.port) {
      onNotify('请填写代理地址与端口', false);
      return;
    }
    const payload = {
      ...editing,
      name: editing.name.trim() || `${editing.type.toUpperCase()} ${editing.host}:${editing.port}`,
    };
    try {
      const next = await api.saveProxy(payload);
      onProfileChange(next);
      setEditing(null);
      onNotify(`代理服务器 [${payload.name}] 已保存`);
    } catch (e: any) {
      onNotify(e.message || '保存失败', false);
    }
  };

  const handleDelete = async (p: ProxyConfig) => {
    try {
      const next = await api.deleteProxy(p.id);
      onProfileChange(next);
      onNotify(`已删除代理 [${p.name}]`);
    } catch (e: any) {
      onNotify(e.message || '删除失败', false);
    }
  };

  const handleTest = async (p: ProxyConfig) => {
    const key = p.id || '__editing__';
    setTestingId(key);
    try {
      const res = await api.testProxy(p, 'www.baidu.com:80');
      setCheckResults((prev) => ({ ...prev, [key]: res }));
      onNotify(res.ok ? res.message : `测速失败: ${res.error}`, res.ok);
    } catch (e: any) {
      onNotify(e.message || '测速失败', false);
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div className="panel" style={{ flex: 1 }}>
      <div className="panel-header">
        <div className="panel-title">
          <Globe size={16} color="#a855f7" />
          <span>代理服务器管理（SOCKS5 / HTTP CONNECT）</span>
        </div>
        <div className="panel-tools">
          <button className="btn primary" onClick={() => setEditing(emptyProxy())}>
            <Plus size={14} /> 添加代理服务器
          </button>
        </div>
      </div>

      <div className="panel-body">
        {profile.proxies.length === 0 ? (
          <div className="empty-state">
            <Globe size={36} strokeWidth={1.5} />
            <div style={{ color: 'var(--text-primary)', fontWeight: 600 }}>暂无外部代理服务器</div>
            <div>可添加 SOCKS5 或 HTTP 代理服务器，并在分流规则中选用（SSH 隧道无需在此重复添加）。</div>
            <button className="btn primary" onClick={() => setEditing(emptyProxy())}>
              <Plus size={14} /> 添加代理服务器
            </button>
          </div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>名称</th>
                <th>协议</th>
                <th>地址</th>
                <th>认证</th>
                <th>测速结果 (Proxy Checker)</th>
                <th style={{ width: 200 }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {profile.proxies.map((p) => {
                const res = checkResults[p.id];
                return (
                  <tr key={p.id}>
                    <td style={{ fontWeight: 600 }}>{p.name}</td>
                    <td>
                      <span className="badge purple">{p.type.toUpperCase()}</span>
                    </td>
                    <td className="mono">
                      {p.host}:{p.port}
                    </td>
                    <td className="muted">{p.username ? `用户: ${p.username}` : '无认证'}</td>
                    <td>
                      {res ? (
                        res.ok ? (
                          <span className="badge green">连通 {res.latencyMs}ms</span>
                        ) : (
                          <span className="badge red" title={res.error}>
                            失败: {res.error}
                          </span>
                        )
                      ) : (
                        <span className="muted">未测试</span>
                      )}
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          className="btn sm"
                          disabled={testingId === p.id}
                          onClick={() => handleTest(p)}
                        >
                          <Zap size={12} /> {testingId === p.id ? '测速中' : '测速'}
                        </button>
                        <button className="btn sm" onClick={() => setEditing({ ...p })}>
                          <Edit3 size={12} /> 编辑
                        </button>
                        <button className="btn sm danger" onClick={() => handleDelete(p)}>
                          <Trash2 size={12} />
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

      {editing && (
        <div className="modal-backdrop" onClick={() => setEditing(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <span>{editing.id ? '编辑代理服务器' : '添加代理服务器'}</span>
              <button className="btn sm" onClick={() => setEditing(null)}>关闭</button>
            </div>
            <div className="modal-body">
              <div className="form-grid">
                <div className="field full">
                  <label>名称</label>
                  <input
                    className="input"
                    placeholder="例如：本地 Clash / 公司 SOCKS5"
                    value={editing.name}
                    onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>协议类型</label>
                  <select
                    className="select"
                    value={editing.type}
                    onChange={(e) =>
                      setEditing({ ...editing, type: e.target.value as 'socks5' | 'http' })
                    }
                  >
                    <option value="socks5">SOCKS5</option>
                    <option value="http">HTTP / HTTPS CONNECT</option>
                  </select>
                </div>
                <div className="field">
                  <label>端口</label>
                  <input
                    type="number"
                    className="input mono"
                    value={editing.port}
                    onChange={(e) => setEditing({ ...editing, port: Number(e.target.value) || 0 })}
                  />
                </div>
                <div className="field full">
                  <label>主机地址</label>
                  <input
                    className="input mono"
                    placeholder="127.0.0.1"
                    value={editing.host}
                    onChange={(e) => setEditing({ ...editing, host: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>用户名（可选）</label>
                  <input
                    className="input"
                    value={editing.username}
                    onChange={(e) => setEditing({ ...editing, username: e.target.value })}
                  />
                </div>
                <div className="field">
                  <label>密码（可选，DPAPI 加密存储）</label>
                  <input
                    type="password"
                    className="input"
                    value={editing.password}
                    onChange={(e) => setEditing({ ...editing, password: e.target.value })}
                  />
                </div>
              </div>
              {checkResults['__editing__'] && (
                <div
                  style={{
                    padding: '8px 12px',
                    borderRadius: 6,
                    fontSize: 12,
                    background: checkResults['__editing__'].ok ? 'var(--green-soft)' : 'var(--red-soft)',
                    color: checkResults['__editing__'].ok ? '#86efac' : '#fca5a5',
                  }}
                >
                  {checkResults['__editing__'].ok
                    ? checkResults['__editing__'].message
                    : `测速失败: ${checkResults['__editing__'].error}`}
                </div>
              )}
            </div>
            <div className="modal-footer">
              <button
                className="btn"
                disabled={testingId === '__editing__'}
                onClick={() => handleTest(editing)}
              >
                <Zap size={13} /> 检查代理连通性
              </button>
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn" onClick={() => setEditing(null)}>取消</button>
                <button className="btn primary" onClick={handleSave}>保存</button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
