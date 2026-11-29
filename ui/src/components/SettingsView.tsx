import React, { useState } from 'react';
import { Download, Save, Settings, Upload } from 'lucide-react';
import { api } from '../api';
import type { GeneralConfig, Profile, SystemInfo } from '../types';

interface Props {
  profile: Profile;
  systemInfo: SystemInfo | null;
  onProfileChange: (p: Profile) => void;
  onNotify: (msg: string, ok?: boolean) => void;
  onOpenBackup: () => void;
}

export const SettingsView: React.FC<Props> = ({
  profile,
  systemInfo,
  onProfileChange,
  onNotify,
  onOpenBackup,
}) => {
  const [form, setForm] = useState<GeneralConfig>({ ...profile.general });
  const [saving, setSaving] = useState(false);

  React.useEffect(() => {
    setForm({ ...profile.general });
  }, [profile.general]);

  const handleSave = async () => {
    setSaving(true);
    try {
      const next = await api.updateGeneral(form);
      onProfileChange(next);
      onNotify('全局设置已保存');
    } catch (e: any) {
      onNotify(e.message || '保存失败', false);
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="panel" style={{ flex: 1 }}>
      <div className="panel-header">
        <div className="panel-title">
          <Settings size={16} color="#94a3b8" />
          <span>全局设置与配置文件管理</span>
        </div>
        <div className="panel-tools">
          <button className="btn" onClick={onOpenBackup}>
            <Upload size={14} /> <Download size={14} /> 一键导入 / 导出完整配置
          </button>
          <button className="btn primary" disabled={saving} onClick={handleSave}>
            <Save size={14} /> 保存设置
          </button>
        </div>
      </div>

      <div className="panel-body" style={{ padding: 18 }}>
        <div style={{ maxWidth: 760, display: 'flex', flexDirection: 'column', gap: 18 }}>
          <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--accent)' }}>启动与窗口行为</div>
            <div className="form-grid">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={form.autoStartTunnels}
                  onChange={(e) => setForm({ ...form, autoStartTunnels: e.target.checked })}
                />
                启动软件时自动连接已开启“自启”的 SSH 隧道
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={form.autoStartInterception}
                  onChange={(e) => setForm({ ...form, autoStartInterception: e.target.checked })}
                />
                启动软件时自动开启透明流量拦截（需管理员权限）
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={form.minimizeToTray}
                  onChange={(e) => setForm({ ...form, minimizeToTray: e.target.checked })}
                />
                点击窗口关闭按钮时最小化到系统托盘
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={form.bypassLan}
                  onChange={(e) => setForm({ ...form, bypassLan: e.target.checked })}
                />
                自动绕过局域网与回环地址
              </label>
            </div>
          </section>

          <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--accent)' }}>
              Wintun 透明拦截网卡与路由模式
            </div>
            <div className="form-grid">
              <div className="field full">
                <label>流量路由模式（修改保存后实时热更新，无需重启拦截）</label>
                <select
                  className="select"
                  value={form.routeMode || 'rules'}
                  onChange={(e) =>
                    setForm({ ...form, routeMode: e.target.value as 'rules' | 'global' })
                  }
                >
                  <option value="rules">
                    精准规则路由模式（推荐：仅接管规则目标 IP/CIDR，自动 /32 穿透同网段，与 sing-box/Clash TUN 和平共存）
                  </option>
                  <option value="global">
                    全局透明拦截模式（接管全部系统流量 + /32 穿透同网段；适合未开其他 TUN 代理时按进程/域名全量分流）
                  </option>
                </select>
              </div>
              <div className="field">
                <label>虚拟网卡名称</label>
                <input
                  className="input mono"
                  value={form.tunName}
                  onChange={(e) => setForm({ ...form, tunName: e.target.value })}
                />
              </div>
              <div className="field">
                <label>网卡 IPv4 地址 (CIDR)</label>
                <input
                  className="input mono"
                  value={form.tunAddress}
                  onChange={(e) => setForm({ ...form, tunAddress: e.target.value })}
                />
              </div>
              <div className="field">
                <label>MTU</label>
                <input
                  type="number"
                  className="input mono"
                  value={form.tunMtu}
                  onChange={(e) => setForm({ ...form, tunMtu: Number(e.target.value) || 1500 })}
                />
              </div>
              <div className="field">
                <label>内置 Web API 监听地址</label>
                <input
                  className="input mono"
                  value={form.uiListenAddr}
                  onChange={(e) => setForm({ ...form, uiListenAddr: e.target.value })}
                />
              </div>
            </div>
          </section>

          <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--accent)' }}>
              DNS 域名识别与防泄漏
            </div>
            <div className="form-grid">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={form.dnsSniff}
                  onChange={(e) => setForm({ ...form, dnsSniff: e.target.checked })}
                />
                开启 DNS 响应嗅探 + TLS SNI / HTTP Host 域名识别
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={form.fakeIpEnabled}
                  onChange={(e) => setForm({ ...form, fakeIpEnabled: e.target.checked })}
                />
                开启 FakeIP 远程 DNS 解析（通过代理/SSH 远端解析域名，防 DNS 泄漏）
              </label>
              <div className="field">
                <label>上游直连 DNS 服务器</label>
                <input
                  className="input mono"
                  value={form.upstreamDns}
                  onChange={(e) => setForm({ ...form, upstreamDns: e.target.value })}
                />
              </div>
              <div className="field">
                <label>FakeIP 地址池 (CIDR)</label>
                <input
                  className="input mono"
                  value={form.fakeIpCidr}
                  onChange={(e) => setForm({ ...form, fakeIpCidr: e.target.value })}
                />
              </div>
            </div>
          </section>

          <section
            style={{
              background: '#0f172a',
              border: '1px solid var(--border)',
              borderRadius: 8,
              padding: 12,
              fontSize: 12,
              color: 'var(--text-secondary)',
              display: 'flex',
              flexDirection: 'column',
              gap: 6,
            }}
          >
            <div>
              当前配置文件路径：<span className="mono" style={{ color: 'var(--text-primary)' }}>{systemInfo?.profilePath || '-'}</span>
            </div>
            <div>
              管理员权限状态：
              <strong style={{ color: systemInfo?.isAdmin ? '#4ade80' : '#fbbf24' }}>
                {systemInfo?.isAdmin ? '已获取管理员权限' : '普通用户权限（开启透明拦截需右键以管理员身份运行）'}
              </strong>
            </div>
            <div>
              Wintun 驱动检测：
              <strong style={{ color: systemInfo?.wintunFound ? '#4ade80' : '#f87171' }}>
                {systemInfo?.wintunFound ? '已就绪 (wintun.dll)' : '未找到 wintun.dll'}
              </strong>
            </div>
            <div>
              V2Ray / Xray 内核检测：
              <strong style={{ color: systemInfo?.xrayFound ? '#4ade80' : '#fbbf24' }}>
                {systemInfo?.xrayFound ? '已就绪 (xray.exe)' : '未检测到 xray.exe（可在 V2Ray 页面核心设置中指定路径）'}
              </strong>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
};
