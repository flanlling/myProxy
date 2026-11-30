import React, { useState } from 'react';
import { CloudDownload, Database, Download, RefreshCw, Save, Settings, Upload } from 'lucide-react';
import { api, formatBytes } from '../api';
import type { GeneralConfig, Profile, SystemInfo, UpdateInfo, UpdateProgress } from '../types';

interface Props {
  profile: Profile;
  systemInfo: SystemInfo | null;
  availableUpdate: UpdateInfo | null;
  updateProgress: UpdateProgress | null;
  onUpdateInfoChange: (info: UpdateInfo | null) => void;
  onProfileChange: (p: Profile) => void;
  onRefreshSystemInfo: () => void;
  onNotify: (msg: string, ok?: boolean) => void;
  onOpenBackup: () => void;
}

export const SettingsView: React.FC<Props> = ({
  profile,
  systemInfo,
  availableUpdate,
  updateProgress,
  onUpdateInfoChange,
  onProfileChange,
  onRefreshSystemInfo,
  onNotify,
  onOpenBackup,
}) => {
  const [form, setForm] = useState<GeneralConfig>({
    ...profile.general,
    launchAtStartup: systemInfo?.autoStartEnabled ?? profile.general.launchAtStartup,
  });
  const [saving, setSaving] = useState(false);
  const [togglingAutoStart, setTogglingAutoStart] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [applyingUpdate, setApplyingUpdate] = useState(false);
  const [updatingGeo, setUpdatingGeo] = useState(false);
  const [reloadingProfile, setReloadingProfile] = useState(false);
  const [namedProfiles, setNamedProfiles] = useState<string[]>([]);
  const [newProfileName, setNewProfileName] = useState('');
  const [sysProxyBusy, setSysProxyBusy] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const webdav = form.webdav || {
    url: '',
    username: '',
    password: '',
    passphrase: '',
    remoteFile: 'myproxifier-sync.enc',
  };

  const setWebdav = (patch: Partial<typeof webdav>) => {
    setForm((prev) => ({
      ...prev,
      webdav: {
        url: '',
        username: '',
        password: '',
        passphrase: '',
        remoteFile: 'myproxifier-sync.enc',
        ...(prev.webdav || {}),
        ...patch,
      },
    }));
  };

  const handlePushSync = async () => {
    setSyncing(true);
    try {
      await api.pushCloudSync(webdav);
      onNotify('已使用 AES-256-GCM 加密并推送至 WebDAV 云端');
    } catch (e: any) {
      onNotify(e.message || '云同步上传失败', false);
    } finally {
      setSyncing(false);
    }
  };

  const handlePullSync = async () => {
    setSyncing(true);
    try {
      const next = await api.pullCloudSync(webdav);
      onProfileChange(next);
      onRefreshSystemInfo();
      onNotify('已从 WebDAV 拉取、解密并热应用云端配置');
    } catch (e: any) {
      onNotify(e.message || '云同步拉取失败', false);
    } finally {
      setSyncing(false);
    }
  };

  React.useEffect(() => {
    api.listNamedProfiles().then((list) => setNamedProfiles(list || [])).catch(() => {});
  }, []);

  const handleSetSysProxy = async (mode: 'off' | 'global' | 'pac') => {
    setSysProxyBusy(true);
    try {
      const next = await api.setSystemProxyMode(mode);
      onProfileChange(next);
      onRefreshSystemInfo();
      const label = mode === 'off' ? '已清除 Windows 系统代理' : mode === 'global' ? '已启用全局系统代理 (WinINET)' : '已启用 PAC 自动分流模式';
      onNotify(label);
    } catch (e: any) {
      onNotify(e.message || '切换系统代理失败', false);
    } finally {
      setSysProxyBusy(false);
    }
  };

  const handleSaveNamedProfile = async () => {
    if (!newProfileName.trim()) {
      onNotify('请输入场景方案名称（如 公司办公 / 在家日常）', false);
      return;
    }
    try {
      const list = await api.saveNamedProfile(newProfileName.trim());
      setNamedProfiles(list || []);
      setNewProfileName('');
      onNotify('已保存当前配置为场景方案');
    } catch (e: any) {
      onNotify(e.message || '保存场景失败', false);
    }
  };

  const handleSwitchNamedProfile = async (name: string) => {
    try {
      const next = await api.switchNamedProfile(name);
      onProfileChange(next);
      onRefreshSystemInfo();
      onNotify(`已热切换至场景方案 [${name}]`);
    } catch (e: any) {
      onNotify(e.message || '切换场景失败', false);
    }
  };

  const handleDeleteNamedProfile = async (name: string) => {
    try {
      const list = await api.deleteNamedProfile(name);
      setNamedProfiles(list || []);
      onNotify(`已删除场景方案 [${name}]`);
    } catch (e: any) {
      onNotify(e.message || '删除场景失败', false);
    }
  };

  React.useEffect(() => {
    setForm({
      ...profile.general,
      launchAtStartup: systemInfo?.autoStartEnabled ?? profile.general.launchAtStartup,
    });
  }, [profile.general, systemInfo?.autoStartEnabled]);

  const handleCheckUpdate = async () => {
    setCheckingUpdate(true);
    try {
      const info = await api.checkForUpdates();
      onUpdateInfoChange(info);
      if (info.hasUpdate) {
        onNotify(`发现新版本 ${info.latestVersion}（当前 ${info.currentVersion}）`);
      } else {
        onNotify(`当前已是最新版本 (${info.currentVersion})`);
      }
    } catch (e: any) {
      onNotify(e.message || '检查更新失败', false);
    } finally {
      setCheckingUpdate(false);
    }
  };

  const handleApplyUpdate = async () => {
    if (!availableUpdate) return;
    setApplyingUpdate(true);
    try {
      await api.applyAppUpdate(availableUpdate);
      onNotify(`正在热更新至 ${availableUpdate.latestVersion}，即将自动重启...`);
    } catch (e: any) {
      onNotify(e.message || '热更新失败', false);
      setApplyingUpdate(false);
    }
  };

  const handleUpdateGeo = async () => {
    setUpdatingGeo(true);
    try {
      const res = await api.updateGeoData();
      onNotify(res.message);
    } catch (e: any) {
      onNotify(e.message || '规则库热更新失败', false);
    } finally {
      setUpdatingGeo(false);
    }
  };

  const handleReloadProfile = async () => {
    setReloadingProfile(true);
    try {
      const next = await api.reloadProfileFromDisk();
      onProfileChange(next);
      onRefreshSystemInfo();
      onNotify('已从磁盘热重载 profile.yaml 并应用最新配置');
    } catch (e: any) {
      onNotify(e.message || '重载配置失败', false);
    } finally {
      setReloadingProfile(false);
    }
  };

  const handleToggleAutoStart = async (checked: boolean) => {
    setTogglingAutoStart(true);
    try {
      const next = await api.setAutoStart(checked);
      onProfileChange(next);
      onRefreshSystemInfo();
      setForm((prev) => ({ ...prev, launchAtStartup: checked }));
      onNotify(
        checked
          ? '已开启开机自启动（登录时自动静默提权启动至系统托盘）'
          : '已关闭开机自启动'
      );
    } catch (e: any) {
      onNotify(e.message || '切换开机自启动失败', false);
    } finally {
      setTogglingAutoStart(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    try {
      const next = await api.updateGeneral(form);
      onProfileChange(next);
      onRefreshSystemInfo();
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
              <label className="checkbox-row field full" style={{ flexDirection: 'row' }}>
                <input
                  type="checkbox"
                  disabled={togglingAutoStart}
                  checked={Boolean(form.launchAtStartup)}
                  onChange={(e) => handleToggleAutoStart(e.target.checked)}
                />
                <span>
                  <strong>开机自动启动</strong>（通过 Windows 计划任务免 UAC 静默启动至系统托盘，立即生效）
                </span>
              </label>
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
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={Boolean(form.hotReloadConfig)}
                  onChange={(e) => setForm({ ...form, hotReloadConfig: e.target.checked })}
                />
                监听 profile.yaml 外部修改自动热重载（零重启生效）
              </label>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={Boolean(form.autoCheckUpdate)}
                  onChange={(e) => setForm({ ...form, autoCheckUpdate: e.target.checked })}
                />
                启动后静默检查 GitHub Releases 新版本
              </label>
            </div>
          </section>

          <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--accent)' }}>
              热更新与规则库在线更新
            </div>
            <div
              style={{
                background: '#0f172a',
                border: '1px solid var(--border)',
                borderRadius: 8,
                padding: 12,
                display: 'flex',
                flexDirection: 'column',
                gap: 10,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
                <div style={{ fontSize: 12.5 }}>
                  当前版本：<strong className="mono">v{systemInfo?.version || '-'}</strong>
                  {availableUpdate && (
                    <span style={{ marginLeft: 10, color: availableUpdate.hasUpdate ? '#38bdf8' : '#4ade80' }}>
                      {availableUpdate.hasUpdate
                        ? `发现新版本 ${availableUpdate.latestVersion}${availableUpdate.assetSize ? ` (${formatBytes(availableUpdate.assetSize)})` : ''}`
                        : `已是最新 (${availableUpdate.latestVersion})`}
                    </span>
                  )}
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  <button className="btn sm" disabled={checkingUpdate || applyingUpdate} onClick={handleCheckUpdate}>
                    <RefreshCw size={13} /> {checkingUpdate ? '检查中...' : '检查软件更新'}
                  </button>
                  {availableUpdate?.hasUpdate && availableUpdate.downloadUrl && (
                    <button className="btn sm primary" disabled={applyingUpdate} onClick={handleApplyUpdate}>
                      <CloudDownload size={13} /> {applyingUpdate ? '更新中...' : `一键热更新至 ${availableUpdate.latestVersion}`}
                    </button>
                  )}
                  <button className="btn sm" disabled={updatingGeo} onClick={handleUpdateGeo} title="在线下载最新 geoip.dat / geosite.dat 并热重载 Xray，不断开 SSH 隧道">
                    <Database size={13} /> {updatingGeo ? '更新规则库中...' : '热更新 GeoIP / GeoSite'}
                  </button>
                  <button className="btn sm" disabled={reloadingProfile} onClick={handleReloadProfile} title="立即从磁盘重新读取 profile.yaml 并热生效">
                    <RefreshCw size={13} /> {reloadingProfile ? '重载中...' : '热重载配置'}
                  </button>
                </div>
              </div>

              {updateProgress && updateProgress.stage !== 'error' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, color: 'var(--text-secondary)' }}>
                    <span>{updateProgress.message}</span>
                    <span className="mono">{updateProgress.percent}%</span>
                  </div>
                  <div style={{ height: 6, background: '#1e293b', borderRadius: 4, overflow: 'hidden' }}>
                    <div
                      style={{
                        width: `${Math.min(100, Math.max(0, updateProgress.percent))}%`,
                        height: '100%',
                        background: 'var(--accent)',
                        transition: 'width 0.2s ease',
                      }}
                    />
                  </div>
                </div>
              )}

              {availableUpdate?.hasUpdate && availableUpdate.releaseNotes && (
                <div
                  className="mono"
                  style={{
                    fontSize: 11.5,
                    color: 'var(--text-secondary)',
                    background: 'var(--bg-base)',
                    border: '1px solid var(--border)',
                    borderRadius: 6,
                    padding: '8px 10px',
                    maxHeight: 110,
                    overflowY: 'auto',
                    whiteSpace: 'pre-wrap',
                  }}
                >
                  {availableUpdate.releaseNotes}
                </div>
              )}
            </div>
          </section>

          <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--accent)' }}>
              系统代理双模式（免管理员/免 Wintun）与多场景方案
            </div>
            <div className="form-grid">
              <div className="field full">
                <label>Windows 系统代理模式（WinINET / PAC，可替代或配合 Wintun 使用）</label>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                  {(['off', 'global', 'pac'] as const).map((m) => {
                    const active = (systemInfo?.systemProxyMode || form.systemProxyMode || 'off') === m;
                    const label = m === 'off' ? '清除系统代理' : m === 'global' ? '自动配置系统代理 (WinINET)' : 'PAC 自动分流模式';
                    return (
                      <button
                        key={m}
                        type="button"
                        disabled={sysProxyBusy}
                        className={`btn sm ${active ? 'primary' : ''}`}
                        onClick={() => handleSetSysProxy(m)}
                      >
                        {label}
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="field full">
                <label>
                  多场景配置方案（当前：{profile.general.activeProfileName || '默认'}）
                </label>
                <div className="input-row">
                  <input
                    className="input"
                    placeholder="输入新场景名称，如：公司办公 / 在家日常 / 仅内网调试"
                    value={newProfileName}
                    onChange={(e) => setNewProfileName(e.target.value)}
                  />
                  <button type="button" className="btn primary" onClick={handleSaveNamedProfile}>
                    保存当前为场景
                  </button>
                </div>
                {namedProfiles.length > 0 && (
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 6 }}>
                    {namedProfiles.map((name) => (
                      <div key={name} style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <button
                          type="button"
                          className={`btn sm ${profile.general.activeProfileName === name ? 'success' : ''}`}
                          onClick={() => handleSwitchNamedProfile(name)}
                        >
                          切换：{name}
                        </button>
                        <button
                          type="button"
                          className="btn sm danger"
                          title={`删除场景 ${name}`}
                          onClick={() => handleDeleteNamedProfile(name)}
                        >
                          ×
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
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
              <label className="checkbox-row field full" style={{ flexDirection: 'row' }}>
                <input
                  type="checkbox"
                  checked={Boolean(form.dohEnabled)}
                  onChange={(e) => setForm({ ...form, dohEnabled: e.target.checked })}
                />
                启用加密 DNS (DoH, DNS-over-HTTPS)，防止运营商 DNS 劫持与污染
              </label>
              <div className="field full">
                <label>DoH 服务器地址 (RFC 8484)</label>
                <input
                  className="input mono"
                  placeholder="https://dns.alidns.com/dns-query"
                  value={form.dohUrl || ''}
                  onChange={(e) => setForm({ ...form, dohUrl: e.target.value })}
                />
              </div>
              <div className="field">
                <label>自定义 Hosts 映射（每行一条，支持通配符）</label>
                <textarea
                  className="textarea"
                  placeholder={'172.17.31.15 db.corp.internal\n*.dev.local=192.168.10.20'}
                  value={form.customHosts || ''}
                  onChange={(e) => setForm({ ...form, customHosts: e.target.value })}
                />
              </div>
              <div className="field">
                <label>内网私有域分流 DNS（域名=DNS服务器）</label>
                <textarea
                  className="textarea"
                  placeholder={'*.corp.internal=10.0.0.53:53\n*.office.local=192.168.1.2'}
                  value={form.domainDns || ''}
                  onChange={(e) => setForm({ ...form, domainDns: e.target.value })}
                />
              </div>
            </div>
          </section>

          <section style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div style={{ fontWeight: 700, fontSize: 13.5, color: 'var(--accent)' }}>
              WebDAV 端到端加密云同步（AES-256-GCM，跨电脑无缝同步）
            </div>
            <div className="form-grid">
              <div className="field full">
                <label>WebDAV 目录或文件 URL（支持坚果云 / Nextcloud / Alist / 群晖等）</label>
                <input
                  className="input mono"
                  placeholder="https://dav.jianguoyun.com/dav/MyProxifier/"
                  value={webdav.url}
                  onChange={(e) => setWebdav({ url: e.target.value })}
                />
              </div>
              <div className="field">
                <label>WebDAV 用户名</label>
                <input
                  className="input mono"
                  value={webdav.username}
                  onChange={(e) => setWebdav({ username: e.target.value })}
                />
              </div>
              <div className="field">
                <label>WebDAV 应用密码</label>
                <input
                  type="password"
                  className="input"
                  value={webdav.password}
                  onChange={(e) => setWebdav({ password: e.target.value })}
                />
              </div>
              <div className="field">
                <label>端到端加密主密码（用于跨机加解密，务必牢记）</label>
                <input
                  type="password"
                  className="input"
                  placeholder="自定义同步密码"
                  value={webdav.passphrase}
                  onChange={(e) => setWebdav({ passphrase: e.target.value })}
                />
              </div>
              <div className="field">
                <label>远端加密文件名</label>
                <input
                  className="input mono"
                  placeholder="myproxifier-sync.enc"
                  value={webdav.remoteFile}
                  onChange={(e) => setWebdav({ remoteFile: e.target.value })}
                />
              </div>
              <div className="field full" style={{ flexDirection: 'row', gap: 8, alignItems: 'center' }}>
                <button type="button" className="btn primary" disabled={syncing} onClick={handlePushSync}>
                  <Upload size={13} /> {syncing ? '同步中...' : '加密上传至云端'}
                </button>
                <button type="button" className="btn" disabled={syncing} onClick={handlePullSync}>
                  <Download size={13} /> {syncing ? '同步中...' : '从云端拉取并热应用'}
                </button>
                <span className="muted" style={{ fontSize: 11.5 }}>
                  全局快捷键 <code>Ctrl+Alt+P</code> 可随时一键开关透明拦截；重复双击程序自动唤醒已有托盘窗口
                </span>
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
              开机自启动状态：
              <strong style={{ color: systemInfo?.autoStartEnabled ? '#4ade80' : 'var(--text-muted)' }}>
                {systemInfo?.autoStartEnabled
                  ? '已开启（Windows 计划任务 \\MyProxifier，免 UAC 静默启动）'
                  : '未开启'}
              </strong>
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
