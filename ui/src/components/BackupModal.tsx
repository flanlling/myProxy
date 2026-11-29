import React, { useRef, useState } from 'react';
import { Copy, Download, FileText, Upload } from 'lucide-react';
import { api, isWails } from '../api';
import type { Profile } from '../types';

interface Props {
  onClose: () => void;
  onImported: (p: Profile) => void;
  onNotify: (msg: string, ok?: boolean) => void;
}

export const BackupModal: React.FC<Props> = ({ onClose, onImported, onNotify }) => {
  const [includeSecrets, setIncludeSecrets] = useState(true);
  const [yamlPaste, setYamlPaste] = useState('');
  const [busy, setBusy] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const handleExportFile = async () => {
    setBusy(true);
    try {
      if (isWails()) {
        const path = await api.exportProfileDialog(includeSecrets);
        if (path) {
          onNotify(`完整配置已导出至 ${path}`);
          onClose();
        }
      } else {
        const text = await api.exportProfileYAML(includeSecrets);
        const blob = new Blob([text], { type: 'application/x-yaml;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `myproxifier-backup-${new Date().toISOString().slice(0, 10)}.yaml`;
        a.click();
        URL.revokeObjectURL(url);
        onNotify('完整配置 YAML 文件已下载');
      }
    } catch (e: any) {
      onNotify(e.message || '导出失败', false);
    } finally {
      setBusy(false);
    }
  };

  const handleCopyYAML = async () => {
    try {
      const text = await api.exportProfileYAML(includeSecrets);
      await navigator.clipboard.writeText(text);
      onNotify('完整 YAML 配置已复制到剪贴板');
    } catch (e: any) {
      onNotify(e.message || '复制失败', false);
    }
  };

  const handleImportFile = async () => {
    if (isWails()) {
      setBusy(true);
      try {
        const next = await api.importProfileDialog();
        if (next) {
          onImported(next);
          onNotify('已一键导入并应用完整配置（含 SSH 隧道、V2Ray 节点与分流规则）');
          onClose();
        }
      } catch (e: any) {
        onNotify(e.message || '导入失败', false);
      } finally {
        setBusy(false);
      }
      return;
    }
    fileInputRef.current?.click();
  };

  const handleBrowserFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (!f) return;
    try {
      const text = await f.text();
      const next = await api.importProfileYAML(text);
      onImported(next);
      onNotify(`已导入配置 ${f.name}`);
      onClose();
    } catch (err: any) {
      onNotify(err.message || '导入失败', false);
    }
  };

  const handleImportPaste = async () => {
    if (!yamlPaste.trim()) {
      onNotify('请先粘贴 YAML 配置内容', false);
      return;
    }
    setBusy(true);
    try {
      const next = await api.importProfileYAML(yamlPaste);
      onImported(next);
      onNotify('已从粘贴的 YAML 恢复全部配置');
      onClose();
    } catch (e: any) {
      onNotify(e.message || 'YAML 解析失败', false);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" style={{ maxWidth: 620 }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <FileText size={16} color="#38bdf8" /> 完整配置一键导入 / 导出
          </span>
          <button className="btn sm" onClick={onClose}>关闭</button>
        </div>

        <div className="modal-body">
          {/* Export section */}
          <div
            style={{
              background: '#0f172a',
              border: '1px solid var(--border)',
              borderRadius: 8,
              padding: 14,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ fontWeight: 700, color: 'var(--accent)' }}>一键导出完整配置</div>
            <div className="muted" style={{ fontSize: 12 }}>
              一次打包导出所有 <strong>V2Ray 节点与订阅</strong>、<strong>SSH 隧道</strong>、
              <strong>代理服务器</strong>、<strong>分流规则</strong> 及 <strong>全局设置</strong> 为单个 YAML 文件。
            </div>
            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={includeSecrets}
                onChange={(e) => setIncludeSecrets(e.target.checked)}
              />
              包含密码 / 私钥口令 / V2Ray UUID（勾选后可直接迁移到新电脑；取消则脱敏导出）
            </label>
            <div style={{ display: 'flex', gap: 8 }}>
              <button className="btn primary" disabled={busy} onClick={handleExportFile}>
                <Download size={14} /> 导出为 YAML 文件
              </button>
              <button className="btn" disabled={busy} onClick={handleCopyYAML}>
                <Copy size={14} /> 复制 YAML 文本
              </button>
            </div>
          </div>

          {/* Import section */}
          <div
            style={{
              background: '#0f172a',
              border: '1px solid var(--border)',
              borderRadius: 8,
              padding: 14,
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
            }}
          >
            <div style={{ fontWeight: 700, color: '#4ade80' }}>一键导入配置</div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
              <span className="muted" style={{ fontSize: 12 }}>
                选择之前导出的 <code>.yaml</code> 配置文件，一键恢复全部节点、隧道与规则：
              </span>
              <button className="btn success" disabled={busy} onClick={handleImportFile}>
                <Upload size={14} /> 选择 YAML 文件导入
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept=".yaml,.yml"
                style={{ display: 'none' }}
                onChange={handleBrowserFileSelected}
              />
            </div>

            <div className="field">
              <label>或直接粘贴 YAML 配置文本</label>
              <textarea
                className="textarea"
                style={{ minHeight: 110 }}
                placeholder="粘贴导出的 profile.yaml 内容..."
                value={yamlPaste}
                onChange={(e) => setYamlPaste(e.target.value)}
              />
            </div>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button className="btn" disabled={busy || !yamlPaste.trim()} onClick={handleImportPaste}>
                从粘贴文本导入并应用
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
