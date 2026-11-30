# myProxy (MyProxifier)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](#下载与安装)
[![Release](https://img.shields.io/github/v/release/flanlling/myProxy)](https://github.com/flanlling/myProxy/releases)

Windows 平台一站式 **透明按进程代理（类 Proxifier）+ 内置 V2RayN (Xray-core) + 原生 SSH 隧道** 桌面工具。  
基于 **Go + Wails (WebView2) + React + Wintun + gVisor Netstack** 构建，一个轻量软件同时替代 **Proxifier + v2rayN + `ssh -D` 隧道脚本**。

---

## 核心特性

- **无侵入透明按进程分流 + 系统代理双模式**
  - 基于 WireGuard 官方 WHQL 签名 **Wintun** + **gVisor Netstack**，无需目标软件支持代理设置；同时支持 **Windows WinINET / PAC 系统代理模式**（免管理员/免 Wintun），可随时在顶栏与托盘切换。
  - 支持 **精准规则路由模式**（`/32` 精确主机路由穿透同网段 `192.168.1.x`）与 **全局透明拦截模式**；新建规则支持**运行中进程下拉选择器**与**多场景 Profile 方案**一键热切换。
  - 自动跳过虚拟网卡锁定真实物理出口网卡（`IP_UNICAST_IF`），内置 `xray.exe` 与本进程多重防环路；自动对被代理的 QUIC（UDP/443）快速回落到 TCP/443。
- **内置 V2Ray / Xray（兼容 V2RayN & Clash YAML）**
  - 内置管理官方 `xray.exe` 与 `geoip.dat` / `geosite.dat`，支持导入 `vmess://`、`vless://`（含 **XTLS-Vision + REALITY**）、`trojan://`、`ss://`、**Clash / Mihomo YAML 订阅**与原生 Xray `config.json`。
  - 支持 **TCP 快速测速** + **HTTP 204 真连接测速** + **一键优选** + **断线自动故障转移（Auto-Failover）**；支持订阅**定时自动刷新与关键词过滤**、以及 **局域网代理共享（AllowLAN / `0.0.0.0`）**。
- **内置原生 SSH 隧道管理**
  - Go 原生 `golang.org/x/crypto/ssh`，支持 Ed25519 / RSA / ECDSA 私钥与密码认证、TOFU 主机指纹校验、心跳保活与自动重连。
  - 原生支持 **`-D` 动态 SOCKS5**、**多条 `-L` 本地端口转发**、**`-R` 远程端口转发**、**代理链 / 多级跳板机（V2Ray / 代理 / SSH ProxyJump）**。
  - 支持一键导入 `ssh` 命令、PowerShell `.ps1` 数组脚本（含 `$PSScriptRoot`）、`.bat` 包装脚本及 **`~/.ssh/config`**；支持**隧道分组一键启停**与**本地端口进程占用冲突预检**。
- **分流 DNS、监控诊断与热更新**
  - 内置 **DoH（RFC 8484）加密 DNS**、**自定义 Hosts** 与 **内网私有域分流 DNS**。
  - 实时 60s 速率趋势图、按进程流量排行、实时日志与 **一键网络诊断（Network Doctor）**。
  - 支持 **GitHub Releases 在线一键热更新（SHA-256 校验）**、**GeoIP / GeoSite 零重启热更新**、**`profile.yaml` 外部修改热重载**。
- **桌面体验与跨端加密同步**
  - 仿 v2rayN 系统托盘右键菜单、**免 UAC 静默开机自启动**（Windows 计划任务）、**单实例互斥锁二次启动唤醒**、全局快捷键 **`Ctrl+Alt+P`**。
  - 本地凭据经 **Windows DPAPI** 加密，支持 **WebDAV 端到端 AES-256-GCM 加密云同步**（坚果云 / Nextcloud / Alist 等）与一键 YAML 导入导出。

---

## 下载与安装

1. 前往 [**Releases 页面**](https://github.com/flanlling/myProxy/releases) 下载最新便携压缩包 `MyProxifier-v*-windows-amd64.zip`。
2. 解压到任意目录（保持 `MyProxifier.exe`、`wintun.dll`、`xray.exe`、`geoip.dat`、`geosite.dat` 位于同一目录）。
3. 双击运行 **`MyProxifier.exe`**（内置 UAC 清单会自动请求管理员权限以创建 Wintun 虚拟网卡）。

### 快速上手

1. **导入 V2Ray 节点**：打开左侧 **V2Ray 节点** → 点击 **剪贴板导入 / 批量导入 / 订阅** → 点击节点右侧 **启用**。
2. **导入 SSH 隧道（可选）**：打开左侧 **SSH 隧道** → 点击 **导入 SSH 脚本 (.ps1 / .bat)**（支持 `.ps1` / `.bat` / `ssh` 命令，自动解析 `-D` 与多条 `-L`）或手动新建 → 点击 **连接**。
3. **配置分流规则**：在 **分流规则** 中按优先级配置（例如第 1 条公司内网 IP/域名走 `SSH 隧道`，第 2 条 `Localhost & LAN` 走 `Direct`，兜底 `Default` 走 `V2Ray`）。
4. **选择路由模式并开启拦截**：在顶栏（或右键系统托盘）选择 **绕过大陆**，点击右上角 **开启拦截** 即可。
5. **一键备份/还原**：点击顶栏 **导入/导出** 可将全部节点、隧道、代理、规则与设置打包为单个 `.yaml` 文件。

### 无头 Web / CLI 模式

```powershell
.\MyProxifier.exe --web --config .\profile.yaml
```

启动后浏览器访问 `http://127.0.0.1:17890`。

---

## 从源码构建

### 环境要求

- Windows 10 / 11 (amd64)
- Go 1.24+（零 CGO，无需安装 GCC/MSVC）
- Node.js + npm（用于前端构建）
- 外部二进制依赖（构建脚本会自动从 `third_party/` 拷贝至 `dist/`）：
  - `third_party/wintun/wintun/bin/amd64/wintun.dll`（[Wintun 0.14.1](https://www.wintun.net/)）
  - `third_party/xray/{xray.exe,geoip.dat,geosite.dat}`（[XTLS/Xray-core](https://github.com/XTLS/Xray-core/releases)）

### 构建步骤

```powershell
# 1. 安装前端依赖
cd ui
npm install
cd ..

# 2. 执行全量检查、测试并打包到 dist/
.\scripts\build.ps1
```

---

## 第三方组件与致谢

- [Wails](https://wails.io/) (MIT)
- [Wintun](https://www.wintun.net/) (GPLv2 / WireGuard LLC)
- [gVisor Netstack](https://gvisor.dev/) (Apache-2.0)
- [Xray-core](https://github.com/XTLS/Xray-core) (MPL-2.0)

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
