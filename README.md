# myProxy (MyProxifier)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/Platform-Windows%20x64-0078D6.svg)](#下载与安装)
[![Release](https://img.shields.io/github/v/release/flanlling/myProxy)](https://github.com/flanlling/myProxy/releases)

Windows 平台一站式 **透明按进程代理（类 Proxifier）+ 内置 V2RayN (Xray-core) + 原生 SSH 隧道** 桌面工具。  
基于 **Go + Wails (WebView2) + React + Wintun + gVisor Netstack** 构建，一个轻量软件同时替代 **Proxifier + v2rayN + `ssh -D` 隧道脚本**。

---

## 核心特性

- **无侵入透明按进程分流**
  - 基于 WireGuard 官方 WHQL 签名 **Wintun** + **gVisor Netstack**，无需目标软件支持代理设置，退出或异常终止自动恢复系统路由不断网。
  - 支持 **精准规则路由模式**（自动注入 `/32` 精确主机路由穿透同网段如 `192.168.1.x`，且可与其他 TUN 工具共存）与 **全局透明拦截模式**。
  - 自动跳过虚拟网卡锁定真实物理出口网卡（`IP_UNICAST_IF`），内置 `xray.exe` 与本进程多重防环路；自动对被代理的 QUIC（UDP/443）快速回落到 TCP/443。
- **内置 V2Ray / Xray（兼容 V2RayN）**
  - 内置管理官方 `xray.exe` 核心与 `geoip.dat` / `geosite.dat`，采用 `AsIs` + `geosite:geolocation-!cn` 优先策略（与 v2rayN V4 绕过大陆一致），彻底规避国内 DNS 污染。
  - 支持剪贴板 / 批量粘贴 / 文件一键导入 `vmess://`、`vless://`（含 **XTLS-Vision + REALITY**）、`trojan://`、`ss://`（SIP002 & Legacy）、远程订阅 URL 与原生 Xray `config.json`。
  - 支持并发 TCP 延迟测速、一键热切换节点、导出分享链接，并开放本地 `SOCKS5 (127.0.0.1:10808)` 与 `HTTP (127.0.0.1:10809)` 端口。
- **内置原生 SSH 隧道管理**
  - 使用 Go 原生 `golang.org/x/crypto/ssh`，无需本机安装 OpenSSH，免受 Windows 私钥权限报错困扰。
  - 支持 Ed25519 / RSA / ECDSA 私钥（含口令）与密码认证、TOFU 主机指纹校验、心跳保活与指数退避自动重连。
  - 同时原生支持 **`-D` 动态 SOCKS5 代理**、**多条 `-L` 本地静态端口转发**（如数据库/Redis/中间件端口批量映射）与分流规则直连出口（`direct-tcpip`）。
  - 支持一键导入 `ssh` 命令行、PowerShell `.ps1` 数组脚本（如 `SSH-Tunnel.ps1` 中的 `$tunnelArgs = @( "-L", ... )` 与 `$PSScriptRoot` 相对私钥）及 `.bat` 包装脚本（自动跟踪 `-File` 目标脚本）。
- **仿 v2rayN 系统托盘右键菜单与开机自启动**
  - 右键右下角托盘图标即可快速切换 **路由模式**（绕过大陆 / 全局代理 / 仅规则模式 / 全局直连）、**V2Ray 活动节点（配置项）**、**SSH 隧道**、**开机自动启动**、更新全部订阅或复制终端代理命令。
  - **免 UAC 静默开机自启动**：通过 Windows 计划任务（`HighestAvailable` + `ONLOGON` + `--minimized`）在系统登录时自动以管理员权限静默启动至托盘，不受电池供电限制与 72 小时超时限制。
- **热更新与配置热重载**
  - **应用在线热更新**：自动检查 GitHub Releases 最新版本（支持优先经 V2Ray 代理下载，自动校验 `SHA256SUMS.txt`），解压替换时保留 `profile.yaml` 并无缝自动重启。
  - **GeoIP / GeoSite 零重启热更新**：一键在线拉取最新 `geoip.dat` 与 `geosite.dat` 并热重载 Xray 核心，不断开已连接的 SSH 隧道。
  - **配置文件外部变更热重载**：监听 `profile.yaml` 文件变更，外部编辑器或网盘同步修改后 2 秒内自动热生效。
- **实时监控与配置一键迁移**
  - 实时活动连接表（进程名/PID、TLS SNI / HTTP Host 域名识别、命中规则、上传/下载实时速率、强制断开、快速建规则）与实时滚动日志。
  - 敏感凭据（密码、私钥口令、V2Ray UUID）本地落盘默认使用 **Windows DPAPI** 加密；顶栏提供**一键导入/导出完整配置（YAML）**，支持脱敏分享或含凭据跨电脑迁移。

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
