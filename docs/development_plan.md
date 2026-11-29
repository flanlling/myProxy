# MyProxifier 开发计划（已定稿）

## 1. 项目目标

在 Windows 平台上实现一个类似 **Proxifier** 且内置 **SSH 隧道管理** 的可交付桌面程序，支持：

- **无侵入透明代理**：基于 **Wintun 0.14.1（官方 WHQL 签名驱动）+ gVisor Netstack** 实现透明按进程流量接管，零杀软误报，完整支持 TCP/UDP 与 IPv4 流量，通过物理网卡绑定（`IP_UNICAST_IF`）彻底杜绝路由环路，并在退出/中断时自动清理路由与虚拟网卡。
- **精细化分流规则**：按进程名/路径、目标域名（含通配符）、目标 IP/CIDR、目标端口按优先级匹配，支持 `Proxy`、`Tunnel`、`Direct`、`Block`。
- **内置原生 SSH 隧道管理**：使用 Go 原生 `golang.org/x/crypto/ssh`，支持 Ed25519/RSA/ECDSA 私钥与密码认证、心跳保活与自动重连、TOFU 主机指纹校验、直接作为分流出口（`direct-tcpip`）并可选暴露本地 SOCKS5 端口（替代 `ssh -D` 脚本），支持一键导入 `ssh` 命令 / `.bat`。
- **多协议上游代理**：支持 SOCKS5（无认证/账密认证）与 HTTP CONNECT，内置代理连通性测速（Proxy Checker）。
- **DNS 域名识别与防泄漏**：DNS 透明接管与嗅探缓存 + TLS SNI / HTTP Host 提取 + 可选 FakeIP 远程 DNS 解析。
- **桌面 GUI 与系统托盘**：Go + Wails (WebView2) + React + TypeScript 桌面界面，实时连接监控、滚动日志、规则拖拽排序、系统托盘与 UAC 提权封装。

> **底层拦截方案实测说明**：实测本机下载官方 WinDivert 发行包会被 Windows 安全软件即时拦截清理，而 WireGuard 官方签名版 **Wintun 0.14.1** 完全无杀软误报且具备更完整的 TCP/UDP 协议栈支持，因此最终采用 **Wintun + gVisor Netstack** 作为默认拦截引擎（同时保留抽象 `Interceptor` 接口，方便未来按需扩展其他拦截后端）。
