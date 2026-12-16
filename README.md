# AutoLogin-CQU

轻量级重庆大学校园网自动认证与保活工具，用原生 C++ 编写，提供 Windows 与 Linux 双平台可执行文件。针对登录页不弹出、页面异常、挂机掉线、代理或 DNS 干扰等场景，定时直连门户维持在线。

### 为什么选 AutoLogin-CQU

- **轻量免运行环境**：纯 C++ 原生实现（Windows 基于 WinHTTP，Linux 基于 libcurl），无需安装 Python、Node.js 或浏览器自动化依赖，常驻资源占用极低。
- **抗干扰直连**：支持 IPv6，支持通过 `SERVER_IP` 绕过 DNS 解析，且自动绕过系统代理直连认证门户，多网卡与代理环境下依然稳定。
- **开箱即用、配置分离**：账号与参数独立存放在 `config.yaml` 中，下载解压、填好账号即可运行，升级二进制无需重配。
- **真正适合长期挂机**：Windows 支持托盘后台运行或任务计划程序无头自启；Linux 原生适配 systemd 服务与 journal 日志，支持开机无人值守保活。

> 当前 C++ 版本已完成开发并处于维护状态；早期 Python 版本已归档，不再维护。

## 快速开始

### Windows

1. 下载并解压 `AutoLogin-CQU.zip`，保持 `config.yaml` 与 `AutoLogin-CQU.exe` 在同一目录。
2. 用记事本编辑 `config.yaml`，按注释填入校园网账号与密码。
3. 双击运行 `AutoLogin-CQU.exe`（传统 cmd / PowerShell 控制台支持托盘隐藏与还原）。如需登录后无窗口后台自动运行，见 [Windows 任务计划程序配置指南](docs/windows-headless.md)。

### Linux

1. 下载并解压 `AutoLogin-CQU.tar.gz`，确保 `AutoLogin-CQU` 具备可执行权限，且与 `config.yaml` 位于同一目录。
2. 编辑 `config.yaml`，按注释填入校园网账号与密码。
3. 确认系统已安装 `libcurl` 运行库（例如 Arch Linux 的 `curl` 包）。
4. 在解压目录下运行 `./AutoLogin-CQU`。长期后台运行见 [Linux systemd 部署指南](docs/linux-systemd.md)。

### 离线自检

部署前可先验证二进制在目标系统上的运行状态：

- Linux：`./AutoLogin-CQU --self-test`
- Windows：`AutoLogin-CQU.exe --self-test`

自检不读取配置文件也不访问网络，用于校验配置解析、响应分类与本机地址选择逻辑，全部通过时退出码为 `0`。

## 许可证

本项目基于 [MIT License](LICENSE) 开源，分发需保留版权声明。
