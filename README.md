# VMGate 虚拟机网关

让一台虚拟机通过指定代理访问网页。当出口验证失败、代理掉线或手动锁网时，VMGate 停止转发。宿主机上的其他应用沿用原有网络设置。

[下载稳定版](https://github.com/LobbyuniQue/VMGate/releases/latest) · [预览版列表](https://github.com/LobbyuniQue/VMGate/releases) · [部署与恢复](docs/operations.md) · [更新记录](CHANGELOG.md) · [English](#english)

**当前源码为 v1.5-rc.7 预览版**，基于 v1.5.0。Windows x64 完整包可在三种入口里管理独立 Mihomo 第一跳。只使用已有代理时选 Lite。请按发布页中的版本号下载，预览版与稳定版分开解压。

## 我该用哪一种

| 你的需求 | 在 VMGate.exe 中选择 | 使用条件 |
| --- | --- | --- |
| 只想让一台 VMware 虚拟机上网页，不安装来宾软件 | [免 Guest](docs/agentless.md#三步使用) | Windows x64 宿主、VMware Workstation 26、单网卡，自动获取 IPv4 和 DNS |
| 想在宿主端切换透明网关与系统代理 | [G7 双模式](docs/transparent-lab.md) | VMware 仅主机 VMnet1、Windows x64 来宾、G7 配对 |
| 需要应用识别、实时通信、域名白名单或多档案 | [G6 经典代理](docs/operations.md#windows-宿主机快速部署) | Windows 或 Linux 来宾，安装经典来宾保护 |
| 使用 Linux 宿主 | [经典模式](docs/operations.md#linux-宿主机) | 使用 Linux 包及外部代理 |

**先选保护范围。** 免 Guest 只能停止本专用网络的转发。来宾另接 NAT、桥接、USB 网卡等路径时，流量可能绕过网关。需要来宾端防火墙约束时，优先选 G6 或 G7。已部署的 G6 或 G7 请从原入口继续使用。

## 第一次连接

1. **核对下载。** 将 ZIP 的 SHA-256 与同一版本的 `SHA256SUMS.txt` 比对，完整解压到新目录，打开 `VMGate.exe`。预览包未签名。
2. **先隔离来宾。** 免 Guest 在关机并退出 VMware 后选择 `.vmx`，点「自动部署」，断线启动后保持 VMware 目标窗口可见。G6、G7 先断开虚拟网线，按控制台顺序完成宿主隔离、来宾保护和回执核对。
3. **设置出网链路。** 已有可用上游时选择外部代理。使用完整包的[独立内核](docs/mihomo.md)时，准备可信第一跳和固定境外第二跳，进入[节点库](docs/nodes.md)检查并选用。回到原控制台验证成功后再开启。

**紧急停用请点控制台的断网按钮。** 关掉浏览器标签页后，网关仍可运行。建议先做一次[来宾验收](docs/operations.md#来宾验收)，确认允许的网站能打开，锁网后新旧连接均不可用。

## 节点库和测速诊断

同一批节点可以按协议、地区、来源或成绩筛选。勾选后先核对入口，再测完整双跳。结果页会告诉你失败集中在哪一步、多个端口是否共用入口 IP，并给出可操作的排查建议。测速不会自动换线。

![VMGate 节点库按目标 HTTPS 耗时排列，点击失败原因可进入诊断](docs/node-library.png)

*界面示例使用文档保留地址和模拟成绩。* [查看如何导入订阅、核对候选地址和诊断握手](docs/nodes.md)

**本轮验证边界**　两份真实订阅都能导入。首轮抽测的 6 个节点均在入口建链时超时，另一条独立对照链路使用同一固定第二跳通过了宿主出口核验。导入、测速、来宾可用性分开验收。详细结果见[更新记录](CHANGELOG.md)。

## 出现问题时

| 现象 | 下一步 |
| --- | --- |
| 只有订阅链接，没有可用下载入口 | 先[本地导入可信 IPv4 节点](docs/nodes.md#第一次使用)或配好严格双跳。VMGate 不会改走宿主直连。 |
| 能导入却无法联网 | 点失败原因或「查看本批」，查看[测速诊断](docs/nodes.md#测速失败时)。不要关闭证书校验。 |
| 虚拟机没有拿到地址 | 核对[自动接线和 DHCP](docs/agentless.md#接线与排查)，先保留隔离，避免改接 NAT。 |
| 网站被拦截 | 检查[运行记录与白名单](docs/operations.md#定位一条失败的连接)。严格地区策略会拒绝受限地区、未知地区及无法核验的目标。 |
| 需要回退或卸载 | [确认原配对与档案](docs/operations.md#选择发行版本)，锁网后按[恢复说明](docs/operations.md#适用范围与恢复)操作。 |

## 保护边界

- 适用于受支持的 HTTP 和 HTTPS 流量。任意 UDP、游戏、VPN 和所有第三方应用的兼容性不在保证范围内。
- G7、免 Guest 以及独立内核模式强制执行地区检查。严格策略阻断中国大陆、香港、澳门和地区未知的地址。G6 外部代理保留原有地区开关。IP 地区库可能有误差，代理节点也可能改变其上游路由。
- 独立内核只在本机启动，不更改系统代理或接管 TUN。宿主已有路由、TUN 和防火墙仍可能影响第一跳。VMGate 不隐藏虚拟化环境，也无法保证第三方账号状态。
- 订阅链接、配对材料、原始日志、管理页地址和个人配置须留在本地。反馈问题请先检查脱敏报告的内容，只分享必要信息。

## 源码构建与测试

[离线构建与测试](docs/build.md) · [网关设计](docs/gateway-design.md) · [第三方组件与许可](THIRD-PARTY.txt) · [反馈问题](https://github.com/LobbyuniQue/VMGate/issues/new/choose)

稳定分支为 [main](https://github.com/LobbyuniQue/VMGate/tree/main)，预览分支为 [rc](https://github.com/LobbyuniQue/VMGate/tree/rc)。来宾工具独立使用 G 编号。本轮沿用 G6、G7，无需为节点库升级来宾。

## English

VMGate routes supported web traffic from an isolated virtual machine through a proxy chain you choose. It stops forwarding on a failed check or manual lock. On Windows, choose a VMware-only network with no guest installation, G7 dual mode, or the classic guest firewall. A separate network adapter can bypass a gateway-only setup.

[Stable releases](https://github.com/LobbyuniQue/VMGate/releases/latest) · [Setup and troubleshooting](docs/operations.md) · [Build and test](docs/build.md)
