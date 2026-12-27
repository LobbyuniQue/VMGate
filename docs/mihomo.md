# 独立 Mihomo 第一跳

VMGate v1.5-rc.8 的 Windows x64 完整预览包包含一个独立进程。无需额外安装 FlClash，也不用让宿主系统代理或 TUN 接管来宾。VMGate 不会修改其他代理客户端。宿主已有的路由、TUN 和安全软件仍可能影响节点连接。

## 如何选择

- **已有稳定的外部代理**　按原方式填写 HTTP CONNECT 或 HTTPS 上游。无需运行独立内核。外部模式仍沿用各入口原有的地区策略。
- **想由 VMGate 启停第一跳**　准备一条支持的节点和一个可用的固定境外第二跳。若只有一个普通节点，请沿用外部模式原有的合规链路。独立模式不能取消固定第二跳。
- **准备切回旧版**　先锁网，在本版改回外部代理，确认保存后再退出。G6 正式版与预览版的默认档案分开保存，G7 沿用原配对目录。请保留原地址和凭据，切换第一跳后不会自动保留备用出口。使用[对应版本的程序和档案](operations.md#正式版之间的升级)回退。

## 使用步骤

| 入口 | 在哪里填节点 | 如何生效 |
| --- | --- | --- |
| G6 经典代理 | 出网链路 → 第一跳来源 → 独立内核 · Mihomo | 填固定第二跳，核对并保存，回总览验证后手动开启 |
| G7 双模式 | 代理设置 → 双跳 → 第一跳协议 → Mihomo · 独立内核 | 填第二跳。已有有效回执时可以测试并保存，随后手动开启 |
| 免 Guest | 链路来源 → 独立 Mihomo 双跳 | 选用节点库或输入单个节点，点击「填写第二跳」，再点「验证并开启」。也能读取已有匹配档案 |

G6 和 G7 在节点框留空可保留已保存的内核节点。外部代理首次改用独立内核必须填入新节点。配置保存在当前 Windows 账户的 DPAPI 保护下，界面只回显节点类型、地址和端口。请勿把节点、配置档案或账号发到公开渠道。免 Guest 手填的节点不会写入最近使用列表。

### 可导入的单个节点

三种入口都能打开[节点库与订阅](nodes.md)。直接粘贴单条时，服务器必须是公网 IPv4，端口从 1 到 65535。接受一条链接或一份单节点 JSON，最长 4096 个字符。示意值带尖括号，需要自行替换，不可直接测试。

| 类型 | 接受的输入 |
| --- | --- |
| SS | ss://<Base64URL 编码的 cipher:password>@<IPv4>:<端口>，以及传统整体编码形式。只支持内置列表中的 AEAD 方法，不接受插件 |
| Trojan | trojan://<经 URL 编码的口令>@<IPv4>:<端口>?sni=<证书域名>，TCP 和 TLS |
| VLESS | vless://<UUID>@<IPv4>:<端口>?security=tls&type=tcp&sni=<证书域名>，使用普通 TLS |
| SOCKS5 | socks5://<IPv4>:<端口> 或单节点 JSON，可同时填写 username 和 password，或同时省略 |

    {"type":"socks5","server":"<公网 IPv4>","port":1080,"username":"<账号>","password":"<口令>"}

SS、Trojan、VLESS 也接受相同结构的单节点 JSON。SS 使用 cipher 和 password，Trojan 使用 password 和可选 sni，VLESS 使用 uuid、tls 为 true 和可选 servername。TLS 节点要求有效证书，IP 与证书不匹配时需填写服务方提供的证书域名。SOCKS5、HTTP 本身不提供传输加密，涉及账号时务必确认信任边界。

以上是单条输入的示例。完整的协议列表、传输限制和域名解析步骤见[节点库说明](nodes.md)。插件、来宾 UDP 转发、策略组和自动选路均不启用。

## 出网和中断时的行为

来宾 → VMGate 原入口 → 本机独立 Mihomo → 指定节点 → 固定境外第二跳 → 目标。

1. VMGate 对两跳地址执行与目标一致的公网和地区检查。中国大陆、香港、澳门及地区未知地址均拒绝。启动验收仍核对隔离、适用的来宾身份、来源、实际出口、DNS 与 HTTPS。白名单不跳过地区检查。
2. 每次启动前校验固定版本的程序文件。内核只监听 127.0.0.1 随机 TCP 端口，使用一次性认证。由标准输入传递受限配置，禁用 TUN、内核 DNS、嗅探和配置更新，不开放管理接口。不接受订阅下发的路由。只有指定第二跳的 IP 和端口能匹配转发规则，其余拒绝。
3. 锁网时单独测链路会创建临时进程，测试完回收。在线复核复用同一进程。G7 的「暂停出网」保留上游心跳，要同时停止内核请选择「立即断网」。关闭浏览器标签不会退出网关。
4. 内核意外退出、监听归属变化或链路复核失败时停止转发，不自动重启、不回退到外部代理或直连。进程退出与远端静默掉线的检测时间不同，后者仍依赖现有心跳与准入期限。若宿主控制进程意外终止，Windows 作业对象会结束关联的内核。
5. 免 Guest 只能管控专用交换机，无法阻断来宾另外连接的其他网卡。原有 G6、G7 保护的前提与限制仍适用。

**找不到内核或者校验失败**　重新解压完整 Windows x64 包。不要从其他软件目录复制同名程序。轻量构建和 Linux 包只提供原外部代理运行方式。

### 受控网络里的前置传输

默认沿用宿主选路。嵌入 VMGate 的本机程序可为一次节点测速或免 Guest 会话显式传入 `mihomo.EntryTransport`。图形界面、订阅、环境变量和旧配置均不能自动启用此能力。它只允许已核对监听进程的本机 HTTP CONNECT 入口，要求账号认证，并绑定一条固定 IP、端口和证书名称的 Trojan TCP 节点。入口可看到节点地址和端口，仍须信任该本机服务。前置凭据只在进程内使用，不随节点保存。

实际路径为独立内核 → 本机前置传输 → 指定 TLS 节点 → 固定第二跳。节点和第二跳的地区核验仍然生效。监听丢失、节点改变或连接失败时不会改走直连。通过前置传输得到的测速成绩只在本次会话有效，退出后不参与默认选路的排名。

仅在免 Guest 会话显式使用前置传输时，网关会为下次心跳提前建立一条到固定第二跳的连接并完成认证。到核验时刻才请求检测目标，重新核实进程与出口。准备中的连接不承载来宾请求，也不能延长出网许可。两跳各自的应答间隔上限为 4.5 秒，出口核验限时 2.75 秒，距离上次核验成功达到 5 秒即停止放行。准备失败或超时也会锁网。

## 诊断读数

「本机内核接入」记录回环 CONNECT。内核可能先应答本机，再开始远端建链。「出站就绪」与「握手应答」来自首次隧道的可用事件，只能估计部分区间。内核没有给出明确事件时，对应字段留空。遇到首跳超时且宿主选路显示「隧道」时，先查看现有代理的选路和节点可达性。程序不会擅自绑定物理网卡。

证书名称和协议列表会在导入时校验。可参考内核对应版本的 [Trojan](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/adapter/outbound/trojan.go) 与 [Hysteria2](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/adapter/outbound/hysteria2.go) 实现。更多排查步骤见[节点库诊断](nodes.md#测速失败时)。

## 本地离线构建

- [Mihomo v1.19.35 版本页](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) 与 [Windows amd64 原始压缩包](https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-v1.19.35.zip)
- [对应标签源码](https://github.com/MetaCubeX/mihomo/tree/v1.19.35) 和 [源码归档](https://github.com/MetaCubeX/mihomo/archive/refs/tags/v1.19.35.tar.gz)
- [GNU GPL v3 许可原文](https://raw.githubusercontent.com/MetaCubeX/mihomo/v1.19.35/LICENSE)，将原文保存为 LICENSE-mihomo-v1.19.35.txt，放在上游 ZIP 同目录。完整包在 app/components 下附带该许可。
- ZIP SHA-256 为 802bfedf75c9ae55dbf8140941467dffb38750e802a2332dc3f6ad66fc436a18。未修改的 EXE SHA-256 为 ae3ac5ffb692123e0ab06a0a2620a73381d945a5222ed9c3a843038e0c203db0。

构建和校验完整包时，请同时传入 Mihomo 原始 ZIP 和 [PyYAML 6.0.3 源码包](https://pypi.org/project/PyYAML/6.0.3/#files) pyyaml-6.0.3.tar.gz。PyYAML 的 SHA-256 为 d76623373421df22fb4cf8817020cbb7ef15c725b9d5e45f17e189bfc384190f。缺省不包含任何内核二进制。组件只加入 Windows 包一次。以下为 PowerShell 示例，变量应指向已准备好的离线构建输入和新输出目录。

    python packaging/build.py $runtime --go $go --out $out --mihomo-zip $zip --yaml-source $yaml
    python packaging/verify.py $out $runtime --mihomo-zip $zip --yaml-source $yaml --write-checksums

开发自测可设置 VMGATE_TEST_CORE 指向原版程序，再运行 tests/smoke_mihomo.py。该变量只供测试脚本使用，交付程序不会读取。脚本用回环模拟节点执行双层 SOCKS5 认证和回显，无法证明真实公网线路、虚拟网卡或上游服务可用。
