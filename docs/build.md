# 构建、校验与本地测试

[返回首页](../README.md) · [可选 Mihomo 与 PyYAML 的固定版本和构建命令](mihomo.md#本地离线构建)

在项目根目录运行以下命令。测试使用 Python 3.11 及以上版本。控制台测试需本机有 Node.js、Playwright 和 Edge 或 Chromium，浏览器请求在测试中使用模拟数据。

```text
python -m unittest discover -s tests
node --test tests/ui_v11.test.cjs tests/ui_g7.test.cjs tests/ui_nodes_rc4.test.cjs
```

在 Windows 上运行 `python tests/smoke_observer.py` 可用回环地址核对 C# 组件、进程归属、并发、撤销与锁网，无需更改已有部署。

## 分开构建完整包和 Lite

完整包另需[固定版本的 Mihomo、许可及 PyYAML](mihomo.md#本地离线构建)。构建与校验必须使用同一组输入。以下 PowerShell 变量依次指向两个全新输出目录、原始 Python ZIP、Go 编译器、Mihomo ZIP 和 PyYAML 源码包。若只需使用外部代理，可单独执行 Lite 两行。

Windows 构建需要 .NET Framework 的 x64 C# 编译器、Go 1.27.5 和 THIRD-PARTY.txt 所列 Python 3.14.11 x64 嵌入版原始 ZIP。

```powershell
python packaging/build.py $runtime --go $go --out $full --mihomo-zip $core --yaml-source $yaml
python packaging/verify.py $full $runtime --mihomo-zip $core --yaml-source $yaml --write-checksums

python packaging/build.py $runtime --go $go --out $lite --lite
python packaging/verify.py $lite $runtime --write-checksums
```

完整包解压到 `VMGate-Windows-x64`，Lite 解压到 `VMGate-Windows-x64-Lite`。两者都应使用新目录，切勿合并、覆盖或把文件复制进安装版目录。发现两个版本标记或 Lite 里残留完整组件时，保持网关锁定，改用另一空目录重新解压。旧脚本不加 `--lite` 且不传内核时会保留原来的外部代理开发目录名，该目录不能替代独立的 Lite 发行包。

本机从 `工作区/00-源码` 构建时，默认写入同级的 `02-构建/<当前版本>/<时间>/`。独立源码副本默认写入仓库内的 `工作区/02-构建/<当前版本>/<时间>/`。可用 `--out` 指定当前版本构建目录下的新子目录或项目外的空目录。构建同时生成 Windows 便携包与 Linux 归档。校验命令将文件与源码和固定的嵌入式运行时比对，并核对启动器、G7 助手、VMnet 组件及其源码摘要和依赖许可文件。它不验证作者签名。运行时配置、密钥、回执、工作区、备份区、个人截图和本机发布工具不进入发行包。

Windows 便携版可用 `python tests/smoke_portable.py <解压后的 VMGate-Windows-x64 目录> --rules-only` 核验控制台接口。用 PowerShell 将 `$env:VMGATE_PORTABLE` 设置为该目录的完整路径，再执行 `node --test tests/smoke_rules.cjs`，可通过临时 Edge 会话测试白名单的校验、草稿、核对、保存及重新载入。两项验证使用临时配置，不开启来宾入口。

## 正式版安装包与回退

从 v1.6.0 起，完整安装版使用离线 EXE 向导。同版本卸载器也单独提供。使用正式版版本号构建，准备 WiX 3.14.1 官方 `wix314-binaries.zip` 作为 `$wix`，以及系统自带的 .NET Framework 4.x x64 编译器。先校验完整便携包，再将同一批文件和卸载器封装进内部 Windows Installer 事务包。生成 EXE 后以只读方式核对内嵌资源、文件清单、产品编号、安装位置、系统文件占用提示和注册表范围，并逐字节比对压缩柜里的文件。任何自定义操作都会使构建失败。内部 MSI 不单独分发。

```powershell
python packaging/installer.py $full $runtime $wix --mihomo-zip $core --yaml-source $yaml
python packaging/verify.py $full $runtime --mihomo-zip $core --yaml-source $yaml
```

不启动安装会话即可运行 `VMGate-Setup-x64.exe --verify` 检查两个内嵌资源的 SHA-256。返回 0 表示资源完整，不等同于作者签名。`--check` 只读核对当前版本登记和程序文件，未安装返回 1605，文件缺失或内容不符返回 1392。`--quiet` 只在已有管理员权限时安装、升级或修复，不主动申请提权。返回 0 表示文件已逐一核对，3010 需自行重启后再次执行 `--check`，1618 表示占用，1638 表示版本或目录冲突。各模式均不接收自定义路径、代理或外部安装参数。

在隔离测试机核对实际升级、修复与卸载。先锁网、断开虚拟网线并退出旧网关。安装器写入系统程序目录，需要 Windows 管理员确认。原位升级保留 G6、G7 档案和回执、白名单、节点库及免 Guest 的网卡记录。重新开启前用原账户重新核验。若要回退，先卸载新版宿主程序，再用原版 MSI 安装或将原版便携包完整解压到空目录。切换程序位置后重新核对宿主防火墙路径。不要把预览档案直接覆盖到正式版。

卸载仅处理对应版本的 MSI 和快捷方式、安装记录。卸载前若要彻底撤销保护，请先在相应控制台撤销宿主规则，免 Guest 则关机、退出 VMware 再恢复原网卡，保持虚拟网线断开。卸载不会移除来宾软件。配套卸载器遇到仍在使用的安装目录进程会提示先退出。自动验证请使用发布目录中的独立卸载器，核对安装记录和程序文件，并确认档案与保护按预期保留。安装目录内的卸载器需先释放自身，`--quiet` 返回 997 表示已移交系统处理。`--check` 只核对该版本安装登记，返回 0 表示已安装，2 表示未安装。

## 汇总与复核发布附件

保持两个构建目录不变，指定全新的暂存目录 `$stage`。首条命令校验原始输入与两份清单，按版本汇总附件并生成一份 `SHA256SUMS.txt`。第二条命令只读复查，拒绝多余、缺失或被改写的附件。两步都不上传文件。

```powershell
python packaging/distribute.py $full $lite $runtime $stage --mihomo-zip $core --yaml-source $yaml
python packaging/distribute.py $full $lite $runtime $stage --mihomo-zip $core --yaml-source $yaml --check
```

预览版只放两个带版本号的 Windows ZIP 和校验文件。正式版放 `VMGate-Setup-x64.exe`、`VMGate-Windows-x64.zip`、`VMGate-Windows-x64-Lite.zip`、`VMGate-Uninstall-x64.exe`、`VMGate-Linux.tar.gz` 和校验文件。Linux 继续使用外部代理。

## 断线保护检查

在 Windows 上可运行 `python tests/smoke_link_guard.py --repeat 10` 验证本地代理失效、认证失败和静默中断。测试使用回环连接。地区索引由仓库内的原始数据无损构建，运行时验证区间数据摘要。不要将旧目录的 CSV 或编译文件混入新程序。

运行 `python tests/smoke_pulse.py` 可验证 G7 手动断网、健在的旧连接与无响应的新连接、第一跳、第二跳和最终出口静默。测试只监听回环地址，使用模拟来宾和出口响应，检查现有流量关闭和后续连接被拒。

## 复现节点库测速

在 Windows x64 上准备完整便携包、当前预览版源码和 OpenSSL 3 的可执行文件。解压后，在源码根目录运行以下 PowerShell 命令。前两个路径请换成本机实际位置。测试使用便携包内的 Python、Mihomo 和地区数据，无需填写真实订阅、修改系统证书或启动虚拟机。

```powershell
$package = 'C:\Lab\VMGate-Windows-x64'
$env:VMGATE_OPENSSL = 'C:\Program Files\Git\usr\bin\openssl.exe'
$python = Join-Path $package 'runtime\python.exe'
& $python -I -B tests/smoke_subscription_chain.py --benchmark serial
& $python -I -B tests/smoke_subscription_chain.py --benchmark batch
```

每组用同样的 6 个模拟节点、3 个入口 IP 和两级 SOCKS5 认证。每跳在本机回环中加入 50 毫秒等待。预热 1 次后记录 3 轮。比较最后一行的 `medianMs`，它是 6 个节点全部完成所需的中位时间。旧版 RC3 只运行 `serial`。比较时保持机器、测试脚本和运行负载一致，逐组执行。

每轮需完成 24 次双跳隧道建立、12 次加密 DNS、6 次出口核验和 6 次 HTTPS 目标探测。残留监听或检查缺失会使脚本失败。结果只反映本机调度效率。省略 `--benchmark` 可单独验证证书错误、受保护的订阅、地区拒绝、断线与取消。

## 检查免 Guest 断线保护

沿用上面的完整包和 OpenSSL。运行 `& $python -I -B tests/smoke_subscription_chain.py --guest`。该测试不启动 VMware，也不需要管理员权限。它把虚拟网卡管道、来宾和两级上游放在本机模拟，启动完整包的真实 Mihomo 进程。

1. 模拟受限地区出口，检查网关是否在发出接线请求前停止。
2. 换用合格的模拟出口，完成心跳和租约确认，核对中港澳域名拒绝、普通域名解析和 HTTPS 响应。
3. 在来宾实际读到响应体前两个字节后终止测试内核，检查存量数据流关闭、状态转为锁定、监听端口回收。

此测试不验证 VMware 菜单操作、真实网卡、来自 Windows 的 DHCP 请求或公网链路。测试输出的毫秒数只描述这次本机进程退出，不代表网络静默时的断线时限。

运行 `& $python -I -B tests/smoke_subscription_chain.py --guards` 可在同一隔离环境检验缺少中继、证书错误及出口受限三项启动拒绝。对四组地区样本检查 DNS 拒绝码和 HTTP 字面量拒绝。测试将一个地址固定分类为未知，其余三项使用随包地区库。

测试另在持续传输中分别触发手动锁网、测试内核退出、模拟网卡控制通道断开、临时 VMX 添加第二张网卡和仅心跳静默。输出使用同一单调时钟标记故障、最后一帧和管道关闭时刻。模拟控制通道退出无法证明 VMware 实体拔线和重新接线的效果。

旧版的本机版本切换工具只适用于其指定的两个 Windows ZIP。v1.4.0 使用自带的入口选择器。更多变化见 [更新记录](../CHANGELOG.md)。
