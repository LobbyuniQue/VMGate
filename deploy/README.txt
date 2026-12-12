VMGate | Windows guest setup

Use this kit only inside the dedicated guest VM. Keep a copy for recovery.
Lock the gateway on the host before changing the guest network. Keep just
one Host-only adapter on the isolated network selected on the host. Remove
other adapters, including NAT, bridged and USB network devices. Choose an
unused guest IPv4 address outside the DHCP pool. Use one kit per guest.

1. In the VM settings, clear Connected and Connect at power on. Leave the
   adapter enabled inside Windows. Extract the entire ZIP to a writable local
   folder in the guest. If Windows blocks a ZIP you verified came from your
   own host, select Unblock in its Properties and extract it again.
2. Sign in to the guest desktop as a local administrator. Double-click
   Windows-Setup.cmd and accept the UAC prompt. Click "1. Lock offline".
   This backs up settings and blocks outbound traffic. Keep the virtual
   cable disconnected until setup confirms the persistent block is verified.
3. Reconnect only the Host-only adapter and enable Connect at power on.
   Click "2. Finish setup". This sets the guest IP and system HTTP proxy,
   restricts outbound access to the gateway and saves the existing Edge
   Encrypted ClientHello (ECH) policy. Setup sets the ECH policy to disabled
   so the gateway can verify destination names. TLS and certificate checks
   stay enabled.
4. Copy the latest VMGate-Receipt.json from the setup folder to the host
   and import it in the host console. Verify host isolation and the upstream
   connection separately. A receipt records one check, not live status.

Refresh Edge after setup or repair
Setup checks the Edge policy in the Windows registry only. An open browser
may still use the previous policy and fail to open an allowed site. In Edge,
go to edge://policy and click Reload Policies. Check that
EncryptedClientHelloEnabled is false with status OK. If needed, save your
work, enter edge://restart in the address bar, and check the policy again.

Test after enabling the gateway
Run Windows-Test.cmd from this folder to check HTTPS through the configured
gateway. It uses the Windows curl client with certificate verification on.
Expect CONNECT 200 and HTTPS 200. A locked gateway should give CONNECT 000.
This check uses an explicit proxy. Verify the system proxy separately in Edge.

Recheck and recovery
Use "Check and export" for a fresh receipt. If only the export failed, make
the setup folder writable and retry. Do not import an old receipt.
If a network check fails, lock the gateway on the host. If setup cannot
verify the outbound block, disconnect the virtual cable immediately. Fix
the reported problem and click "2. Finish setup" again.
Upgrade or change pairing
Lock the host. Keep the original protected Host-only adapter, desktop user,
addresses, prefix and port. Extract the new kit into a fresh writable folder.
For a running installation choose "Update / re-pair", or on a supported
Linux guest run sudo sh linux-setup.sh update and type UPDATE. A maintenance
block stays active until you finish setup. Only import the new receipt.

Restore or downgrade
Older installers cannot replace a newer Guest build. Keep the separate
VMGate-Guest-Remove-G*.zip from this kit. Lock the host, disconnect the
virtual cable and turn off Connect at power on. Extract the matching removal
ZIP to its own folder. Run Windows-Remove.cmd or sudo sh linux-remove.sh undo.
Restoring reinstates the original network access and overwrites later local
firewall changes. Keep the cable disconnected while installing the chosen
version, until that version confirms its offline lock. Discard old receipts.
After restoring, open edge://policy and click Reload Policies again.
EncryptedClientHelloEnabled should show its original value or be absent.
If needed, save your work and use edge://restart.

Chinese instructions
VMGate 来宾部署包

请仅在计划使用 VMGate 的专用来宾中操作。本版回执增加自检时间，反映上次成功核验时的状态。宿主不会实时读取来宾系统配置。旧回执仍可识别，请勿用旧回执代替失败后的复检。

安全复检失败时，工具会尝试重新全阻断。若无法确认阻断，请立即断开虚拟网线并在宿主锁定网关。修正异常后，Windows 点②重新部署，Linux 重试 install。若仅回执导出失败，改用可写目录重试导出即可。

先从宿主控制台锁定网关，在虚拟机设置中关闭网卡“已连接”“启动时连接”，移除第二张网卡、NAT、桥接和 USB 网络设备。把唯一网卡指定到控制台选中的隔离网络并保持虚拟网线断开。选地址池外未占用的固定来宾 IP。一个部署包对应一台来宾。通过共享文件夹、ISO 或其他本地方式将 ZIP 解压到来宾内可写目录。

Windows 来宾
来宾部署器采用英文界面。“1. Lock offline”是①离线锁定，“2. Finish setup”是②完成部署，“Check and export”用于复检并导出回执，“Update / re-pair”用于升级或重新配对。
在来宾 Windows 桌面双击 Windows-Setup.cmd，确认 UAC，先点“1. Lock offline”。收到“The persistent outbound block is in place and verified.”提示后，才在虚拟机设置中接通唯一的 Host-only 网卡并勾选“启动时连接”。回到部署器点“2. Finish setup”。如果 Windows 标出了来自网络的文件，在确认是你自己的宿主生成的 ZIP 后，在 ZIP 属性中选“解除锁定”再重新解压。
部署器先备份防火墙、网卡地址/DNS 与桌面用户的代理，核对三个防火墙配置文件及覆盖所有接口的持久阻断规则。第二步为来宾写入固定地址，封锁其他 IPv4、IPv6 和 UDP，只对指定网卡上的网关 TCP 端口放行。检测到额外网卡、默认路由、域策略冲突或其他生效的出站放行时，会停止部署。可以从同一部署包接续第二步。第一步不出具回执。
第二步会先备份 Microsoft Edge 的原有策略，再写入关闭加密 ClientHello（ECH）的注册表设置，供网关核对 HTTPS 目标域名。Edge 的 TLS 加密和证书校验继续生效。部署器只核对注册表中的策略值，已经打开的 Edge 可能仍沿用旧策略。安装或修复后，请在 Edge 打开 edge://policy，点击 Reload Policies（重新加载策略），确认 EncryptedClientHelloEnabled 显示为 false，状态为 OK。必要时先保存工作，再在地址栏输入 edge://restart，重启后复查。
恢复后也要在 edge://policy 点击 Reload Policies。此时 EncryptedClientHelloEnabled 应回到原值，原先没有该策略时应不再显示。必要时保存工作后使用 edge://restart。
旧版升级或改绑时，先锁定宿主网关，保留原隔离网卡、用户、地址、前缀和端口。将新包解压到空目录，Windows 点 Update / re-pair，Linux 执行 sudo sh linux-setup.sh update 并输入 UPDATE。维护锁不会被自动解除。仅导入新生成的回执。
降级前必须卸载。使用本次部署自带的 VMGate-Guest-Remove-G*.zip，断开虚拟网线并取消启动时连接，单独解压后运行 Windows-Remove.cmd 或 sudo sh linux-remove.sh undo。不要删除恢复目录。全程保持断线，目标版本离线锁定成功后再接回仅主机网卡。

Linux 来宾
支持由 systemd-networkd 独立管理的专用 Linux 虚拟机，需要 systemd、python3、iproute2 与 nft 命令。不要从 SSH 操作。Linux 桌面有 NetworkManager、UFW、Docker 等正在管理网络时会停止。使用现有管理器的机器应先评估是否适合此专用来宾模板；部署器不会代为卸载服务。
在断开虚拟网线的来宾本地终端进入解压目录，执行 sudo sh linux-setup.sh freeze，阅读变更后输入 APPLY。收到“持久全阻断已生效”提示后，才接通 Host-only 网卡并执行 sudo sh linux-setup.sh install。防火墙使用独立 nftables 表，在网卡管理器之前加载。代理环境在新登录会话生效；不读取环境变量的程序需填写同一 HTTP 代理。命令 sudo sh linux-setup.sh check 可重新核验并导出回执。恢复时在匹配的卸载包目录执行 sudo sh linux-remove.sh undo，输入 RESTORE。

把最新的 VMGate-Receipt.json 复制回宿主，在控制台导入它。回执含配对编号、地址、系统、安装结果和自检时间，不含上游密码。导入后仍需验证宿主防火墙、隔离网卡和上游链路。若更改来宾网络、防火墙、硬件或配对信息，请先在宿主锁定并重新部署。来宾管理员能够自行更改该来宾的安全策略。

验收时，用遵循系统代理的浏览器打开 HTTPS 网站；强制直连公网应失败。点击宿主的锁定开关后，来宾应不能建立新的外网连接。

恢复部署前的设置将重新开放原有的网络权限。Windows 的恢复操作会覆盖部署后修改的本地防火墙规则。请留存该包和来宾中的恢复记录。
