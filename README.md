# Kura Management Agent（`yofc-management-agent`）

独立开机启动的 Rust 网关 agent（版本 0.1.0，`Cargo.toml`）。它不在 Kura JVM 内：经 Unix domain
socket（系统身份校验）服务本机 Kura，并主动向管理中心（`../kura-management-console/`，
Rust/Axum/Tonic）建立 mTLS gRPC 双向流。

## 安装和升级

管理中心发布与网关架构匹配的原生 Agent 和日志包后，在网关上执行以下命令。把 `CENTER` 改成网关能访问的管理中心地址。首次下载必须能验证中心的 HTTPS 证书。使用私有 CA 时给 `curl` 增加 `--cacert /path/to/approved-ca.pem`。

```sh
CENTER=https://center.example.org:18443
curl -qfsS --proto '=https' "$CENTER/installer.sh" | sudo sh
sudo yofcgw start --auth-key-stdin
sudo yofcgw status
```

执行 `yofcgw start` 时，粘贴中心生成的授权密钥并回车。管理中心分配 UUID，按网关 IP 显示初始名称。已有配对用 `sudo yofcgw start` 恢复连接。改绑时输入另一个中心的新密钥。执行 `sudo yofcgw logout` 在本地解除绑定，原中心不可达时会保留通知记录。

从依赖 Python 的原生旧包首次切换，使用配套新中心的安装器。保留现有配对、初始化记录和任务库。在 dpkg 完成过渡前保留旧包所需的解释器。已配备 Rust 更新程序并信任同一发行签名密钥的网关可以直接从中心升级。

```sh
curl -qfsS --proto '=https' "$CENTER/installer.sh" | sudo sh -s -- upgrade
sudo yofcgw status
dpkg-query -W kura-management-agent kura-management-agent-logs
```

此流程适用于 `native-nonroot-v1`。`legacy-root-v1` 用原维护流程。版本切换、打包和回归步骤见 [Rust 维护程序说明](docs/agent-rust-maintenance.md)。历史 E2E 脚本和发行包绑定，不能用其内部 Python 路径操作新版。

## Agent 配对后的 Kura 本机桥接

原生非 Root 版通过 `yofcgw start` 或兼容的 `kura-agent-pair bind`、`enable` 确认与中心连通后，启用本机桥接检查。若已安装受支持的 `kura-core`，检查立即开始。后装 Core 时由 dpkg 状态变更触发，计时器会重试延后的操作。首次授权会短暂停止服务，结束时只恢复原先运行的服务。请预留维护时间。

- 新装时使用带桥接的 `native-nonroot-v1` 包。生成独立源码目录后，编译 `yofc-management-agent`、`yofc-agent-admin` 和 `yofc-agent-bridge`。在原 `packaging/build.py deb` 参数上增加 `--bridge-reporter "$BIN" --reporter-sha256 "$SHA"`，其中 BIN 为后一个二进制的路径，SHA 为其 SHA-256。该观察进程负责上报诊断状态。
- 对已经通过上述命令配对的旧版网关，单独安装 `kura-management-agent-bridge`，保留原 Agent、初始化记录和配对材料。这两种包互斥。同版本、已完成的授权无需重做。旧的人工授权保留给原操作维护。
- 自动操作核对已配对身份、系统服务、原生控制组和任务库。任务状态不确定、记录冲突或 Core 身份不符时应先检查日志。不要重复登记、手动改 UID 或删除授权回执。自动授权仅允许本机 Kura 访问 Agent 管理套接字。配置写入、证书签发和网络接管各自仍需原有的授权。
- 卸载 Core 时，只撤销本组件签发且未发生变化的本机授权，原始回执归档至 `/var/lib/yofc-agent-bridge/<请求 ID>/`。随后重装可重新授权。

在带校验清单的 Linux ARM64 独立源码目录中构建旧版网关适用的兼容包。

```bash
cargo build --release --locked --bin yofc-agent-bridge --bin yofc-agent-admin
ADMIN=target/release/yofc-agent-admin
BIN=target/release/yofc-agent-bridge
python3 -B packaging/build.py bridge-deb --binary "$BIN" \
  --admin-binary "$ADMIN" --admin-sha256 "$(sha256sum "$ADMIN" | cut -d' ' -f1)" \
  --sha256 "$(sha256sum "$BIN" | cut -d' ' -f1)" --architecture arm64 \
  --version '0.1.0~r412.bridge4-1' --source-manifest source-manifest.json \
  --destination ../agent-bridge-deb
```

核对实际包摘要后执行 `sudo dpkg -i ./kura-management-agent-bridge_0.1.0~r412.bridge4-1_arm64.deb`。检查 `systemctl is-active yofc-agent-bridge.path yofc-agent-bridge.timer yofc-agent-bridge-observer` 和 `sudo journalctl -u yofc-agent-bridge.service -n 40 --no-pager`。一次性服务完成后显示 inactive 属于正常情况。最终以中心心跳的 `kuraAvailable` 和实际读取配置成功为准。

## 读取网关服务日志

在使用 `yofcgw` 或 `kura-agent-pair` 绑定的 Linux 网关上，可另外安装 `kura-management-agent-logs`。该软件包使用原 Agent 用户、客户端证书、远程开关与中心的 18444 端口，建立只读 mTLS 日志流。中心只在相同网关的控制会话有效时允许管理员读取。关闭远程管理、断开 Agent、撤销证书或切换连接后，旧连接无法继续读取。此版本支持本机 CSR 配对方式，不会自动接管旧的 Kura 登记身份。

在已核验协议包并通过 `packaging/build.py source` 生成的独立源码目录中，以 Linux ARM64 为例执行以下命令。目标输出目录应尚未创建。

```bash
cargo build --release --locked --bin yofc-agent-logs
BIN=target/release/yofc-agent-logs
python3 -B packaging/build.py logs-deb --binary "$BIN" \
  --sha256 "$(sha256sum "$BIN" | cut -d' ' -f1)" --architecture arm64 \
  --version '0.1.0~r411.logs2-1' --source-manifest source-manifest.json \
  --destination ../agent-logs-deb
```

在网关上核验实际包摘要，执行 `sudo dpkg -i ./kura-management-agent-logs_0.1.0~r411.logs2-1_arm64.deb`。首次安装后执行 `sudo systemctl enable --now yofc-agent-logs.service`。升级已运行的组件后执行 `sudo systemctl restart yofc-agent-logs.service`。停用时执行 `sudo systemctl disable --now yofc-agent-logs.service`。

- 只读文件进程按需以 `kurad` 用户读取 `/var/log/kura.log`，检查普通文件、所有者、链接数并拒绝符号链接。无须 Kura 正在运行。
- 独立的 journal 读取进程只能接受 Agent 与 Kura 两个预定服务代号。日志接口不接收命令、文件路径、过滤表达式或 unit 名称。
- 在日志框中向下滚动或点击“加载更多”读取更早的记录。每页最多 100 行、128 KiB，每行上限 8 KiB。翻页时按位置回读当前文件或按 systemd 游标回读日志。文件轮转、截断或历史记录被清理后，若原位置失效，请刷新日志。不会自动转到轮转的旧文件。
- 中心只审计操作和结果，不保存服务日志正文。日志按原文显示，截图或转发前请检查敏感信息。

## 方向约束（2026-11-05 用户核定）

- 保留 NetworkManager 作为系统网络后端；Kura 不装 agent 也完整可用，agent 只在其上增加远程与故障管理。
  不再默认迁移 Netplan 或删除 NM；已实现的 Netplan 代码、持久状态与证据保留，不自动切换现网。
- agent 常驻运行；“开启远程管理”只控制到中心的通道，不停掉本机事务恢复。
- 私钥/CSR 由 Kura Java 后端生成；agent 不是 Kura 的启动依赖。
- 合同全文：`../kura-management-console/docs/management-network-nm-decision-20261105.md`。

## 仓库结构（以实际文件为准）

```
Cargo.toml, src/          Rust 可执行文件；workspace 成员 crates/firewall-policy
crates/firewall-policy/   防火墙策略 crate（根域身份见 ROOT-IDENTITY.md）
src/bin/admin/            网关注册、安装与升级、授权、dpkg 生命周期和系统维护
src/bin/support/          日志读取与辅助逻辑
packaging/                开发机打包脚本和测试、systemd 服务与套接字、配置示例
docs/                     契约文档（*-v1.md）、evidence/ 与 package 示例
pom.xml, src/main/java    2026-10-31 之前的 Java/MQTT 迁移基线，仅作历史保留，不是现行实现
```

## 构建与测试

工具链固定在 `rust-toolchain.toml`（1.95.0）。开发期协议 crate 通过 Cargo `path` 依赖指向中心仓的
`crates/management-protocol`。

```bash
cargo build --locked
cargo test --locked
cargo clippy --locked --workspace --all-targets
```

## 打包与安装

`packaging/build.py` 的源材料、Agent 和 NetworkManager 观察包入口如下。

```bash
python3 packaging/build.py source --protocol <protocol.crate> --sha256 <SHA256> --destination <dir>
python3 packaging/build.py deb --binary <agent> --sha256 <SHA256> --architecture arm64|amd64 \
  --version <version> --destination <dir> --source-manifest <manifest> \
  --admin-binary <yofc-agent-admin> --admin-sha256 <SHA256> \
  --bridge-bundle <bundle> --bridge-sha256 <SHA256> --core-loader-sha256 <SHA256> \
  --runtime-profile legacy-root-v1|native-nonroot-v1
python3 packaging/build.py nm-observer-deb --version <native-agent-version> \
  --destination <dir> --source-manifest <manifest>
```

- 原生包可加 `--bridge-reporter <yofc-agent-bridge> --reporter-sha256 <SHA256>` 上报桥接诊断。离线打包使用 [完整参数示例](packaging/README.md#source-and-binary-inputs)。
- 单独安装原生 deb 仅配置账号和载荷。在线安装器还配置证书与配套日志服务。网关注册使用 `yofcgw start`。已有的手动 CSR 和授权流程保留 `kura-agent-setup`、`kura-agent-pair` 入口。网络写入需单独授权。
- 两种运行时 profile（`legacy-root-v1`、`native-nonroot-v1`）、保留/清除语义、防火墙与离线恢复见
  [packaging/README.md](packaging/README.md)。

### NetworkManager 查读与预览

`kura-management-nm-observer` 依赖同版本的 `native-nonroot-v1` Agent。安装后由本机管理员创建 Root 所有、权限为 0600 的 `/etc/kura-management-nm-observer/config.json`，审核 `interfaces` 后显式启动 `kura-management-nm-observer.socket`。

```json
{"schemaVersion":1,"interfaces":["eth0"]}
```

Agent 的本机管理 socket 使用 `network.nm.inspect` 查询实际来源。`network.nm.preview` 使用这一来源的 `sourceDigest` 和类型化提案做只读预览。预览支持持久有线连接，以及已激活、持久配置与运行态 VLAN 属性相符的 VLAN 连接。VLAN 提案可修改 IPv4/IPv6；父口、标签和原 VLAN 属性随配置保留。此配套包提供固定系统 D-Bus 的查读和预览。系统 NetworkManager 继续管理接口和配置。独立移除会停用 socket，保留管理员录入的接口范围。

### Native Agent 接管围栏

正式 `native-nonroot-v1` 现场由本机 Root 通过 `network.nm.writer.handover` 预览并准备原号。确认接管状态为 `PREPARED`，且原 Agent 与 Kura Main 注册仍有效后，用 writer 单元的固定主组 `kura-management` 发布围栏。先读回原号，发布一次后再读回。

```sh
sudo /usr/sbin/runuser --user root --group kura-management -- \
  /usr/bin/yofc-management-agent observe-native-nm-fence "$operation_id"
sudo /usr/sbin/runuser --user root --group kura-management -- \
  /usr/bin/yofc-management-agent publish-native-nm-fence "$operation_id"
sudo /usr/sbin/runuser --user root --group kura-management -- \
  /usr/bin/yofc-management-agent observe-native-nm-fence "$operation_id"
```

`FENCED` 和 `markerPairVerified=true` 表示原计划的两份围栏已核验。此时仍需 Kura 排空、原启动归属和提交租约，才能准入 broker 写入。如发布结果丢失或已更换运行代，保留证据并使用只读命令核对原号。

围栏完成后，Root 可在同一本机 socket 对原 `operationId` 调用 `network.nm.writer.handover` 的 `nativeApply`。命令携带原 `confirmationToken`，实际注册 JVM 排空后才允许派发内核批次。用 `nativeOriginal` 读取原结果。核对 `nativeTransfer.state=APPLIED` 后，以原号和原确认字段调用 `initialize`，再用 `initializationOriginal` 核对策略回执。两项原号读取均不再次派发其副作用。策略 `initialization.state=COMMITTED` 后，接管主状态仍需完成启动归属和租约提交。

已注册的 Kura JVM 在双围栏和策略初始化完成后，可以通过 `network.nm.template.confirmed`、`network.nm.template.chunk` 和 `firewall.kura.view` 从同一个 native writer Root 读取原模板及确认策略。读取绑定原接管计划、密文摘要和当前注册连接。模板和防火墙视图均为只读。

### Native Core 启动交接与 NetworkManager 写入

使用支持 `KURA_NM_STARTUP_ARGS` 的 Core 正式包及与之配对的 Agent、Networking 和同版 observer 包。Core 的 vendor 单元选择固定文件 `/etc/kura-startup/nm-owner.jvm.args`，目录为 Root:Root 0755，文件为 Root:Root 0644、单链接。准备原接管前，该文件提供 Kura home、现场自己的 ordinary profile ID 和 ordinary verification 开关。封存后，Core 启动需要该原文件或按同原号发布的后继。使用 vendor 单元随包提供的入口。

确认 `nativeTransfer.state=APPLIED` 和 `initialization.state=COMMITTED` 后，在本机以主组 `kura-management` 启动 `yofc-management-agent native-nm-startup`，传入原接管 ID 和阶段。与实际 Main 关联的 `seal` 接收一份权限为 0600 的原启动参数清单，其中要固定 vendor 单元、有效 drop-in、JVM 参数文件、启动脚本、配置生成器和两份启动凭据脚本。按原号依次完成 `prepare`、`verify`、`stop`、`publish`、`start`、`complete` 和 `activate`。确认字段经标准输入提交，保留原回执。每次出现输出丢失或未知状态时，使用同原号的 `original` 核对。

`network.nm.writer.review` 返回 `CURRENT_CORE_VERIFIED` 后，同一只已注册的 Core 和原租约可以通过本机 `network.nm.writer.execute` 调用类型化事务。用 `source` 取得当前来源摘要后提交 `prepare`，后续 `apply`、`confirm`、`rollback`、`recover` 或 `archive` 传入对应的原事务 ID。NetworkManager 持有实际检查点并应用持久配置。R116 的实机证据及完整调用见 Console 仓的 `docs/checkpoints/20261201/nm-native-startup-r116/`。

Core 完全停止后，本机 Root 可使用同一安装版的 `native-nm-startup <原接管 ID> stopped-source` 核对当前来源。运行时使用原主组 `kura-management`，从标准输入提交和 `original` 相同的 `confirmationToken` JSON。通过时返回 `STOPPED_SOURCE_VERIFIED` 以及策略修订、来源和运行证明摘要。审查看护原启动回执、两道围栏、实际已停单元、当前内核代和 NetworkManager 状态，接受已经按原回执正式重建的启动代。该命令只读，返回 `kernelEffect=false` 与 `ownerGrant=false`。

本机 Root 使用同一原号和确认令牌调用 `native-nm-startup <原接管 ID> retire`。实际 Core 全停、当前来源通过核验、NM 子事务已归档、NetworkManager 检查点清零且导入策略历史已结算后，命令发布一次保留原记录的退役回执。退役阻止本机 writer 和已接管 Core 再次启动。NetworkManager 持续运行，冷启仍按原确认回执恢复防火墙保护。遇到输出丢失时，使用 `retirement-original` 沿原号读取退役回执。

首次确认自动 NAT 后，停机来源可能仍绑定创建该表之前的内核代。Core 完全停止且 NM 事务已归档时，使用同一原接管号和令牌调用 `native-nm-startup <原接管 ID> stopped-nat-review <原 NM 事务 ID>`。该命令验证原租约、归档回执、紧邻的内核代际、表外完整来源和 NAT 的原始规则。将完整审查返回值作为标准输入 JSON 的 `stoppedNatReview`，连同原 `confirmationToken` 交给同参数的 `stopped-nat-apply`，可登记这次物理来源观察。它保持逻辑防火墙修订，并返回 `OBSERVED`。后续可用原 `stopped-source` 核定。如果登记响应丢失，以同一份输入调用 `stopped-nat-original` 查询同号结果。观察只登记元数据，明确返回 `kernelEffect=false` 和 `dispatchEnabled=false`。

退役后可用同一原号和令牌执行 `native-nm-startup <原接管 ID> retired-inverse-review`。该命令在共享锁内核对原退役回执、当前已停 Core、NetworkManager 和防火墙来源，并按当前规则句柄编码逆向批次。返回值包含启动代、内核代际、命令数、批次及线格式 SHA-256。审查期间内核规则保持原状。

Core 正式发布同一 NM 事务的交还快照后，本机 Root 使用原确认令牌调用 `native-nm-startup <原接管 ID> handback-release-review <原 NM 事务 ID> <原 Core 恢复 ID>`。它重读实际退役和逆向来源、Core 发布的 intent/ready/receipt、最新快照及原目录清单，并列出五处安装文件的保留槽位和普通 JVM 参数的原件。调用同参数的 `handback-release-prepare` 并追加准确的 `reviewSha256`，可将经审批的计划记录为 `NM_HANDBACK_RELEASE_PREPARED`。用 `handback-release-original` 加同一组原号核对该计划。准备阶段返回 `kernelEffect=false`、`ownerGrant=false`，具体写入权交还仍由后续操作完成。

使用同一安装版、原接管 ID、主组和标准输入确认令牌，按以下阶段执行已审查的退役逆向。

| 阶段参数 | 结果与核对 |
| --- | --- |
| `retired-inverse-prepare <reviewSha256>` | 填入本次审查返回的整份报告摘要。准备阶段核对写入 Root、物理启动代、当前网络配置和内核代际，返回 `RETIRED_INVERSE_PREPARED`。 |
| `retired-inverse-apply <reviewSha256>` | 在原排他锁内核对同一份准备记录，持久记录派发意图，再向内核提交受代际约束的批次。回执 `RETIRED_INVERSE_APPLIED` 包含实际代际、恢复的规则数、保留的规则数和内核摘要。 |
| `retired-inverse-original` | 沿原号只读查询首次执行的结果。返回 `OUTCOME_UNKNOWN` 时保留原件。在原启动代可用原摘要重复调用 apply，已派发的批次只能通过实际回读核定。 |
| `retired-handback-source <已归档的 NM 事务号>` | 交还快照前核对原接管号的首次及本启动代逆向完成回执、已停机的 Core、当前防火墙和 NM 持久及已应用的编辑字段。按原令牌从标准输入授权。成功返回来源摘要和 `ownerGrant=false`。 |

若派发记录已落盘，进程中断后仍读到审查时的内核代际，`retired-inverse-original` 返回 `OUTCOME_UNKNOWN`。此时沿原号调用 apply 只核对实际回读，代际仍缺少一次提交时退出 1。保留该 Root、原接管号、派发文件和围栏。下次启动恢复最后确认的防火墙与 NAT，旧代未决记录可继续查询。

原逆向完成后，下次启动先发布 Networking 共享基线并恢复已确认策略，再按本次启动的实际句柄恢复原规则，独立自动 NAT 继续生效。历史原号查询仍返回首次执行回执。退役围栏继续生效，后续所有权交接需另行完成。


## 契约文档（`docs/`）

启动与交接：`controlled-startup-v1`、`guarded-normal-startup-v1`、`ordinary-boot-adoption-v1`、
`ordinary-boot-remote-v1`、`ordinary-boot-task-outcome-v1`、`ordinary-profile-handoff-v1`、
`ordinary-handoff-cancellation-v1`、`ordinary-handoff-task-outcome-v1`、`system-control-v1`。

身份、传输与 source 维护：`native-agent-identity-v2-candidate`、`native-transport-endpoint-v1`、
`native-kura-remote-switch-v1`、`native-retained-business-source-v1`、`native-source-maintenance-v1`、
`enrollment-stage-reader-v1`。

配置/快照：`cm-compensation-v1`、`snapshot-set-compensation-v1`、`core-owned-snapshot-validation`。

恢复：`recovery-completion-v1`、`recovery-health-v1`。

网络：`netplan-capability-scope-v1`（历史原型方向）、`nm-joint-writer-v1`。

验收记录与任务台账在父工作空间知识库（`.obsidian-knowledge/`），本仓库不重复维护。
