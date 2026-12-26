# Agent 的 Rust 维护程序

适用范围为本仓库生成的原生 Agent、兼容 Root Agent、日志包、独立桥接包和 NM 观察包。开发机仍用 Python 生成源材料和 deb，并运行构建测试。网关上的这五种包没有 Python 运行依赖。Core 和 Networking 有各自的安装依赖和独立固定的发行版本，安装这些包时系统仍可能安装 Python。

## 按网关状态选择操作

远程安装、升级或重装 14 个白名单模块时，网关要求发行方对完整 deb 提供独立签名。升级中心后先升级 Agent，再从可信发行机为已核准的包生成 `.deb.sig`。发行私钥留在发行机。网关沿用 `/etc/yofc-gateway/agent-update.pem` 的固定公钥，缺失或权限不符就拒绝。校验顺序为暂存路径、私有副本的字节数和 SHA-256、发行签名、deb 头和目标版本、dpkg 预演、实际安装。无需为模块清单和卸载提供签名。普通的本机 `dpkg` 安装仍依赖管理员对来源的核对。

| 当前状态 | 操作 | 完成标志 |
|---|---|---|
| 未安装 | 在网关验证中心 HTTPS 证书，下载 `/installer.sh` 安装。到中心创建授权密钥，执行 `sudo yofcgw start --auth-key-stdin` 并输入密钥 | `sudo yofcgw status` 返回 UUID 和已连接状态，看板 IP 与网关一致 |
| 已注册的原生旧版 | 先更新中心并发布签名的 Rust 版 Agent 和配套日志包。在维护时间内执行下方首次升级命令 | 登记 UUID、原初始化 ID 和配对证书不变，服务按原状态恢复 |
| 已安装 Rust 更新程序 | 检查可升级的完整版本和发行来源。在管理中心发起一次升级，等待终态 | 新心跳报告目标版本，升级记录为 `SUCCEEDED` |
| 只有旧独立桥接包需要更新 | 对仍使用独立桥接的原生网关使用 `bridge-deb`。它带有自己的 Rust 管理程序和观察程序 | 桥接路径和定时器处于原定启用状态，已配对才运行观察程序 |
| 已安装集成桥接的 Agent | 直接升级主包。它与独立桥接包互斥 | 安装器在替换前保存 path、timer、observer 的启用和活动状态，替换后逐一核对 |
| 兼容 Root 版 | 继续用 `legacy-root-v1` 的安装与维护流程。保持现有身份、网络权限及原操作记录 | 核验配置后按原意执行 `sudo kura-agent-setup activate` |
| 未决任务、来源发生变化或存在中断记录 | 保留原目录、请求号、原包和日志，按对应维护操作查询 | 查清原有状态前不要重发命令、删除记录或重新初始化 |

旧原生版本的更新器可能要求目标包提供 Python 文件。第一次迁移用新版中心的安装器，由它核对指定版本、架构、包摘要和配置的发行签名，从目标包中启动 Rust 控制器。旧包自己的 dpkg 卸载钩子可能在过渡期执行，等维护完成后再处理旧依赖。不要卸载其他软件仍使用的系统解释器。

```sh
CENTER=https://center.example.org:18443
curl -qfsS --proto '=https' "$CENTER/installer.sh" | sudo sh -s -- upgrade
sudo yofcgw status
dpkg-query -W kura-management-agent kura-management-agent-logs
sudo dpkg --audit
systemctl is-enabled yofc-agent-bridge.path yofc-agent-bridge.timer yofc-agent-bridge-observer.service
```

若使用私有 CA，给 `curl` 增加 `--cacert /path/to/approved-ca.pem`。首段 HTTPS 下载也要验证服务端身份。首次授权可能需要短暂停止 Kura 和 Agent。此前停用的服务可以继续停用。主服务恢复后等待下一次心跳，Kura 尚未安装时看板允许只显示 Agent 在线。

`sudo yofcgw logout` 在本地撤销管理。换中心时使用新中心颁发的密钥再次执行 `start --auth-key-stdin`。原中心若暂时不可达，会保留待通知记录。切换控制中心时，网关保留本机信任的发行签名公钥。新中心若用另一把密钥签发 Agent，升级会以 `VERIFICATION` 失败。请在新中心配置同一受信任的发行来源，或另行核定密钥轮换。不要通过删除公钥绕过检查。

## 排障和维护边界

通过中心升级或重装已安装的 `kura-core` 时，旧包会在解包前停止 Kura。Agent 在调用 dpkg 之前记录正在运行的受管服务。安装成功、回读版本匹配、维护结束且服务的自启策略未变时，Agent 恢复原本运行的 Kura。原来已停止或被屏蔽的实例不会被启动，手动启动但未启用自启的实例仍维持该策略。直接在网关运行 dpkg 不经过此流程。任务结果里的 `serviceActive=false` 表示包已装好，但服务未确认启动。先检查服务和维护回执，避免重复下发安装。

`sudo yofcgw --help`、`sudo kura-agent-pair --help` 和 `sudo kura-agent-setup --help` 分别列出注册、手工配对和当前安装模式支持的操作。在命令后加 `--help` 可检查参数，例如 `sudo kura-agent-setup prepare-source-update --help`。帮助请求不获取维护锁、不读取密钥、不启动服务。

- 使用 `sudo kura-agent-setup initialization-id` 查询原生 Agent 的初始化 ID。它与中心分配的网关 ID、每次升级的请求 ID 各自独立。
- 查看服务日志可执行 `sudo journalctl -u kura-management-agent-v2.service -u yofc-agent-bridge.service -n 60 --no-pager`。已绑定的网关可用 `sudo /usr/lib/kura-management-agent/yofc-agent-admin auto-bridge --check` 只检查桥接。不要在排障时直接调用 dpkg 维护钩子。
- 包升级、桥接授权、CSR 和网络授权分别判定。收到 `UNKNOWN` 时，用原请求查原网关。没有原始回执就保留未决状态。改绑中心无法替代原网关的维护凭据。
- 删除主包前先核对保留或清除策略。保留数据的移除、重装以及兼容 Root 版身份导入见 [打包与生命周期](../packaging/README.md)。不要用 `purge` 代替升级。
- 应用日志按 `kurad` 权限读取当前文件，系统日志只支持既定服务。Kura 停止后仍可读取原有日志。日志可能含业务数据，避免无意转发。

### 旧版更新器在替换较大的 prerm 前中断

旧版控制器可能在写好维护意图、停止服务并设置临时屏蔽后报告 `unsafe or oversized file`。先用原请求和初始化 ID 查询 `source-update-status`，保留原包、签名、工作目录和全部回执。如果结果为 `UNKNOWN`，不要重复发起更新，也不要手工移除屏蔽或删除回执。

仅针对已查明旧钩子大于新钩子、尚未调用 dpkg 的普通原生代码更新，可从本地可信发行方取得已经核验的新版 Rust 管理工具。下面的变量分别指向已核验工具、原初始化 ID、原请求 ID、原始 Agent deb 和原记录的 SHA-256。先在网关使用已固定的发行公钥独立核验所留存的 deb 和签名。

```sh
sudo "$admin" native resume-source-hook --initialization-id "$initial" --request-id "$request" \
    --package "$original_deb" --sha256 "$original_sha256"
```

该命令只在原安装、运行时屏蔽、旧包、两个钩子、意图、网关状态和签名核验过的包摘要都匹配时补齐钩子。它不运行 dpkg。仅在 `hookReady=true`、`dispatched=false` 且人工确认原包尚未交给 dpkg 的情况下，继续原安装的 dpkg 步骤。随后核验原请求 `APPLIED`、`kura-agent-setup check` 及原服务状态。遇到记录缺失、已经开始安装、涉及材料或联合更新等情况须保留原现场单独处理。

## 代码入口

主程序 `yofc-management-agent` 在原生模式以专用账号运行。需要本机管理员或 systemd 授权的命令交给短时运行的 `yofc-agent-admin`。没有新增 setuid 程序或远程 shell。安装后的三个命令名保留为固定 `exec` 包装。主包的四个维护钩子都是带受限元数据的 Rust ELF，移除载荷后的 `postrm` 可独立工作。

| 旧功能 | Rust 入口 |
|---|---|
| 密钥注册、换中心与本地注销 | `src/bin/admin/gateway.rs`、`pair.rs`、`tls.rs` |
| 本地桥接与维护后恢复 | `src/bin/admin/native/bridge.rs` |
| 日志、游标和页大小限制 | `src/bin/yofc-agent-logs.rs`、`src/bin/support/log_reader.rs` |
| deb 安装、重装、卸载与 Agent 签名升级 | `src/bin/admin/packages.rs` |
| 本机证书暂存、只读文件描述符与中继 | `src/bin/admin/rights.rs`、`grant.rs` 和 `src/enrollment/reader/wire.rs` |
| 原生配置、包来源及生命周期 | `src/bin/admin/native/cli.rs`、`source.rs`、`hook.rs`、`lifecycle.rs` |
| 兼容 Root 配置、身份、维护及原始回执 | `src/bin/admin/native/legacy/` |
| NetworkManager 配套维护和隔离读取 | `src/bin/admin/nm.rs` |
| 防火墙策略库维护检查 | `crates/firewall-policy/src/bin/kura-firewall-publish/maintenance.rs` |

旧脚本的路径和摘要仍用于核验旧安装记录。控制器把它们作为历史数据读取。新脚本接入点应调用上述固定命令，不能导入或运行旧文件。

## 回归检查

在开发机执行 `python3 -B -m unittest discover -s packaging`。Linux 运行 `cargo test --locked --workspace`。在测试结束前，避免在同一 target 中重建测试可执行文件，部分测试需要启动当前二进制的子进程。

按 [构建参数](../packaging/README.md#source-and-binary-inputs) 生成独立源码目录以及五个版本一致的 deb。将四个受核验的原始 ELF 放在 `$RELEASE/bin/`，将各个构建命令输出目录分别设为 `$RELEASE/native-nonroot-v1`、`$RELEASE/legacy-root-v1`、`$RELEASE/bridge`、`$RELEASE/logs`、`$RELEASE/nm`。每个目录均保留 `package.json` 和对应 deb。下列测试只读压缩包，不安装任何软件。

```sh
YOFC_AGENT_TEST_RELEASE="$RELEASE" cargo test --locked --bin yofc-agent-admin \
  built_debs_have_only_reviewed_executables -- --ignored
```

核对取消恢复的跨进程回执时，在专用 Linux 测试机上以相同的 root 身份执行以下命令。使用一个尚不存在的绝对路径，保留原始夹具供复查。

```sh
export YOFC_ORDINARY_CANCEL_GUARD_FIXTURE="/root/recovery-test-$(cat /proc/sys/kernel/random/uuid)"
cargo test --locked --bin yofc-management-agent \
  ordinary_cancel_original_command_resolves_once_and_survives_later_prepare_history
cargo test --locked --bin yofc-agent-admin original_recovery_producer -- --ignored
```

跨用户文件描述符测试要写入固定系统路径，仅在空白、可销毁的 Linux 容器里运行。先在同一编译配置下构建 `cargo build --locked --bin yofc-agent-admin`。两项测试都需要 root、`setpriv` 和独立的 /run、/etc、/usr、/var 目录。不要挂载宿主机的这些目录。分别在独立容器运行以下命令。

- `cargo test --locked --bin yofc-management-agent cross_uid_native_store_uses_readonly_publisher -- --ignored` 需要测试容器的能力边界包含 `NET_ADMIN`，以验证经过权限收缩的旧版调用方。该测试不需要外网。
- `KURA_NATIVE_PROFILE_DISPOSABLE=1 cargo test --locked --bin yofc-management-agent dedicated_native_store_receives_the_root_relay -- --ignored` 验证专用账号通过本地中继获取只读描述符。该测试不要求增加 `NET_ADMIN`。

原 Python 测试的大量用例通过替换模块内部函数工作。旧版测试可从迁移前的 Git 历史独立复核。新版 Rust 单元测试、实际 deb 检查和上机操作的覆盖范围应分别记录，不按测试数量换算通过率。

### 已授权本机桥接的 Java 包更新

当原机已授权本机 Kura、未启用材料中继、仅 Java 桥接及 Agent 包变化且 Core 加载器不变时，在维护窗口停下 Kura 与 Agent。使用核验过的新包内的控制器执行以下准备命令。已有在线配对时带上 `--paired-agent`，没有在线配对时省略该参数。只更新 Agent 代码仍用原先的 `prepare-local-kura-source-update`。

```sh
"$ctl" native prepare-local-kura-java-bridge-update --paired-agent \
  --initialization-id "$init" --request-id "$id" --package "$deb" --sha256 "$digest"
```

保存原初始化编号、维护请求编号、原包及摘要。准备完成仅表示允许按原流程安装指定包。dpkg 完成后用同一编号查询 `native source-update-status`，核对 APPLIED、`kura-agent-setup check` 和原授权，再启动服务。若发布被中断，先查原编号及包管理器状态。仅在已解包且准入记录与原包一致时，使用同一编号走 `native complete-source-update` 复核并完成发布，然后完成待配置的包。禁止删除待处理记录或换编号重发。

此路径固定原 Core 加载器、单元、用户和授权。包安装后新 Java 元数据会先于新身份出现，只有验证原维护凭据、新桥接文件和前后授权后才发布。在线安装器、自动升级和未绑定路径不会隐式批准这类联合变更。
