# Xiaomi star 内核加固说明（存档）

> 来源：`build-kernel-sukisu-nova-slim.yml` 顶部逐版注释（926 行）+ 该 workflow 原始 release notes 全文。
> 该 workflow 已合并进 `build-star-kernel-selectable.yml`（job `sukisu-slim63`，`variant=sukisu`），
> 本文件用于保留逐版归因、取证数据与复测协议；删掉旧 workflow 后这些内容不丢。

## 一、逐版变更与归因（原注释）

### slim63 (2026-12-09)：DuckDetector 对称 neuter-and-defer（scan+write-back 等量化）
  62 复测实证链：
    ✓ ignored-tail anomaly 维持消失（hidden tail 全部 errno=0）。
    ✓ context NULL-tail、KSU 上下文拒绝、app_zygote AVC、zygote mount 维持通过。
    ✗ A>B 13043/13500（selinuxfs context，median +468ns）、13089/13500
      （setprocattr，median +417ns）。根因：neuter 让命中/未命中共用原生
      路径，但 neuter 扫描 + 写回 memcpy 仍在 if (dirty && !priv) 内——
      只有命中付这笔成本，形成新的可计时不对称。
  本版机制（封口语义/白名单/擦除/判定结果全部不变）：
    - 对称化：neuter 扫描（7 pattern 全 strstr 评估）与写回 memcpy 对
      每个载荷无条件执行；do_rewrite 参数仅门控字节替换（u:r:ksu:s0 →
      u:r:Xsu:s0）。命中与未命中付出完全等量的 scan + write-back 成本。
    - 白名单域（priv=true）不受影响：do_rewrite=false，payload 原样写回。
    - 剩余不对称仅：命中时几次字节替换 + 重扫（ns 级）与 A/B 载荷长度差
      （检测器自选，stock 同样存在）。
  ── slim62 说明（历史）：neuter-and-defer 首版 ──
    62 机制：命中不再提前返回，注入类型原位改写为等长未知类型，由原生
    路径统一应答 -EINVAL（61.9 的问题是封口早退跳过原生解析，A<B）。

  61.9 复测实证链（DuckDetector 轮次截图）：
    ✓ ignored-tail anomaly 消失：两个 hidden tail 全部 errno=0
      （检测器自述 "Both hidden tails succeeded; absence does not
      exclude SELinux Hide"——61.9 parser-fields 扫描生效）。
    ✓ context NULL-tail、KSU 专用上下文拒绝、app_zygote AVC 计数、
      zygote mount 权限对比全部通过。
    ✗ A/B 时序方向反转：A<B 13427/13500（selinuxfs context，median
      -1458ns）、13454/13500（setprocattr，median -1355ns）。根因：
      61.9 命中路径从封口**提前返回 -EINVAL**，跳过了未命中路径要付
      的原生 context 解析（~1.4µs）——「封口早退 vs 原生解析失败」
      仍是两条可计时区分的路径。判据按方向计数（3× 反向+平局），
      任何一致性偏差都会触发 Danger。
  本版机制（封口语义/白名单/su-deny/ss-self/dsp-fallback 擦除全部不变，
  判定结果逐字节不变）：
    - neuter-and-defer：命中不再提前返回。把载荷中的注入类型名原位
      改写成等长未知类型（类型首字符 → 'X'：:ksu:→:Xsu:、:lsposed→
      :Xsposed 等），写回内核缓冲区后放行原生路径——命中与未命中在
      同一代码路径里由原生 context_to_sid 以 -EINVAL 应答（与 stock
      对不存在类型的应答逐字节一致），不再存在可计时的独立早退路径。
    - 改写永不产生合法类型（X 前缀类型在任何策略中都不存在）、长度
      不变（拷贝/解析成本一致）。
    - ignored-tail parser-fields 扫描扩展到全部 sscanf 型节点
      （access/user/create/relabel/member 只取前两个 token；context
      节点单 context 无尾部概念，全文扫描；validatetrans 维持 61.9）。
    - validatetrans 仍是唯一早退封口（__user 缓冲无法写回；当前未被
      时序探针覆盖，若下轮被探测再做后置改判）。
  预期：A/B 时序方向占比回落到噪声水平（过 3× 方向判据）；其余项保持。
  ── 61.9 说明（历史）：ignored-tail + SID 缓存 + 等长路径 ──
  实证链（61.6 DIAG 首轮命中）：pm clear + 冷启动后首次出现
    slim60dbg: diag:open caller=u:r:zygote:s0 node=/context fmode=18003
  → 检测器确实碰 selinuxfs（缓存/旁路两假设均排除），调用方域为
  zygote（release 二进制与泄露源码 app_zygote 不一致），节点 = 三级
  回退链第一级，fmode 形态符合 O_PATH 探针式打开。
  本版修复 = 封口语义与 61.6 逐字节不变，仅白名单补域：
    hwservicemanager / hsservicemanager —— HAL 服务管理器代客查询时
    payload 携带真实 binder 客户端上下文（可能含 :ksu:）→ 封口
    -EINVAL 误伤，与 slim60.1 servicemanager 案例同型（61.4 dmesg
    已见其 BLOCK）。三处同步：selinuxfs su_chain_caller /
    hooks procattr allow / hooks diag dpriv（诊断日志保留原样）。
  ── 以下为 61.6 诊断版原始说明（历史）──
  实证链：61.5 下三轮独立 dmesg 抓取（含 force-stop 冷启动复测），
  slim60dbg 封口命中 = 0（node=context / node=access / node=procattr /
  policy:read 全零，仅后台 servicemanager 代查噪音）；取证 JSON：
  probeId=system.selinux.lsposed_policy、evidence 空、L1 92ms。
  源码级推演（checker_sepolicy.cpp 三条判定路径逐一核对 dryrun615 实现）：
    1) context 节点探 u:object_r:lsposed_file:s0 → ":lsposed" 封口
       → -EINVAL → 「类型不存在」；
    2) execute 回退规则 system_server→apk_data_file:file:execute
       → 0x4000 清位 → deny；
    3) policy 扫描 → 非白名单域 EACCES → Error → 检测器跳过。
  三条路全部封死，泄露源码语义下不可能产生 LSPosed BREACH——但实机仍报。
  矛盾解释二选一：
    A) App 侧持久化缓存判定（force-stop 杀不死；pm clear 待复测）；
    B) release 二进制判定走完全不经过 selinuxfs 的旁路通道（与泄露源码
       不一致；blob 静态逆向受阻）。
  本版 = 61.5 全量封口语义逐字节不变 + 打开级全量诊断：
  hooks.c selinux_file_open 顶部加 DIAG 块——凡非白名单域（su/ksu/
  servicemanager/init 之外）对 selinuxfs 的任何 open（read/write/mmap、
  任意节点）一律 pr_warn（slim60dbg: diag:open caller=<域> node=<路径>
  fmode=<打开方式>）。pr_warn 直打环形缓冲，不受 audit 限流影响
  （audit_lost=8.8 万+ 只丢 AVC，slim60dbg 不走审计通道）。
  封口判定/返回值零变化（纯旁路日志）。
  复测判读：pm clear 检测器 → dmesg -c → 冷启动完整跑一轮 → 抓 dmesg。
    - 出现 diag:open caller=app_zygote/untrusted_app... → 它确实碰
      selinuxfs，按节点清单定下一版封口；
    - 仍然零 diag → 实锤旁路通道（用户态文件/进程痕迹），finding ID 与
      泄露源码语义不同，转向对应隐藏面。
  【CI 限制备忘】大块 run 脚本不放模板插值（21000 UTF-8 字节上限）。
  命名五处同步 = slim63；C 符号前缀仍为 slim60_*（混淆正则覆盖）。
### slim61.3 (2026-12-08)：slim61.2 实机复测仅剩 1 条异常，收敛到最后一条 SELinux verdict 一致性
  slim61.2 实机读数（好消息）：异常检测项 (1)。status 恒 {sequence=0,
  policyload=0}；u:r:lsposed_file:s0 / u:object_r:lsposed_file:s0、
  untrusted_app --> lsposed_file read、status.sequence/policyload 全部消失
  → ":lsposed" 前缀封口修复、status 双冻结、policy serve 均确认生效。
  残留唯一一条：「检测 SELinux Policy 时发现可疑问题」，说明
    dsp_bypass / system_server/self scrubbed verdict
  dsp_bypass 身份（联网取证）：不是 SELinux type，而是「对抗 DirtySepolicy /
  checkSELinuxAccess 探测」的绕过项家族名（Ccccccccvvm/dsp_bypass、
  oMasko/Dirty_Selinux_Bypass）。春秋该检测项的本质 = 把从
  /sys/fs/selinux/policy 解析出的预期 verdict 与 access 节点实际应答
  逐位交叉验证，不一致即判 "scrubbed verdict"。
  根因 A（verdict 被整体清零，本条残留的直接原因）：slim61/61.2 对每一条
  system_server --> system_server 查询把 avd.allowed/auditallow 整体置 0，
  但 serve 的干净 stock policy 里本就含多条 self-allow 规则 → 交叉验证
  逐位不一致 → "system_server/self scrubbed verdict"。修复：只清 Zygisk
  注入的那一个 execmem 位（PROCESS__EXECMEM），其余位保持 live（= stock），
  应答与干净 policy 逐位一致。注意：不加 tclass == SECCLASS_PROCESS 判断——
  security_compute_av_user 不做 unmap_class，此处 tclass 是 policy value，
  而 SECCLASS_PROCESS 是 kernel value（services.c 明确注释 "kernel value"），
  两者未必相等；只清一位对其它 class 无实质影响。
  根因 B（vendor stock 可能读不到，dsp_bypass 类关键词仍被解析的可能来源）：
  serve 里 filp_open 用检测器 app 域凭证，通常无
  /vendor/etc/selinux/precompiled_sepolicy 读权限 → 权威 stock 读取失败、
  回退到可能被 early patch 污染的首次-load 快照。修复：仅在 filp_open
  前后用 prepare_kernel_cred(NULL) + override_creds/revert_creds 提权，
  并新增无条件诊断日志 "slim60dbg: policy:read src=vendor|snap|none
  len=..."，下一轮一次 dmesg 即可定论 serve 到底发了哪份 policy。
  复测预期：异常检测项归零；若仍残留，抓 dmesg | grep slim60dbg 看
  policy:read src= 与 node=policy:read 的 caller= 判定。另请检查是否装了
  dsp_bypass / Dirty_Selinux_Bypass 一类用户态 SELinux 绕过模块——它们会
  自己注入 sepolicy 并干扰内核封口，建议禁用。
  【CI 限制备忘】大块 run 脚本不放模板插值（21000 UTF-8 字节上限）。
  命名五处同步 = slim61.3；C 符号前缀仍为 slim60_*（混淆正则
  slim(25-60)_ 已覆盖）。
### slim61.2 (2026-12-08)：slim61.1 实机复测残留 2 条春秋异常归因与修复
  slim61.1 实机读数（好消息）：异常从 2 条保持 2 条，但第①条内的 status
  读数已从 slim61 的 {sequence=2, policyload=0} 变为 {sequence=0,
  policyload=0}——slim61.1 的 setenforce seqlock 冻结与 policyload 冻结
  双双生效，status 面已完全回到 stock 形态，不再贡献检出。
  残留 2 条同源，均指向 lsposed：
    ①「设备取得ROOT权限/异常模块」上下文关键词
      u:r:lsposed_file:s0 / u:object_r:lsposed_file:s0
    ②「检测 SELinux Policy 时发现问题」规则关键词
      untrusted_app --> lsposed_file read, dsp_bypass system_server/self
      scrubbed verdict
  根因 A（封口名单硬 bug）：pats 数组写的是 ":lsposed:"（lsposed 后紧跟
  冒号），而 LSPosed 注入的类型是 lsposed_file，实际 payload 形如
  u:object_r:lsposed_file:s0 —— 其中子串是 ":lsposed_file:"，strstr(pats,
  ":lsposed:") 永远为 NULL。于是六个 oracle 节点（access/context/user/
  create/relabel/member）+ validatetrans 对 lsposed 系探测完全不设防，
  check_context/access 查询返回成功即泄漏"类型存在"→ 关键词①与规则②的
  lsposed_file 部分全部由此穿透。修复：模式改为 ":lsposed"（去尾冒号），
  前缀匹配覆盖 lsposed / lsposed_file / lsposed_exec / lsposed_data_file
  全族；stock policy 无任何 lsposed 前缀类型，封口返回 -EINVAL = stock
  等价，LSPosed 守护进程（ksu 域白名单）照常放行。
  根因 B（快照可能被 early patch 污染）：slim61.1 的 policy 快照取自
  "首次 sel_write_load"；若 KSU/LSPosed 在 init 加载前/加载时已 patch
  sepolicy（first-stage ramdisk patch），该快照本身即含 lsposed/execmem
  规则，serve 给检测器后交叉验证仍不一致 → "scrubbed verdict" 残留。
  修复：serve 阶段优先读取 /vendor/etc/selinux/precompiled_sepolicy
  （vendor 分区预编译策略，模块从不改写，权威 stock 源，一次缓存），
  失败回退首次-load 快照，再失败 fail-open 发 live；非白名单读者（域
  门控）拿 stock，白名单（su/ksu/servicemanager/init）照旧 live。
  复测预期：①②两条的 lsposed 关键词与 scrubbed verdict 全部消除；
  status 面维持 {0,0}；「隐藏应用列表生效(2)」仍属配置层固有暴露。
  【CI 限制备忘】大块 run 脚本不放模板插值（21000 UTF-8 字节上限）。
  命名五处同步 = slim61.2；C 符号前缀仍为 slim60_*（混淆正则
  slim(25-60)_ 已覆盖）。
### slim61.1 (2026-12-08)：slim61 实机复测残留的 2 条春秋异常归因与修复
  slim61 实机春秋读数：异常从 3 条降为 2 条，且 status 页读数为
  {sequence=2, enforcing=1, policyload=0, deny_unknown=1}——
  policyload=0 证明 slim61 的 policyload 冻结已生效；sequence=2 的
  仅存来源 = update_setenforce（status.c 仅剩的两处活 sequence++，
  开机期一次 setenforce 调用自增两次）。lsposed 关键词与
  "scrubbed verdict" 检出同源：/sys/fs/selinux/policy 可读，检测器
  解析 live policy（含 lsposed_file 类型/规则 + execmem self 规则）
  并交叉验证 access 节点应答——parsed=allowed / node=denied 的不一致
  即 "scrubbed verdict"，parsed 出现 lsposed 字样即关键词检出。
  slim61.1 对策（全部 stock 等价语义）：
    A) status.c：update_setenforce 的 seqlock 自增一并冻结（enforcing
       字段保持实时写入）→ 页恒 {0,0}（stock 定理形态，此前历代
       通过春秋的形状）。
    B) selinuxfs.c：sel_write_load 捕获首次加载（init 开机基础策略，
       早于一切模块 reload）快照；sel_open_policy 对白名单
       （su/ksu/servicemanager/init）之外的读者发快照——解析出的
       policy 回到 stock 形态（无 lsposed 类型、无 execmem self 规则），
       节点应答与解析结果一致化，两类检出同源消除。分配失败
       fail-open（发 live），绝不破坏合法读者；白名单读者照旧拿 live。
    C) 每笔 policy 读的调用方域照常记入 slim60dbg 取证日志（node=
       policy:read），刷入后 dmesg 可见春秋读取 policy 的域与判定。
  复测预期：异常 ①（关键词 + sequence=2）与 ②（三关键词）全部消除；
  剩余「隐藏应用列表生效(2)」仍属配置层（非内核可修）。
  【CI 限制备忘】大块 run 脚本不放模板插值（21000 UTF-8 字节上限）。
  命名五处同步 = slim61.1；C 符号前缀仍为 slim60_*（混淆正则
  slim(25-60)_ 已覆盖）。

### slim61 (2026-12-08)：LSPosed 存在痕迹的内核级隐藏（春秋 4.6.5 三异常的内核可处理面）
  slim60.3 实机春秋读数：异常关键词全部指向 LSPosed（无一条 :ksu:/:su:——
  root 封口本身成立），三条异常 =
    1) SELinux 上下文关键词 u:r:lsposed_file:s0 / u:object_r:lsposed_file:s0
       + status 页 {sequence=4, policyload=1}
    2) 规则关键词 status.sequence/policyload、system_server execmem、
       untrusted_app -> lsposed_file read
    3) 隐藏应用列表生效(2)——配置层（应用隐藏本身被检测器察觉），非内核可修。
  内核对策（全部 stock 等价语义）：
    A) slim60_has_ksu_type 名单 + ":lsposed"——lsposed_file 类型只存在于
       LSPosed 补丁后的 policy，stock 对任何提及它的查询返回 -EINVAL
       （checkcontext/access/validatetrans 探测）→ 拦截 = stock 等价，
       覆盖异常 1 与异常 2 的 lsposed 规则探测；LSPosed 守护进程在
       u:r:ksu:s0 域（白名单内）不受影响。
    B) access 节点 system_server self 查询 deny：Zygisk/LSPosed 补丁加
       "allow system_server system_server:process execmem"（注入需要），
       stock 无此 self 规则，春秋恰好探测这条 → 对非特权调用方的
       system_server→system_server 查询强制 allowed=0（与 su-deny 同构，
       白名单域保持真实决策）。
    C) status.c：slim5 的 seqno==0 早退扩展为压制一切 policy reload——
       LSPosed 开机 reload（seqno=1）把页顶出 stock 形态（实机
       sequence=4 policyload=1）。stock 定理：页在首次加载后才惰性分配
       且 stock 永不 reload → 恒 {0,0}。冻结 sequence 同时冻结
       libselinux avc 缓存失效事件（LSPosed/KSU 策略加载均在应用进程
       启动前完成 → 无实际陈旧缓存影响）；setenforce 走独立
       update_setenforce 路径，enforcing 字段照常更新。
  复测预期：异常 1、2 消除（lsposed 关键词探测 -EINVAL = 类型不存在、
  execmem self 探测 allowed=0 = 规则不存在、status 页恒 {0,0}）；异常 3
  与内核无关（应用隐藏配置的固有暴露，另行处理）。
  【CI 限制备忘】大块 run 脚本不放模板插值（21000 UTF-8 字节上限，
  slim60.1 实测）；Integrate 块 18817 字节待抽干。
  命名五处同步 = slim61；C 符号前缀仍为 slim60_*（混淆正则 slim(25-60)_
  已覆盖）。

### slim60.3 (2026-12-08)：slim60.2 取证实锤修复——init 代客户端属性检查误杀 → LSPosed 守护进程开机崩溃
  slim60.2 取证日志（/data/adb/lspd/log/kmsg.log，BLOCK 全集恰 2 条，均在守护进程崩溃瞬间）：
    slim60dbg: node=access caller=u:r:init:s0 verdict=BLOCK
               payload=u:r:ksu:s0 u:object_r:ctl_start_prop:s0 100 1
    slim60dbg: node=access caller=u:r:init:s0 verdict=BLOCK
               payload=u:r:ksu:s0 u:object_r:ctl_default_prop:s0 100 1
  完整闭环：LSPosed 守护进程（KernelSU 环境 → u:r:ksu:s0 域）开机执行
  SystemService.start("artd") → SystemProperties.set("ctl.start", ...) →
  init（property_service 服务方）代客户端执行 libselinux access 检查
  （payload 的 scon = property socket 真实对端上下文，tclass 100 =
  property_service）→ 查询串含 ":ksu:" 命中封口名单 → 调用方 init 不在
  白名单 → -EINVAL → set 失败 → RuntimeException → 守护进程 System.exit(1)
  → lspbridge Connection refused → 秘密代码/通知均无法唤起管理器。
  与 slim60.1→60.2 的 servicemanager 同构：误伤面 = 系统服务方代 ksu 客户端
  的合法 on-behalf-of 检查，而非 ksu 自身被封。
  对策（本版）：slim60_su_chain_caller 允许名单增加 u:r:init:——
    - init 是系统根域，不可能运行检测代码；其代客户端检查的 scon 恒为
      property socket 真实对端凭证，检测器无法借道伪造 ksu 客户端 →
      无 oracle 泄漏路径；
    - 检测器（untrusted_app/app_zygote）的直接探测仍按原调用方域封死，
      与 slim59/60 逐字一致；
    - 其余逻辑（servicemanager 放行/su 决策级伪装/validatetrans/域门控/
      取证日志 seal_debug_log 默认 true）全部不变。复测预期：LSPosed
      守护进程存活、管理器可打开、无新增 BLOCK。
  归因链档案：slim56 无门控教训 → slim59 去门控证死 ksud 链 → slim60.1
  域门控复活 + 取证日志 → slim60.2 servicemanager 放行（管理器列表恢复）
  → slim60.3 init 放行（LSPosed 守护进程复活）。
  【CI 限制备忘】GitHub 对含模板插值（美元双花括号占位符）的字符串值按
  UTF-8 字节计长上限 21000（slim60.1 实测：release 块 20839→22232 被拒）。
  大块 run 脚本一律不放插值表达式（本文件封口/取数/release 块已抽干，
  参数走 step env）；Integrate 块 18817 字节为下一个需要抽干的对象。
  命名五处同步 = slim60.3（混淆标记仍为 slim60_ 前缀，混淆正则不变）。

### slim60.2 (2026-12-08)：slim60.1 取证实锤修复——servicemanager 代客户端检查误杀 → 管理器超级用户页转圈
  slim60.1 取证日志（dmesg | grep slim60dbg，每 ~32 秒一条 = 页面重试循环）：
    slim60dbg: node=access caller=u:r:servicemanager:s0 verdict=BLOCK
               payload=u:r:ksu:s0 u:object_r:user_service:s0 101 2
  完整闭环：ksud（u:r:ksu:s0 域）注册/查询 binder 服务时，servicemanager
  代客户端执行 libselinux access 检查（payload 的 scon = 客户端真实上下文，
  tclass 101 = service_manager）→ 查询串含 ":ksu:" 命中封口名单 → 调用方
  servicemanager 不在 slim60 白名单 → -EINVAL → ksud binder 服务死 →
  管理器超级用户页（依赖该服务拉取授权列表）永久转圈、已授权 0/0 而角标
  8（内核 allowlist 数据经 supercall 正常返回）；MT 请求 su 走内核 exec
  钩子提权、不经 servicemanager → 正常。同时定案：slim60 域门控方向正确，
  su 提权链完全存活，唯一误伤面 = servicemanager 代客户端检查。
  对策（本版）：slim60_su_chain_caller 允许名单增加 u:r:servicemanager:——
    - servicemanager 是系统关键域，不可能运行检测代码；其代客户端检查的
      scon 恒为 binder 对端真实上下文，检测器无法借道伪造 ksu 客户端 →
      无 oracle 泄漏路径；
    - 检测器（untrusted_app/app_zygote）的直接探测仍按原调用方域封死，
      与 slim59/60 逐字一致；
    - 其余逻辑（slim58 名单/su 决策级伪装/validatetrans/域门控/取证日志
      seal_debug_log 默认 true）全部不变。复测预期：日志出现
      caller=u:r:servicemanager:s0 verdict=PASS，管理器恢复已授权列表。
  【CI 限制备忘】GitHub 对含 ${{ }} 的字符串值按 UTF-8 字节计长，上限
  21000（slim60.1 实测：release 块 20839→22232 被拒 "Exceeded max
  expression length"）。大块 run 脚本一律不放 ${{ }}（本文件封口/取数/
  release 块已抽干，参数走 step env）；Integrate 块 18817 字节为下一个
  需要抽干的对象，触碰时必须处理。
  命名五处同步 = slim60.2（混淆标记仍为 slim60_ 前缀，混淆正则不变）。

### slim60.1 (2026-12-08)：slim60 实机归因（取证版）——首页「工作中」= root 链复活，但超级用户页卡「转圈」
  slim60 实机状态梯度（关键新证据）：管理器首页正常（Built-in 工作中、supercall 版本查询活、
  SuSFS v2.4.0 Inline Hook、Zygisk Next 1.5.3）→ slim59「未安装」级死因（无门控封口误杀 ksud
  链）正式定案，miyume 换树 KSU/SUSFS 集成同时排除嫌疑；但超级用户页持续转圈、已授权 0/0
  ——su/管理器链上仍有一个「调用时不在 u:r:su:/u:r:ksu 域」的写入者被域门控挡住（嫌疑：
  管理器自身在 untrusted_app 域的 libselinux 预检 / ksud 早期 init 域阶段 / su 会话建立
  过渡窗口），封口应答把这条链路卡死。
  对策（本版）：封口语义与 slim60 逐字一致，仅加取证日志——
    - 新增 workflow 输入 seal_debug_log（默认 true）：true = 每一笔封口判定（命中名单后的
      PASS/BLOCK/sid_to_context 失败）都 pr_warn("slim60dbg: node=<节点> caller=<context>
      verdict=<PASS|BLOCK> payload=<载荷前96字节>") → dmesg；归因完成后用 seal_debug_log=
      false 构建 = 与 slim60 语义逐字一致（日志编译期消除，零运行期差异）。
      注意：本日志只在探针流量（命中 ksu/su 名单）时打印，正常调用零输出；dmesg 在 user
      版默认受限（dmesg_restrict），检测面不可读——取证完成后应关闭。
  取数路径（二选一）：
    - 有 root（MT su 可用）时：dmesg | grep slim60dbg；
    - 无 root 时：recovery 下 cat /sys/fs/pstore/console-ramoops* | grep slim60dbg
      （pr_warn 进 console ring，ramoops 可取）。
  判读方法：复现卡转圈动作（打开超级用户页 / MT 请求 su），日志里每行 = 一次被门控的判定：
    caller=u:r:untrusted_app:s0:... + verdict=BLOCK + node=<节点> = 锁定误伤调用方 → slim60.2
    按证据收窄放行（例如按节点或按 uid!=0 附加条件）；无任何 slim60dbg 输出 = 卡死不在封口
    （转向 ksud 会话/管理器自身 su 授权路径排查）。
  其余不变：slim60 全部逻辑（域门控/slim58 名单/su 决策级伪装/validatetrans/slim55 reboot
  gate/slim19/54 susfs/slim59.2 换树适配/oracle_seal_gate A/B 开关）。
  命名五处同步 = slim60.1（混淆标记仍为 slim60_ 前缀，混淆正则不变）。

### slim60 (2026-12-08)：slim59 刷入实机归因——KSU 完全失效（管理器「未安装」级，supercall 链死）
  slim59 刷入负反馈：管理器完全失效，与 slim56 首版「无门控 → ksud 链路死」的实测形态
  完全同形。slim59 的安全性论证（su 链走 setprocattr、ksud 走 supercall、policy load
  走 load 节点——均不经过 selinuxfs 六节点）至少一条不成立：ksud/管理器/su 链上存在
  经过这些节点的合法 ksu 型写入（如 ksu 管理文件的 restorecon/relabel 到
  u:object_r:ksu_file:s0、context 合法性校验等），无门控下全被 -EINVAL 打死 → ksud
  启动期死 → 管理器 uid 未注册 → supercall 判「未安装」。uid 维度无法分离「uid0 检测器
  （app_zygote）」与 root 守护进程——门控必须换维度。
  对策（本版）：slim60_su_chain_caller 调用方域门控——
    - subject sid context 前缀 ∈ {u:r:su:, u:r:ksu}（ksud/su 会话/管理 su shell，
      内核 exec 钩子直接置位 sid，不依赖字符串解析）→ 放行走原生路径（六节点 +
      validatetrans + su-deny 全部旁路，ksud/su 链复活）；
    - 其余一切调用方（app_zygote uid0 检测器、untrusted_app、sh、zygote/init）：
      live-only type → -EINVAL、su 型 access 查询 → 决策级 deny（allowed=auditallow=0，
      保留原生 auditdeny/seqno/flags）、su 型 validatetrans → -EACCES——与 slim59 对
      非 su 域的应答语义逐字一致，检测器全封；
    - sid→context 查询只在命中名单时执行（探针流量），正常调用零开销；
    - 查询失败 fail-closed（按封口处理）。
  本树 API 核验（miyume 0acc1004 实文件）：security_sid_to_context(state, sid, ...) 带
  state 参数；objsec.h 无 current_security()，subject sid 用 current_sid()；六处理器
  transaction based IO（file, char *buf, size_t size）、validatetrans __user 缓冲；
  selinuxfs.c 本就调用 security_sid_to_context（6 处）→ 原型可达。
  A/B 归因开关（换树未开机验证风险）：新增 workflow 输入 oracle_seal_gate（默认 true）
  ——置 false 构建「无封口版」：无封口版活了 = 封口面仍有误伤（继续收窄门控）；仍死 =
  miyume 换树 KSU 集成问题（Integrate 锚点在树侧钩子的运行期行为），下一步取证：
  recovery 下 /sys/fs/pstore/console-ramoops grep -i ksu 判钩子是否在跑。
  复测预期：管理器恢复「已安装」、MT su 正常；春秋检测面对非 su 域调用方与 slim59 逐字
  一致（v13 root pass 的 S2/S5~S9/K1/K2/K7 预期不变）。
  其余不变：slim58 名单（:su: 不拦错误、走决策级伪装）、slim55 reboot gate、
  slim19/54 susfs、slim59.2 换树适配。
  命名五处同步 = slim60；混淆正则扩到 slim(25-60)_。

### slim59 (2026-12-04)：v13 探针实机归因——封口 uid 门控是结构性漏洞，_detector 在 uid0
  slim58 刷入仍红的最终归因（probe13 root/uid10000 双 pass 实机数据）：
  1) uid>=10000 门控 = 封口对检测器完全失效。春秋探针跑在 app_zygote 域，
     而 app_zygote 保留 root uid 0（与 untrusted_app 不同）；stock policy
     原生授予 app_zygote security: { compute_av, check_context }（本机
     stock_policy.bin 解析实证 avd=0x9），即 access/context 两节点在
     stock 上对 uid0 的 app_zygote 完全可达。我们所有封口（slim54~58）
     都带 uid>=10000 门控 → 检测器的每一条 oracle 查询都原样穿过封口、
     由 live policydb 应答 → 全部漏。v13 root pass 实测漏出的 diverge：
     shell→su process transition resp=0x10000（stock: 0）、su→shell_exec/
     toolbox_exec/servicemanager_prop/system_server(binder)/heapprofd 均
     allow（stock: deny/EINVAL）、app_zygote→ksu/ksu_file resp=4/0xffffffff
     （stock: -EINVAL）——正是 DirtySepolicy 判据族的全部命中形状。
  2) su 型查询需要「决策级伪装」而非「错误级封口」。su type 在 stock 存在
     且零 allow 规则（本机 dump 实证 stock 全部 su 规则均 vendor dontaudit），
     故 stock 对任何含 su 的 access 查询必答 allowed=0 的决策；而 live 带
     KSU/ksud 注入的 su allow 规则。对策：sel_write_access 原生 compute 后、
     scnprintf 前插 su 命中块——avd.allowed=0、avd.auditallow=0，保留原生
     auditdeny/seqno/flags（stock dontaudit 规则与 live 一致 → auditdeny
     逐字相同；seqno=1 双方一致）→ 与 stock 决策逐字一致。
  3) 封口面扩展到 create/relabel/member（transaction 节点，char *buf 内核
     缓冲同形态）与 validatetrans（__user 缓冲，copy_from_user 有界扫描）：
     live-only type（ksu/ksu_file/su_key...）→ -EINVAL（stock 未知 type）；
     su 型 validatetrans → -EACCES（stock 无任何 su transition allow 规则，
     v13 实测 denied 形态即 EACCES）。
  4) 安全性论证（去 uid 门控不破提权链）：su 提权链走 setprocattr（原生
     string_to_context_struct，本版不动）；ksud sepolicy patch 走 supercall
     直写 policydb（v13 实机 ksud patch 成功即证）；policy load 走 load 节点
     （不封）。selinuxfs oracle 六节点无任何 KSU 组件合法写入 → 全调用方
     内容封口安全；内核内部 avc_has_perm（shell→su transition 实际执行）
     不经过 selinuxfs 节点 → 不受影响。
  其余不变：slim58 名单（:su: 不拦错误、live-only 才 -EINVAL）、slim55
  reboot gate、slim19/54 susfs、slim56 原生解析封口保持撤销。
  复测预期：v13 root pass 的 S2/S5~S9/K1/K2/K7 全部变 stock 形态；K 组
  -EINVAL；S 组 allowed=0 决策；C/N 对照组不变。

### slim58 (2026-12-04)：oracle 名单收窄到 live-only type——修「:su: 封口自伤」
  slim57 刷入仍红的归因（用本机 policy dump 精确重算 oracle 向量全集）：
  封口名单含 ":su:"，但 su type 在 stock MIUI policy 里【本来就存在】
  （live/stock 均有 su type；live-only su 规则经甄别全是 vendor 新分片的
  userfaultfd dontaudit，非 KSU 注入）。春秋 DirtySepolicy 判据族明确探测
  「shell→su 转换」：stock 上该查询解析成功返回 DENY 决策，而我们的封口
  把 ":su:" 按名拦成 -EINVAL——负控制组（stock 必须答决策的查询）被我们
  自己改成了异常信号，封口反成泄漏源。slim54 名单里的 "su" 同理。
  真正的 KSU 注入 live-only type（= stock 解析必失败、封口与 stock 语义
  严格对齐的向量）：ksu、ksu_file、su_key（本机 dump 解析实证，su_key 为
  零规则孤立 type）；su_file/magisk/magisk_file 两边均不存在（封了无害，
  保留）。对策：slim57 入口名单与 slim54 susfs 名单均剔除 "su"、补入
  "su_key"。修后 su 型查询与 stock 逐字一致（parse 成功→决策，且 su 规则
  决策面与 stock 无 app 域差异），ksu/ksu_file/su_key 型查询仍 -EINVAL。
  其余不变：slim57 三节点封口结构、slim55 reboot gate、slim19/54 susfs。

### slim57 (2026-12-04)：撤 slim56 原生解析封口，封口改钉在 selinuxfs 入口节点——修 su 提权链误伤
  slim56 刷入实机负反馈（首例）：管理器 root 正常（supercall 授权链活着），
  但 su 提权失败/拒绝 + 管理器模块页空白（模块页靠 su shell 读
  /data/adb/modules——两个症状一个根因 = su 提权链死）。
  根因（唯一新变量归因）：slim56 把名单封口插在原生
  string_to_context_struct——该函数服务【全部】字符串解析入口，包括
  setprocattr（/proc/self/attr/{current,exec} 写入）。su 提权链上存在
  uid>=10000 阶段的 su-型 context 写入（ksud su handler 在 grant_root
  前后的 setexeccon/setcon，或 execve hook 重定向后的 su 进程域流转），
  命中名单 {su, su_file,...} → -EINVAL → 提权死。slim54 时代此封口
  （susfs 路径）被 ksu_selinux_hide_running（默认 false）整体绕过、从未
  真正跑过，所以这是封口第一次生效也是第一次暴露误伤。
  误伤与防御的冲突本质：string_to_context_struct 无法区分"调用入口"，
  而春秋 avc oracle 只用 access 节点（libselinux avc_has_perm/
  security_compute_user→写 /sys/fs/selinux/access|user），su 提权链只用
  setprocattr——两者入口不重叠。故：
  对策（本版）：
  1) 幂等撤销 slim56 的原生封口（fwd decl + string_to_context_struct
     内 seal 块）——setprocattr/create/relabel/member 等全部入口恢复
     stock 放行，su 提权链复活；
  2) 封口改钉在 selinuxfs.c 的三个 oracle 入口（uid>=10000 写入者）：
     - my_write_access（vendor 钩子=access 节点，avc_has_perm 主入口）
     - my_write_context（vendor 钩子=context 节点，checkcontext 面）
     - sel_write_user（原生 user 节点，security_compute_user 面）
     写入缓冲按定界模式匹配 {":ksu:", ":ksu_file:", ":su:", ":su_file:",
     ":magisk:", ":magisk_file:"} → return -EINVAL——与 stock "type 不
     存在"语义一致；定界冒号保证 ":su:" 不误伤 system_app/untrusted_app
     等合法域名（su 后必须紧跟冒号）。
     实现形态：helper（slim57_has_ksu_type，定界模式 strstr 扫描）插在三个
     目标函数【文件序最靠前】的定义行前（my_write_context 16.7k <
     my_write_access 23.8k < sel_write_user 28.7k——run#3 教训：钉在
     my_write_access 前则更早的 my_write_context 封口块调用未声明函数，
     隐式声明 + 定义处 conflicting types 硬编译错误）；三个函数体开头
     （第一个 '{' 后）各插一段
     uid>=10000 检查块。★缓冲读取形态（首轮 CI 实证修正）：这三个节点是
     transaction based IO（nfsd 风格），事务包装器已 copy_from_user 到
     内核缓冲、处理器签名 char *buf（无 __user）——buf 是内核指针，
     直接有界拷贝扫描，绝不可 strncpy_from_user（对内核指针必 -EFAULT，
     封口永不触发）。★锚点形态（首轮 CI 实证修正）：三个函数各有前向
     声明（行尾 ';'）+ write_op[] 数组引用 + 函数定义共 3 处，锚点按行
     过滤（定义行 = 含 static ssize_t 且不以 ';' 结尾），首轮裸计数
     "my_write_access definition anchor hits=2" 即声明+定义双命中。
  3) setprocattr 入口刻意不拦：su 提权链专用；代价 = uid>=10000 进程
     setcon("u:r:su:s0") 从 stock 的 -EINVAL（解析失败）变为解析成功后
     MAC transition 检查拒绝（EACCES/EPERM）——errno 形态不同，理论可
     探测，但春秋实测入口是 access 节点（酷安报告），此面留待 slim58
     按 slim57 实机结果决定是否收。
  4) slim54 的 susfs 路径封口原样保留（开关开启时双保险，与原生路径互不
     干扰）；slim55 reboot gate 原样保留。
  复测预期：su 提权恢复（MT/管理器 su → uid 0）→ 模块页恢复；春秋
  detected 面不变（access 节点查询仍 -EINVAL）。
  命名五处同步 = slim57；混淆正则 slim(25-59)_ 已覆盖。

### slim56 (2026-12-03)：avc oracle 封口下沉到原生解析路径——开关状态无关（真凶实锤修复）
  slim55 刷入后仍红的真凶（实机策略 diff + 内核源码链路定位）：
  春秋探针进程跑在 app_zygote 域，而 stock MIUI 原生 policy 就有
  `allow app_zygote selinuxfs:file { read,write,open,... }`（live/stock 逐字
  一致）——春秋可直接写 /sys/fs/selinux/access 对活 policydb 发起 avc 查询。
  vendor 内核 susfs v2.3.0 的 my_write_access/my_write_context 钩子本应把
  app uid>=10000 的查询切到 fake_state + susfs 过滤路径（slim54 名单封口在
  其中），但其门控是
    if (uid < 10000 || !ksu_selinux_hide_running) return 原生路径;
  —— ksu_selinux_hide_running/ksu_selinux_hide_enabled 是 SukiSU Nova
  feature/selinux_hide.c 的两个布尔，默认 false（管理器「隐藏 SELinux
  修改」开关未开启）→ 整条 susfs 过滤路径被绕过，slim54 封口随之失效；
  app 查询直走原生 security_context_str_to_sid → 活 policydb 里
  ksu/ksu_file（SukiSU rules.c 注入：ksu 域 permissive + allow domain
  ksu_file:* ALL）解析成功返回决策，stock 对未知 type 一律 -EINVAL——
  「查询成功」本身就是泄漏，即 detected。
  对策（本版）：把 slim54 的 KSU 注入 type 名单封口下沉到 services.c 的
  原生 string_to_context_struct（security_context_to_sid_core 的底层、
  access/context/create/relabel/setprocattr 全部字符串解析入口的汇聚点），
  【显式 uid>=10000 门控，复用 slim54 helper】——原生路径服务所有调用者，
  uid<10000（init/ksud/root）解析 su 形态 context 必须保持 stock（首版无
  门控 → ksud 链路死 → 管理器「未安装」，实测教训）——无论
  selinux_hide 开关是否开启，app 侧 oracle 均与 stock 逐字一致（-EINVAL）。
  误伤评估：名单只含 ksu/ksu_file/su/su_file/magisk/magisk_file，正常
  app/zygote（uid>=10000）永不解析这些 type；uid<10000（ksud/init/zygote
  主进程/root su）完全不受影响；管理器 su 域运行时 sid 由内核直接置位不
  走字符串解析。配合管理器侧「隐藏 SELinux 修改」开关（selinux_hide
  feature）双保险：开关开启时走 backup policy 路径（ksu type 天然不存在），
  关闭时走本版原生封口。

### slim55 (2026-12-03)：reboot supercall oracle 封口——detected 真凶（源码级实锤）
  本仓库 SukiSU Nova builtin（pin 4bec532）的 supercall 自举走 reboot() 通道：
  SukiSU_src/kernel/supercall/dispatch.c 的 ksu_handle_sys_reboot（SUSFS 变体）
  对 reboot(0xDEADBEEF, 0xCAFEBABE, ...) → ksu_supercall_reboot_handler →
  task_work 安装 KSU fd 并恒 return 0，【无任何 uid/权限检查】——任何 app
  一个调用即返回 0 + fd；stock 对非 CAP_SYS_BOOT reboot() 一律 -EPERM。
  100% 确定性、无需 root——春秋 detected「运行时行为特征、无需 Root 权限」
  判据的实锤实现向量（此前 v9 prctl 探针 EINVAL 假干净：BakaSU supercall
  走 reboot() 而非 prctl）。
  对策：MAGIC2 分支调用方门控——非 root 且非已注册管理器（ksu_manager_uid_
  authorized）→ return -EINVAL → kernel/reboot.c orig_flow → 真实 stock
  ns_capable 出 -EPERM（errno 与 fd 副作用双归一，无时序差）。builtin SUSFS
  变体不存在上游「uid!=0 → return 0」分支：非 root 其他 magic2 落 -EINVAL →
  orig_flow，本就 stock 一致，无需处理。
  实现落点：SukiSU_src/kernel/supercall/dispatch.c（builtin 布局，drivers/
  kernelsu 为其符号链接；上游 KernelSU 的 kernel/supercall.c 单文件布局在本
  仓库不存在——slim55 首版误用上游路径与锚点导致 "supercall.c not found"
  构建失败，本版修正）。
  reboot_gate 输入默认 true：Integrate 步骤已打同款门控（标记 bakasu
  anti-detect）；slim55 步骤负责校验，并在 reboot_gate=false 时兜底打上。
  manager（注册 uid 识别）与 ksud（root）自举不受影响；命名五处同步 = slim55。

### slim54 (2026-12-03)：avc oracle 封口——活 policydb 中 KSU 注入 type 对非 root 解析失败（detected 对症主攻）
  依据（酷安 草帽hacker 2026-10-10 春秋 native check 逆向报告，机制与内核版本无关）：
  春秋 detected 走 libselinux 公开 API（avc oracle），不直接 open policy 文件——
  "hook 系统调用无法拦截"。检测链路两条：
    1) status 双视图（root/app 读到不同 sequence）——我们早已解决
      （slim5/20 假页对 root/app/shell 服务同一份 {0,0}）；
    2) ★avc oracle（本版对症）：KernelSU sepolicy patch = ksud 用户态 libsepol
       改 policy 后经 /sys/fs/selinux/load 重载 → 活 policydb 里永久存在
       ksu/ksu_file 注入 type。春秋用 avc_has_perm(untrusted_app, ksu_file,
       file, read) 探测——stock 无此 type → context 字符串解析直接 -EINVAL；
       KSU 机 → 解析成功并返回决策。**查询成功本身即泄漏**（无论 allow/deny），
       完美匹配"无需 Root 的运行时行为"判据。
  我们内核已有的武器（slim19 回移植 sus_type/sus_avd）需要 susfs_add_sus_type
  注册条目才生效，SUS_TYPE_HLIST 空则全放行；且管理器侧注册需手填 type 值，
  手机端未配置。slim54 改为内核侧直接刀口：
    fs/selinux/ss/services.c 的 susfs_string_to_context_struct（slim19 回移植
    块内、uid>=10000 读者的 access/context/setprocattr 全部查询走的公共解析
    函数）中，type 名精确匹配 KSU 注入名单（ksu/ksu_file/su/su_file/magisk/
    magisk_file）时 goto out → 解析失败 -EINVAL——与 stock 内核"type 不存在"
    的应答语义逐字一致（对照组 foo type 亦 -EINVAL，oracle 归零）。
  覆盖面：app 的 access 查询（春秋 oracle 入口）、context 节点、setprocattr；
  root（uid 0）不走 susfs 过滤路径，ksud sepolicy patch（用户态 libsepol、
  不经内核字符串解析）与 su 域运行时 sid 全部不受影响。
  误伤评估：量产 MIUI user build 的 stock policy 不含 su/ksu/magisk 任意 type；
  SukiSU 管理器判 root 用 supercall 不依赖 libselinux 查询，无功能影响。
  文件读取面维持 slim20 假页（stock precompiled_sepolicy，ksu 计数=0）。
  符号前缀 slim54_（混淆正则 slim(25-56)_ 已覆盖）；命名五处同步 = slim54。

### slim53 (2026-12-03)：/data/adb 存在性应答 stock 化——detected 头号嫌疑对症主攻
  实机取证（chunqiu_timing_audit v11，app uid 10331 视角，与春秋同视角）：
  - /data/adb/ksu：statx 49.4ns ≈ 真不存在 43.3ns → sus_path 子路径伪装干净
  - /data/adb 本身：statx 221.8ns + EACCES =「存在但被拦」；stock 应答
    ENOENT+~43ns（目录根本不存在）→ errno（EACCES≠ENOENT）与 5 倍时序差
    均可被无 root 检测器判定。全部结构性面清完仍单红 detected，此为仅剩
    的非 stock 运行时行为，头号嫌疑。
  对策（解析入口短路）：fs/namei.c filename_lookup（stat/statx/newfstatat/
  faccessat/user_path 全走此点）与 fs/open.c do_sys_open（open/openat 全走
  此点）插入 slim53_is_adb_path()：非 root（uid≠0）且路径为 /data/adb 或
  /data/adb/* → putname 后立即回 -ENOENT（≈40ns 与真不存在同级，errno+
  时序双归一）；root（uid 0）完全不受影响，管理器/su 全部正常。
  第①组实测 statx:newfstatat ratio 全 0.9 → slim45/46/52 对称性保持。
  符号前缀 slim53_（混淆正则 slim(25-56)_ 已覆盖）；命名五处同步 = slim53。

### slim52 (2026-12-03)：ino 归一化全通道下沉 + getdents 枚举通道封口——detected 对症主攻
  实机取证（slim51 刷入后）：
  - stat /data/local/tmp = 5680（slim50 vfs_statx 钩子生效，含 root 视角）
  - 但 ls -ai /data 的 d_ino 仍报 local 真实 inode 1893375、stat /data/local
    报 1893309 → stat 视图（仅 /data/local/tmp 路径）与 getdents 枚举视图、
    fd 视图（open(O_PATH)+fstat 走 vfs_statx_fd，绕过 vfs_statx 钩子）
    三者互相矛盾——矛盾结构本身就是可判定特征。
  slim52 双插桩：
  ① fs/stat.c：钩子从 vfs_statx 下沉到 vfs_getattr（security 门后、
     vfs_getattr_nosec 返回处）——stat/statx/newfstatat/fstat/O_PATH+fstat
     全部通道单一汇聚点；路径匹配扩为两级映射：/data/local→local_spoof_ino
     （默认 5679）、/data/local/tmp→local_tmp_spoof_ino（默认 5680），
     父子不同值，避免「父子同 inode」新矛盾。
  ② fs/readdir.c：iterate_dir 包一层 dir_context actor（slim52_dents_wrap），
     对 /data 列表改写条目 local 的 d_ino、对 /data/local 列表改写 tmp 与
     "." 的 d_ino——getdents/getdents64/compat/单条目四变体全覆盖，
     枚举视图与 stat 视图逐字一致（1893375 泄漏通道封口）。
  等额税保持 slim45/46 statx 时序对称化；符号前缀 slim52_（混淆正则
  slim(25-56)_ 已覆盖）；命名五处同步 = slim52。

### slim51 (2026-12-02)：/proc/sys/kernel 非 stock 节点名对非 root 隐藏——detected 对症主攻
  实机取证（slim50 刷入复测）：(b) 已绿（ino stock 化实锤成功）、单红只剩
  detected。取证①非 root（adb shell，未 su）readdir /proc/sys/kernel 直接
  列出 proc_view_mask / proc_view_uid_mask——stock 内核不存在这两个节点名，
  检测器无需 Root 扫一遍目录即「运行时行为特征」实锤，与 detected 官方
  说明「无需授予 Root 权限」完全吻合。取证② uname -v 已 = Mar 20 2023
  （slim49 单源化生效确认）。
  slim51（fs/proc/proc_sysctl.c 两处插桩）：
    ① proc_sys_lookup：非 root 对这两个名字回 -ENOENT——与 stock「节点
       不存在」语义一致，复用现有 out 路径，无矛盾结构；
    ② scan()/readdir：非 root 跳过这两个条目——目录清单与 stock 逐字一致。
  root（uid 0 / CAP_SYS_ADMIN）不受影响：读写与运行期消融照常
  （echo 80 > /proc/sys/kernel/proc_view_mask 等既有命令不变）。
  符号前缀 slim51_（混淆正则 slim(25-56)_ 已覆盖）。
  命名五处同步：zip/artifact/tag/kernel.string/Release 标题 = slim51。

### slim50 (2026-12-02)：/data/local/tmp 目录 inode stock 化——Suspicious Surroundings (b) 对症主攻
  实机取证（slim49 刷入复测）：(2) 保持消除；异常详情页首次给出实锤证据
  "ino=1893375"——春秋 native check 对 /data/local/tmp 做 stat/statx/newfstatat
  并把 inode 与 stock 形态比对：stock 参考值 5680（susfs kstat 页历史条目），
  实机真实 f2fs inode 1893375（SukiSU/AnyKernel 后装内容改变 userdata 布局
  → inode 漂移）。检测器只用 stat 应答即可拿号，清文件救不了目录 inode。
  slim50：vfs_statx 末段（vfs_getattr 成功后、path_put 前）按路径改写
  stat->ino = 5680。5.4 上 stat/statx/newfstatat 全部汇聚 vfs_statx——
  单钩子三视图一致；钩子在公共路径收等额税，slim45/46 的 statx:newfstatat
  时序对称性不破坏。符号前缀 slim50_（混淆正则扩到 slim(25-56)_）。
  命名五处同步：zip/artifact/tag/kernel.string/Release 标题 = slim50。

### slim49 (2026-12-02)：双线合流——statx 时序对称化（手机端 slim45/46）+ 版本串单源化（电脑端 slim48）
  ★分支说明：手机端线（slim45/46：statx 时序对称化 + config.gz 菜单注释清除 +
  uid 视图名单，符号前缀 slim46_）与电脑端线（slim48：uname -v ↔ /proc/version
  版本串统一 + linux_banner CI 断言）各自持有对方没有的 detected 对症修复。
  实机实锤（电脑端 slim48 取证）：uname -v = "Mon Mar 20 12:57:12 UTC 2023"
  （SukiSU 管理器伪装值）而 /proc/version = "Thu Oct 15 02:31:19 UTC 2026"
  （编译期默认值）——stock 上两串来自同一 uts 数据源、永远逐字一致，检测器
  各取一半做一致性比对即「运行时篡改」实锤，完美匹配春秋「无需 Root 的运行时
  行为」路线。本版以手机端 slim46 为基线，叠加电脑端 slim48 全部变更：
    ① KBUILD_BUILD_TIMESTAMP 默认值 Thu Oct 15 02:31:19 UTC 2026 →
       Mon Mar 20 12:57:12 UTC 2023（管理器伪装值 + Tampered kernel 实证通过值）
       ——/proc/version 与 uname -v 单源化，版本串矛盾面归零；
    ② 新增 CI 断言：Image 内嵌 linux_banner 必须同时含 release 串与时间戳
       （同行相邻），不一致拒绝出包；ccache 陈旧 UTS 串告警保持；
    ③ 刷机后 SukiSU 管理器 uname 伪装值必须与编译值逐字一致或关闭（Release 提示）。
  保留 slim46 全量：statx 时序对称化（newfstatat:statx 比值回归 ~1.0，detected
  对症主攻）、config.gz 菜单注释非锚定净化 + 词边界断言、uid 视图名单 -ESRCH、
  camouflage 81 消融选项。符号前缀沿用 slim46_（混淆正则 slim(25-49)_ 覆盖）。
  命名五处同步：zip/artifact/tag/kernel.string/Release 标题 = slim49。

### slim46 (2026-12-02)：/proc/config.gz 明文 "KernelSU" 泄漏根修（合并手机端 slim44）
  ★版本号说明：手机端独立迭代的 "slim44"（config.gz 菜单注释清除）与电脑端
  slim44（bit0 实验，存档未构建）撞号不同内容——合并版按纪律跳号 slim46，
  叠加在 slim45 基线（statx 时序对称化已实装并 Release 成功）之上。
  实机取证（手机端 ioprio_probe v6/v7/v8/v9 + 逐项消融全绿后 kernelsu
  detected 仍红）：zcat /proc/config.gz | grep -i ksu 命中 3 行，其中两行
  是 kconfig 写入的菜单注释——"# KernelSU - SUSFS" /
  "# end of KernelSU - SUSFS"（SukiSU 的 Kconfig menu 标题被 kconfig 存进
  .config，IKCONFIG 嵌入后世界可读，/proc/config.gz 非 root -r--r--r--）。
  slim12 的净化过滤器只删 CONFIG_KSU*/CONFIG_SUSFS* 行与 "# CONFIG_* is not set"
  行，漏掉菜单注释行；CI 的 slim12 校验断言同样只查锚定形态——两道防线都被
  注释行穿透。slim46：
    ① slim12 净化过滤器扩展：非锚定删除任何含 KernelSU/kernelsu/SukiSU/
       sukisu/SUSFS/susfs 子串的行（大小写两态覆盖）；
    ② slim12 校验断言同步扩展：净化后配置对 grep -iwE
       'ksu|kernelsu|sukisu|susfs' 必须零命中（-w 词边界——裸 -i 会误伤
       stock 无辜行 CHECKSUM 里的 "ksu" 子串），任何行含这些独立词即
       构建失败。
  修复后 /proc/config.gz 对检测器的 grep -i kernelsu 应答与 stock 一致（0 命中）。
─────────────────────────────────────────────────────────────────────────────
### slim45 (2026-12-02)：statx syscall 时序对称化——detected 的对症主攻
  依据：春秋 4.6.4 detected 详情页官方说明（用户截图实拍）——"根据当前设备的
  运行时行为，识别到 KernelSU Root 实现的特征"。与社区定案完全吻合：
  KSU 系 kprobe hook newfstatat/faccessat（sucompat/SELinux 隐藏），statx
  未挂税 → 检测器多次测量 newfstatat : statx 总耗时比值 > 1.2 即判定存在
  KernelSU（KernelSU 官方 CI 已修复此问题，SukiSU-Ultra builtin 未跟进）。
  对策：把 fs/stat.c 里 newfstatat 的树侧 hook 语句（ksu_handle_stat，
  static_branch 门控 + #if 守卫）逐字镜像进 statx 系统调用体（vfs_statx
  调用之前，仅 flag→flags 形参名适配）——tax 相同、语义相同；statx 视图
  同时获得与 newfstatat 一致的过滤路径（堵住潜在矛盾面）。比值回归 ~1.0。
  ★首轮构建实证：SukiSU builtin 的 sucompat.c 无任何 register_kprobe
  （hook 是树侧 manual hook 形态，非 kprobe）——方案已从 kprobe 版改写。
  同时回退 slim44 的 bit0 实验：camouflage 强制 81 → 80——detected 判据
  是"行为快慢"而非"存在与否"，bit0 维度不对症且背负 40% 假死案底；
  bit0 代码仍在内核中，运行时 echo 81 随时可做消融对照。
  其余内容与 slim43/slim44 完全一致（uid 视图名单 -ESRCH 语义、符号前缀
  slim45_、命名 zip/artifact/tag = slim45）。

### slim44 (2026-12-02)：bit0 kill 伪装复活——camouflage 强制 80 → 81
  背景：slim43 复测只剩 detected 一项（(2) 掩码开启下保持绿 + Tampered 消失，
  两大对策均验证成功）。detected 的历史最优解早在 slim29 实机消融定案：
  kill(pid,0) 存在性伪装（bit0）当年使 detected 与 Futile hide 2 双消。
  当年弃用的原因 = mask 1 单独 40% 卡死，根因是检测器在"存在性矛盾"上
  死循环（/proc 隐藏 vs kill 应答 vs socket 视图互斥）。slim38 起换
  hide_procs=false 改名路线后矛盾源已不存在——bit0 在新路线下从未测过。
  slim44：hide_procs=false 强制值 80 → 81（bit0 kill + bit4 cmdline +
  bit6 ioprio）。若复测出现卡死/白屏回归，运行时零成本回滚：
  echo 80 > /proc/sys/kernel/proc_view_mask（无需重刷）。
  【slim45 更正】detected 详情页官方判据确认为"运行时行为特征"（时序类），
  bit0 维度不对症 + 假死风险 → slim45 强制值回退 80，bit0 仅留运行时消融。
  其余内容与 slim43 完全一致（uid 视图名单 -ESRCH 语义、符号前缀 slim44_、
  命名 zip/artifact/tag = slim44）。
─────────────────────────────────────────────────────────────────────────────

slim43 (2026-12-01 上)：ioprio 掩码语义修正 + 混淆范围扩展（slim42 实测 A/B 定案）
  实测（ioprio_probe v6 + 掩码开/关 A/B）：掩码开 ->「隐藏应用列表生效 (2)」红，
  掩码关 ->绿；差分机制已定位——本树 ioprio_get(WHO_USER) 对死 uid 原生返回
  -ESRCH（find_user==NULL 时 ret 保持初值），slim42 掩码却回 -EINVAL：两种
  状态错误码不同，检测器逐 uid 扫 ioprio 即可凭 EINVAL 异常精确圈出名单。
  slim43：掩码 ioprio 应答改 -ESRCH（与原生死 uid 完全一致，开/关不可区分）；
  getpriority 掩码（-ESRCH）本就一致，不动。前提不变：名单 uid 不得有活进程。
  另：混淆正则 slim(25-39)_ 扩到 slim(25-49)_，堵 slim46_uid_masked/_list
  全局符号原名进 kallsyms 的泄漏（上轮评审发现，slim42(1) 未继承修复）。
─────────────────────────────────────────────────────────────────────────────
### slim43 (2026-12-01)：uid 视图名单——「隐藏应用列表生效」的内核侧对策（5.4 backport）
  背景：slim41_4 复测剩 2 项异常。其中「隐藏应用列表生效 (2)」的检测原理已
  从社区项目（Anatdx/hma-uidfake、longze777/UID-）确认——检测器对 uid
  10000..19999 逐个 getpriority(PRIO_USER, uid)，"uid 在内核存活（find_user
  命中，即该 uid 有运行中进程）但 PackageManager 视图查不到包"即判定存在
  隐藏应用名单；(2) = 抓到 2 个。社区内核方案 hma-uidfake 只支持 5.10+，
  本版把同等语义 backport 进我们自己的 5.4 框架：
    1) 新增 sysctl /proc/sys/kernel/proc_view_uid_mask（root-only 0600，
       逗号分隔 uid 列表，空=关闭）；构建期可用 input uid_mask_uids 预置
       默认名单，运行期 root 可随时改；
    2) getpriority(PRIO_USER, 名单uid) 对 app/shell 读者返回 -ESRCH——
       与 uid 真不存在时的原生语义逐字一致（find_user()==NULL 走的同一条
       出口）；伪装值而非矛盾值（slim31b/29 教训）；
    3) ioprio_get(IOPRIO_WHO_USER, 名单uid) 应答同原生死 uid（slim43 修正为 -ESRCH）
       （get_user()==NULL 的语义），与 hma-uidfake 完全对齐；
    4) 读者门控与其他视图过滤器一致：uid>=10000 或 shell(2000)；root/system
       视图不变（root 工作流需要真实查询）。
  ★存在性矛盾防线（slim34 教训）：被隐藏应用"运行中"时其 uid 仍可从
  /proc/<pid> 读出，与 getpriority=-ESRCH 构成反向矛盾（UID- 项目文档
  点名的检测点）。复测前请 force-stop 被隐藏应用（或重启后直接测）。本版
  刻意不改 /proc 视图——把名单 uid 做成完整幽灵会重蹈 mask 1 死循环覆辙。
  命名三处同步：zip/artifact/tag = slim43。
─────────────────────────────────────────────────────────────────────────────

### slim41 (2026-12-01)：把两条 warning 注解清零（不改内核内容）
  1) softprops/action-gh-release@v2 仍是 Node20 runtime，GitHub 每次都会打
     "Node.js 20 is deprecated" 警告。改为直接用 runner 自带的 gh CLI
     （gh release view/edit/create/upload --clobber），零第三方 action、
     零 node runtime，警告消失，顺带少一个供应链面；rerun 也能正确覆盖。
  2) 我们自己那行 `::warning::hide_procs=false -> forcing camouflage mode 80`
     是"已按预期强制"的说明，不是异常；降级为普通日志行（`-- ...`），
     行为不变（仍强制 80）。
  内核侧（strnstr 修复、mode 80、bit6 ioprio、kallsyms 净化、comm/cmdline
  别名、KSU_VERSION glob 修复）与 slim40 完全一致。
─────────────────────────────────────────────────────────────────────────────

### slim40 (2026-12-01)：修 KSU_VERSION 段位检查的误报（相对 slim39 只动这一处）
  Build Kernel 收尾的 case 模式写成了 3[0-9][0-9][0-9]——只匹配 4 位数
  （3000-3999），而实际版本是 5 位（本轮 30007）→ 每次都被误判成
  "不在 3xxxx 段"。注释里写的是 3xxxx（5 位），模式少了一个 [0-9]。
  改成 3[0-9][0-9][0-9][0-9]。
  补充：30007 本身是正常值（30000 + 提交数 - 4001），只有 api.github.com
  取不到时才会静默回退 13000；所以这条 warning 与"管理器报版本不匹配"
  没有因果关系，产物一直是对的。
  其余内容（strnstr 修复、mode-80 选项、bit6 ioprio、kallsyms 子串净化、
  comm/cmdline 别名）与 slim39 完全一致。
─────────────────────────────────────────────────────────────────────────────

### slim39 (2026-12-01)：slim38 的两处修复（不改策略，只修实现）
  1) [P0] cmdline 别名用了 strnstr()，而 5.4 主线没有这个函数（v5.5 才进
     lib/string.c）。KCFLAGS 里的 -Wno-implicit-function-declaration 让它静默
     编译通过，隐式声明按 int 返回 → 指针被截断 → 条件几乎恒真 → 所有 app/shell
     读到的 cmdline 都变成别名（不只 ksud），反而制造更大的异常特征。
     改为自带的有界搜索 slim35_has_ksu()，并加构建期断言：base.c 里不允许再
     出现 "strnstr("，helper 必须恰好两处（定义 + 调用）。
  2) [P1] camouflage_default_mode 的 options 补上 "80"（bit4+bit6），否则
     hide_procs=true 时无法手选这条组合（默认档 hide_procs=false 仍强制 80）。
  3) 版本串统一 slim39：workflow 名 / kernel.string / zip / artifact / release tag。
─────────────────────────────────────────────────────────────────────────────

### slim38 (2026-12-01)：kallsyms 构建期子串净化——bit6 洗清后的真刀口。
  slim37 实机复测（ioprio_probe v3，root 终端自动降权 uid 0→2000）：
  A 节反向矛盾=0（bit6 的 ioprio 面与 /proc 完全自洽，bit6 洗清嫌疑）；
  ksu 词边界真命中=0（127 条全是 chksum 类子串噪声）；/proc/net/unix 干净。
  但 susfs=102：源码级改名（susfs_→rsy_）仍有 102 条 'susfs' 子串漏进
  kallsyms（源码改名覆盖不到的缝隙）。且历史实测春秋 native check 用裸
  syscall 打开 kallsyms 逐行 grep——若是裸 strstr 子串匹配，chksum 里的
  "ksu" 三字母仍命中 127 次，即 detected 不消的头号嫌疑。
  对策（不设新 bit，直接常开——净化零风险零语义变化）：
  patch scripts/kallsyms.c 的 read_symbol()：符号名进入压缩管线前等长
  原地净化 ksu→kxu、susfs→suxfs（等长替换不扰动 token 压缩一致性；
  special_symbols 白名单均不含两个子串；两遍 pass 确定性一致）。
  源码层漏网一网打尽：无论春秋按词边界还是裸子串扫描，/proc/kallsyms
  中 'ksu'/'susfs' 子串命中恒为 0。
  本仓库沙箱实测：厂商树（pin f4c3fdd4）与 vanilla v5.4 两树锚点唯一；
  patch 后 host 编译通过；端到端 diff 显示 chksum→chkxum、susfs→suxfs、
  ksu→kxu 且压缩 token 表同步一致；净化后输出 ksu/susfs 残留=0；函数
  单测 5 例通过。步骤 fail-fast：锚点计数断言 + gcc 冒烟编译 + 单测。
  打包元数据 slim34→slim38 同步修正（上轮评审 P1）。
─────────────────────────────────────────────────────────────────────────────
### slim37 (2026-11-30)：补上春秋真正的探测口——ioprio_set/ioprio_get 存在性伪装。
  实测（probe_watch.sh 对春秋 4.6.4 三个进程采样 23,428 次）：探测主循环是
  ioprio_set(IOPRIO_WHO_PROCESS, pid)（5,560 次），用 ESRCH/EPERM 区分进程
  存在性；prctl/getpriority/kill 一次都没调用——之前 bit0/bit5 全部打空。
  slim36 实机：改名生效、春秋跑完不卡，但 kernelsu detected 仍在：ksud 的
  pid 在 /proc 对 App 不可见，ioprio_set 却答 EPERM（存在）——矛盾即证据。
  对策：bit6 (64)——block/ioprio.c 的 ioprio_set/ioprio_get 对 uid>=10000/shell
  读者、comm 命中名单（含 slim34 别名）的目标保持 -ESRCH（WHO_PROCESS 与
  WHO_PGRP 两个分支都处理）。默认 mode 80 = bit4 + bit6。
  锚点在厂商树（zttlove master，ioprio_get 含 tasklist_lock）与 vanilla v5.4
  （无 tasklist_lock）两树实测唯一命中；anchor5 兼容两种形态；fail-fast。

  实机结果（slim35 刷入后）：ps -A 显示守护进程仍叫 ksud（pid 1128, ppid 1），
  setup_new_exec 里的改名没有生效。原因：ksud 启动后自己调用
  prctl(PR_SET_NAME, "ksud")，把 exec 时设置的 comm 覆盖回去了；而 prctl
  不经过 setup_new_exec，slim34/35 的改名点选错了位置。
  对策：所有修改 comm 的路径（exec 的 kbasename(filename)、prctl(PR_SET_NAME)、
  pthread_setname_np）最终都调 fs/exec.c 的 __set_task_comm()。在该函数开头
  精确匹配守护进程名（ksud/ksu/susfsd/kernelsu/su/magiskd/apd）→ 替换为别名。
  一处改动覆盖所有路径；线程名（如 ksud-worker）不精确匹配、不动。
  用 sizeof/sizeof 而非 ARRAY_SIZE（exec.c 未直接 include kernel.h，避免再出
  一个编译/链接错误）。slim35 的 setup_new_exec 改名保留（冗余但无害），
  cmdline 别名、mode 16 不变。
  验证：厂商树 master fs/exec.c 上锚点唯一命中；三步（exec 改名 → 咽喉点 →
  cmdline）按 CI 顺序叠加仿真通过，两处函数括号平衡。
─────────────────────────────────────────────────────────────────────────────
### slim35 (2026-11-30)：slim34 改名路线的三个修正（可直接刷）。
  评审 slim34 时在厂商树实文件上实测，发现三处问题：
  1) [致命] exec 改名锚点失配：正则要求 "*bprm"（星号紧跟），厂商树
     fs/exec.c 实际是 "struct linux_binprm * bprm"（星号后有空格）→ 锚点
     永远不命中；而该步骤 continue-on-error: true → 构建照常成功、改名
     被静默跳过 → 刷进去 = hide_procs=false 且没有改名的完全暴露内核。
     修正：正则改 \*\s*bprm，去掉 continue-on-error（fail-fast）。
     已在厂商树 master 的 fs/exec.c 上实测：插入点落在 __set_task_comm()
     之后（setup_new_exec 末尾），改名生效。
  1b) [致命，构建失败] 修完锚点后首次真正编译，暴露 slim34 的第二个 bug：
     它写的 set_task_comm(current, alias, true) 是 3 参数调用，但这棵树的
     set_task_comm 是 sched.h 里的 2 参数 inline（tsk, from）；3 参数的是
     fs/exec.c 里非 inline 的 __set_task_comm(tsk, buf, exec)。厂商树
     setup_new_exec 原本就是 __set_task_comm(current, kbasename(...), true)。
     修正：改用 __set_task_comm（同文件定义、无需声明），并原地包住原有的
     __set_task_comm 调用成 if/else（一次设置，exec=true 保留 comm 事件）。
  2) mode 强制 0 会关掉 bit4（/proc/cmdline verifiedbootstate 过滤，slim31）
     → Trust Attestor L0 回归。bit4 只改 /proc/cmdline 文本，与进程可见性
     无关，不会制造矛盾，没有理由跟着关。修正：hide_procs=false 时强制 16。
  3) 改名只动 comm，cmdline 仍是 "/data/adb/ksu/bin/ksud ..."，是改名路线
     最大暴露面（mode 0444 任何 app 可读；SUSFS sus_path 只拦路径解析，
     不拦这段文本）。修正：新增 fs/proc/base.c 的 proc_pid_cmdline_read
     补丁——uid>=10000/shell 读者，若 argv 前 256 字节（strnstr 整段搜、
     含 NUL，覆盖 sh /data/adb/ksu/*.sh 这类 argv[1] 才带路径的脚本进程）
     含 "ksu"，输出 "<alias>\0" 与 comm 自洽；root/system 视图不变。
  exe 链接/maps 不需要处理：app 对 root 进程的 /proc/<pid>/exe 与 maps
  本来就是 EACCES（ptrace_may_access 拒绝）。
  验证：三个补丁均在厂商树 master 实文件上仿真通过（锚点唯一命中、
  括号平衡、mode 决策 hide_procs=false + 任意输入 → 16）。
  实验：刷入后春秋若仍 detected，说明它读的是别的面（如 kallsyms——
  slim33 已混淆；或 stat 进程 uid/ppid 组合）——届时用报告定位。
─────────────────────────────────────────────────────────────────────────────
### slim34 (2026-11-30)：把"隐藏"换成"改名"——不再制造矛盾证据
  背景：mask 0 正常、mask 1（kill 伪装）在 40% 卡死且计时器不动 = 检测器在
  "存在性矛盾"上死循环（/proc/sysctl 隐藏 vs kill -ESRCH vs socket 视图）。
  隐藏必然不一致，怎么补位都会留下新的矛盾面；换路：
    1) 默认 hide_procs=false：跳过 /proc 守护进程隐藏，camouflage 模式强制为 0
       （隐藏关掉后 ESRCH 伪装只会更糟），其余反检测补丁不变；
    2) 新增 exec 时改名：fs/exec.c 的 setup_new_exec() 里，可执行路径含 "ksud"
       时把 comm 换成普通名字（输入 daemon_comm，默认 vendor.audio，<=15 字节）。
       这样 /proc、kill、ps、socket 四面完全自洽：确实有个 root 进程，但它叫
       什么都不敏感，检测器既没有"不存在"的矛盾、也没有 ksud 可抓。
    3) hide_procs=true 仍可回到 slim33 的隐藏路线（mask 1），用于对照。
  实验设计（与设备端 13 并行）：
    A. 刷 slim34 默认参数 -> comm 改名、无隐藏、mask 0：若 detected 消失且不卡，
       说明检测面是进程名 -> 收工；
    B. 若 detected 仍在 -> 说明它读的是 cmdline（改名不影响 cmdline），
       下一版补 proc_pid_cmdline_read 的过滤；
    C. 若想回旧行为：输入 hide_procs=true。
─────────────────────────────────────────────────────────────────────────────

### slim33 (2026-11-30)：对 slim32 的评审修正（不改反检测策略，只修实现缺陷）
  1) P0：slim27/28/30/31c 这批新标识符带 "slim" 前缀，而混淆只覆盖 ksu_/susfs_/
     bakasu_/fake_status；KALLSYMS_ALL=y 下它们会原样出现在 /proc/kallsyms
     （slim28_probe_camouflage_mode / slim27_unprivileged_probe_hidden /
     slim30_unix_sock_hidden / slim30_nl_sk_hidden / slim31c_getprio_hidden），
     比 ksu 更露骨。混淆新增 slim25..slim39_ -> rsl25..rsl39_（保留数字，
     只动我们注入的前缀；厂商 stock 名 slim1_/slim2_/slimbus_ 一律不碰）；
     运行时开关改名为 proc_view_mask、mode 0600（原 slim28_probe_camouflage/0644
     对任何 app 可见）。
  2) P0：netlink diag 的 slim30_nl_sk_hidden() 用 get_pid_task() 取引用却从未
     put_task_struct()，每次 dump 漏一个 task_struct 引用（bit3 模式 13/15 下）。
  3) P0：getpriority（bit5）原来的 retval = 0; break; 若 switch 之后还有
     retval = -ESRCH; 会被覆盖回 ESRCH，等于 slim31b 原样复现。改为按函数实际
     形态选择 goto out_unlock（并同时写 nice/retval），不再依赖 break 落点。
  4) P1：KBUILD_BUILD_TIMESTAMP 改走 env:（避免值里带 " $() ` 时破坏命令行），
     并在 Build 开头做格式校验；UTS 二次扫描去掉写死月份；删掉未使用的 TODAY。
  5) P1：cpufreq 区间替换前打印被删片段并检查重复 register 调用（原来静默删除）。
  6) P1：kill/ptrace/getpriority 伪装同时比对 group_leader->comm（线程 comm 不同
     时不再漏出"存在但被拒"的矛盾证据）。
  7) P2：fetch-depth 1（HEAD^1 已不用）、concurrency、permissions 下放到 job、
     产物名带 camouflage 模式（slim33-m<mode>）、Release 增加 publish_release 开关。
─────────────────────────────────────────────────────────────────────────────

### slim31c (2026-11-29)：getpriority() 探测伪装——slim31b 的 ESRCH 语义修正版。
  背景：检测器可交叉印证 kill(pid,0) 与 getpriority(PRIO_PROCESS, pid)。
  slim31b 对隐藏目标返回 -ESRCH（与 kill 语义对齐），实机消融结果：
  echo 33 后春秋在 Root/Hook 阶段（40%）直接卡死——getpriority 的 -ESRCH
  与 kill 的 -ESRCH 一样会触发检测器病态重试风暴（sys CPU 打满）。
  定案：对探测类系统调用返回"不存在"错误本身会制造矛盾、引发风暴；
  泷泽的用户态 getpriority(PRIO_USER) 过滤之所以不卡死，正是因为它
  返回的是伪装值而非错误。
  对策：bit5 (value 32)——kernel/sys.c 的 getpriority PRIO_PROCESS 分支，
  对 uid>=10000/shell 读者、comm 命中 slim28 同一名单的目标返回伪装
  nice 0（普通进程默认值）：无错误、无矛盾、无风暴；探测者拿到的只是
  "一个 nice=0 的普通进程"。PRIO_PGRP/PRIO_USER 不动，保持探测面最小。
  设计约束：bit0 仍是核心刀、默认仍是 1（行为与 slim31 完全相同）；
  bit5 是叠加实验位——消融组合 33 = kill+getpriority、49 = kill+cmdline+
  getpriority，运行期可切换。若 33 仍卡死，下一刀是把 bit0 kill 伪装的
  语义同样改为伪装值（而非 ESRCH）。
  锚点：kernel/sys.c 的 getpriority 在 vanilla v5.4 与厂商树（zttlove
  f4c3fdd4）形态一致，PRIO_PROCESS 分支锚点两树均唯一命中（本次已在
  厂商树 master 实文件上复核）；fail-fast：锚点失配直接报错不静默。
─────────────────────────────────────────────────────────────────────────────
### slim31 (2026-11-29)：/proc/cmdline 引导验证状态视图过滤——Trust Attestor
  L0「vbmeta 系统属性异常」(BREACH) 的修复。
  现场证据：实机 getprop 显示属性层伪装已全部到位（verifiedbootstate=green /
  device_state=locked / flash.locked=1 / secureboot.lockstate=locked），
  但 /proc/cmdline 中仍残留 androidboot.verifiedbootstate=orange——那是
  bootloader 写入内核的原始参数，属性层伪装（resetprop/模块）无法触达。
  Trust Attestor 的 native 探针对比两者即报 BREACH。
  对策：bit4 (value 16)——fs/proc/cmdline.c 的 seq_show 对 uid>=10000/shell
  读者跳过 androidboot.verifiedbootstate= token，使 cmdline 视图与属性层
  自洽；uid 0 / system(1000) 视图不变（root/system 工作流需要真实 cmdline）。
  设计要点：跳过 token 而非改写（orange 6 字节 / green 5 字节不等长，
  原地改写需 memmove 整条 cmdline，风险高于直接跳过）。
  消融：默认值仍为 1（bit4 关闭，行为与 slim30 相同）；运行期
  echo 17 > /proc/sys/kernel/proc_view_mask 开启（bit0 kill 伪装
  + bit4 cmdline 过滤），随后复测 Trust Attestor 验证 L0 转 PASS。
  锚点设计：厂商树（zttlove f4c3fdd4）的 cmdline_proc_show 在 vanilla 形态
  之前多出 SUSFS 的 #ifdef 伪装分支（CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG，
  该 CONFIG 已开但静态键默认关闭），故锚点取与 vanilla 一致的公共尾部
  （seq_puts/seq_putc/return 三行），两种树形态均唯一命中；
  fail-fast：锚点失配直接报错不静默。
─────────────────────────────────────────────────────────────────────────────
### slim30 (2026-11-28)：socket 视图一致性——「很卡」的提速实验（假设检验型步骤）。
  假设（来自 slim27 trace 实录）：春秋的扫描逻辑被 kill() 的 ESRCH 扰乱后
  进入低效重试（837 秒），因为它还能从别的探测面拿到「应该存在」的进程
  信息，再被 kill() 的 ESRCH "打脸"，于是反复重核。trace 实锤的旁路探测面：
    - NETLINK_SOCK_DIAG socket 已使用（netlink_sock_diag_policy 探针）
    - /proc/net/unix 读 400 次（对照式快照读法）
  若 ksud/守护进程的 unix socket 路径或 netlink socket 仍对 app 可见，
  春秋就能从这两面拼出「幽灵进程」，与 slim25(/proc) + slim29(kill/ptrace)
  的"不存在"视图打架 → 病态重试。slim30 把 socket 两面也闭上：
    bit2 (value 4)：unix socket 视图一致性
      - /proc/net/unix (af_unix.c unix_seq_show)：对 uid>=10000/shell 读者，
        绑定路径含标记串（ksu/kernelsu/susfs/magisk/apatch/apd）的 socket 不显示
      - UNIX_DIAG (net/unix/unix_diag.c)：同一标记同一读者类同样跳过——
        两张面必须一起闭，否则 proc 说消失、diag 说存在，制造新的不一致
    bit3 (value 8)：netlink diag 视图一致性 (net/netlink/diag.c)
      - owner task comm 命中隐藏名单的 netlink socket，对同一读者类不 dump
  门控与名单语义完全对齐 slim25/slim27/28：uid>=10000 或 shell(2000) 生效；
  uid 0 / system(1000) 视图不变，root 工作流不受影响。
  消融设计：默认值仍为 1（行为与 slim29 完全一致）——刷入后按单变量原则
  逐位实测（运行期改 /proc/sys/kernel/proc_view_mask，无需重启）：
    1     = 基线（slim29 形态，预期复现 837 秒）
    5     = +bit2（unix 视图过滤）
    13    = +bit2+bit3（全量 socket 视图过滤）
  若 5/13 明显缩短扫描时长 → 假设成立，再固化默认值；若无改善 → 说明春秋
  的卡顿另有来源（如 inet_diag 或纯 app 层重试），bit2/bit3 用 sysctl 关掉
  即可零成本回滚，无需重刷。构建期也可用输入 camouflage_default_mode 直接
  固化默认值（供消融后量产）。
  注：INET_DIAG（TCP/UDP 连接表）不在本版处理范围——它展示的是连接而非
  进程存在性，与"幽灵进程"重试假设无直接关联；trace 后续若证明春秋用它
  关联 uid，再单独出版本处理。
  锚点全部取自 vanilla v5.4 对应文件（af_unix.c / unix_diag.c / netlink
  diag.c），步骤 fail-fast：锚点失配直接报错不静默（沿用 slim25 教训）。
─────────────────────────────────────────────────────────────────────────────
### slim29 (2026-11-28)：默认模式 3 -> 1——实机消融定案的固化。

## 二、原始 release notes 全文

## SukiSU Nova slim63 DIAG（61.5 三轮干净取证零命中——selinuxfs 全节点 open 诊断版）
- **为什么出诊断版**：61.5 下三轮独立 dmesg 抓取（含 force-stop 冷启动复测）slim60dbg 封口命中全零（context/access/procattr/policy:read 均无），而源码级推演三条 LSPosed 判定路径（context 节点 / execute 回退规则 / policy 扫描）在 61.5 已全部封死 → 矛盾只能来自 App 持久化缓存判定或 release 二进制旁路通道
- **本版改动**：封口语义逐字节不变；hooks.c selinux_file_open 顶部新增 DIAG 块——非白名单域对 selinuxfs 的任何 open（read/write/mmap、任意节点）打印 slim60dbg: diag:open caller=<域> node=<路径> fmode=<方式>（pr_warn 直打，不受 audit 限流影响）
- **复测协议**：pm clear 检测器 → su -c 'dmesg -c' → 冷启动完整跑一轮 → dmesg 抓取。出现 diag:open caller=app_zygote → 按节点清单继续封口；零 diag → 实锤旁路通道，转向用户态痕迹隐藏面
- **「隐藏应用列表生效(2)」** 仍属配置层固有暴露（非内核可修）
## SukiSU Nova slim61.5（slim61.4 实机：KernelSU 条目归零，仅剩 LSPosed——指纹清位值修正）
- **slim61.4 复测读数**：L1 只剩「检测到 LSPosed SELinux 策略特征」；KernelSU 条目消失 → setcon 探针封口与 kernel→adb_data_file read 位（0x2）清位在实机验证生效
- **根因（位值硬错误）**：检测器 perm_mask = 1<<(perms/execute 索引-1)；内核 classmap.h COMMON_FILE_PERMS 顺序里 file:execute=索引15=0x4000，而 slim61.4 清的 0x800 实为 file:unlink（索引12）→ execute 位原样放行 → fallback allowed=true → LSPosed 判存在。KernelSU 的 read=0x2 恰好清对，故只有 LSPosed 残留
- **修复（一行级）**：0x00000800 → 0x00004000（allowed+auditallow），两处注释同步更正；其余接线/断言/门控零变化
- **复测预期**：TrustAttestor L1 全部归零；若仍残留抓 dmesg | grep slim60dbg 看 node=procattr / node=access:dsp-fallback / policy:read src= 判定行
- **「隐藏应用列表生效(2)」** 仍属配置层固有暴露（非内核可修）
## SukiSU Nova slim61.4（slim61.3 实机：春秋面收敛；新增 TrustAttestor v1.5 L1 两条异常归因与修复）
- **春秋 4.6.5**：slim61.3 复测异常归零；本次两条 L1 BREACH 来自另一检测器 TrustAttestor v1.5（「检测到 KernelSU SELinux 策略特征」「检测到 LSPosed SELinux 策略特征」，来源 Native 系统完整性检测）
- **检测模型（源码取证 LingQingBigKing/TrustAttestor，改编自 LSPosed/DirtySepolicy）**：探针跑在 App Zygote（u:r:app_zygote:s0）域，对候选上下文走三级回退链判类型存在性：context 节点 → access 节点 → /proc/self/attr/current setcon 探针（EINVAL=类型不存在 vs EACCES=类型存在但 dyntransition 被拒）。前两级已被封口挡住，setcon 探针直通内核：live policy 含 ksu/ksu_file/lsposed_file 注入类型 → 解析成功 → EACCES → 判「存在」→ 两条 BREACH
- **修复 A（hooks.c）**：selinux_setprocattr 顶部加 procfs attr 写封口——非白名单调用方写含注入类型名的上下文一律 -EINVAL（stock 应答）；su/ksu/servicemanager/init 白名单保持原生路径（ksud dyntransition 链、init exec 转换、su 会话 setexec 不受影响）
- **修复 B（selinuxfs.c）**：context 探针判 Missing 后的两条注入规则指纹（KernelSU：kernel→adb_data_file:file read；LSPosed：system_server→apk_data_file:file execute）对非白名单调用方精确清位，应答与 serve 的干净 stock policy 逐位一致；live policy 无注入规则时为零变化 no-op
- **复测预期**：TrustAttestor L1 两条归零；若残留抓 dmesg | grep slim60dbg 看 node=procattr 与 node=access:dsp-fallback 判定行
- **「隐藏应用列表生效(2)」** 仍属配置层固有暴露（非内核可修）
## SukiSU Nova slim61.3（slim61.2 实机：异常 2 条降到 1 条，status 与 lsposed 面全清，仅剩 SELinux verdict 一致性）
- **slim61.2 复测读数**：异常检测项 (1)——「检测 SELinux Policy 时发现可疑问题」，关键词 dsp_bypass / system_server/self scrubbed verdict；status 恒 {0,0}、lsposed_file 系列上下文关键词与 untrusted_app --> lsposed_file read 全部消失 → 封口前缀修复与 status 双冻结确认生效
- **dsp_bypass 身份（联网取证）**：不是 SELinux type，而是「对抗 DirtySepolicy / checkSELinuxAccess 探测」的绕过项家族名（Ccccccccvvm/dsp_bypass、oMasko/Dirty_Selinux_Bypass）。春秋该检测项的本质 = 把从 /sys/fs/selinux/policy 解析出的预期 verdict 与 access 节点实际应答逐位交叉验证，不一致即判 scrubbed verdict
- **根因 A（verdict 被整体清零，本条残留直接原因）**：slim61/61.2 对每条 system_server --> system_server 查询把 avd.allowed/auditallow 整体置 0，但 serve 的干净 stock policy 里本就含多条 self-allow 规则 → 交叉验证逐位不一致。修复：只清 Zygisk 注入的那一个 execmem 位，其余位保持 live（= stock），应答与干净 policy 逐位一致；不加 tclass 判断（security_compute_av_user 不做 unmap_class，tclass 是 policy value，SECCLASS_PROCESS 是 kernel value）
- **根因 B（vendor stock 可能读不到）**：serve 里 filp_open 用检测器 app 域凭证，通常无 /vendor/etc/selinux/precompiled_sepolicy 读权限 → 权威 stock 读取失败、回退到可能被 early patch 污染的首次-load 快照 → dsp_bypass 类关键词残留。修复：仅在 filp_open 前后用 prepare_kernel_cred(NULL) + override_creds/revert_creds 提权，并新增无条件诊断日志 slim60dbg: policy:read src=vendor/snap/none，下一轮一次 dmesg 即可定论
- **复测预期**：异常检测项归零；若仍残留，抓 dmesg | grep slim60dbg 看 policy:read src= 与 node=policy:read 的 caller= 判定。另请检查是否安装了 dsp_bypass / Dirty_Selinux_Bypass 一类用户态 SELinux 绕过模块（其自身会注入 sepolicy 并干扰内核封口，建议禁用）
- **「隐藏应用列表生效(2)」** 仍属配置层固有暴露（非内核可修）
## SukiSU Nova slim61.2（slim61.1 实机：status 已 {0,0}，残留 2 条同源 lsposed 关键词）
- **status 面确认成功**：slim61.1 实机 status 页 {sequence=0, policyload=0}（slim61 为 {sequence=2, policyload=0}）→ setenforce + policyload 双冻结生效，status 不再贡献检出
- **残留归因**：①上下文关键词 u:r:lsposed_file:s0 / u:object_r:lsposed_file:s0；②untrusted_app --> lsposed_file read + dsp_bypass system_server/self scrubbed verdict——两条同源
- **根因 A（封口硬 bug）**：pats 写 ":lsposed:"（带尾冒号），真实 payload 是 ":lsposed_file:"，strstr 永不命中 → 六节点 + validatetrans 对 lsposed 全不设防。修复：改为 ":lsposed" 前缀，覆盖 lsposed_file/lsposed_exec/lsposed_data_file 全族；stock 无 lsposed 前缀类型，-EINVAL = stock 等价，ksu 域 LSPosed 守护进程照常放行
- **根因 B（快照污染）**：slim61.1 快照取自首次 sel_write_load，若 early sepolicy patch 已污染则 serve 后交叉验证仍不一致 → scrubbed verdict。修复：serve 时优先读 /vendor/etc/selinux/precompiled_sepolicy（权威 stock，一次缓存），回退首次-load 快照，再失败 fail-open；白名单读者照旧 live
- **复测预期**：①②两条 lsposed 关键词与 scrubbed verdict 全部消除；status 维持 {0,0}；「隐藏应用列表生效(2)」仍属配置层固有暴露（非内核可修）
## SukiSU Nova slim61.1（slim61 实机复测残留 2 条异常：status sequence=2 + lsposed 关键词/scrubbed verdict，同源 policy 可读通道）
- **实机读数**：status 页 {sequence=2, policyload=0}——policyload 冻结已生效，剩余 2 次自增来自 update_setenforce（开机期一次 setenforce 调用自增两次，status.c 仅剩的两处活 sequence++）
- **slim61.1 对策（全部 stock 等价语义）**：A) update_setenforce 的 seqlock 自增一并冻结，enforcing 字段保持实时写入 → 页恒 {0,0}；B) sel_write_load 捕获首次加载（init 开机基础策略）快照，sel_open_policy 对白名单（su/ksu/servicemanager/init）之外的读者发快照——春秋解析出的 policy 回到 stock 形态（无 lsposed 类型、无 execmem self 规则），节点应答与解析结果一致化，lsposed 关键词与 "scrubbed verdict" 两类检出同源消除；分配失败 fail-open，白名单读者照旧拿 live
- **取证**：每笔 policy 读的调用方域记入 slim60dbg（node=policy:read），dmesg 可见检测器读 policy 的域与判定
- **复测预期**：异常 ①② 全部消除；「隐藏应用列表生效(2)」仍属配置层固有暴露（非内核可修）
## SukiSU Nova slim61（LSPosed 存在痕迹内核级隐藏：lsposed 类型封口 + system_server self 查询 deny + status 页 policyload 冻结）
- **slim60.3 实机春秋读数**：三条异常关键词全部指向 LSPosed（无一条 ksu/su——root 封口成立）：①SELinux 上下文关键词 u:r:lsposed_file:s0 / u:object_r:lsposed_file:s0 + status 页 {sequence=4, policyload=1}；②规则关键词 status.sequence/policyload、system_server execmem、untrusted_app -> lsposed_file read；③隐藏应用列表生效(2)（配置层固有暴露，非内核可修）
- **slim61 对策（全部 stock 等价语义）**：A) 封口名单 + ":lsposed"——lsposed_file 类型只存在于 LSPosed 补丁后的 policy，stock 对提及它的查询返回 -EINVAL（checkcontext/access/validatetrans 探测）→ 拦截 = stock 等价，LSPosed 守护进程（ksu 域）不受影响；B) access 节点对非特权调用方的 system_server→system_server 查询强制 allowed=0（Zygisk/LSPosed 注入加的 execmem self 规则 stock 不存在，春秋恰好探测这条）；C) status.c 的 slim5 seqno==0 早退扩展为全量压制——LSPosed 开机 reload（seqno=1）把页顶出 stock 形态（实机 sequence=4 policyload=1），冻结后恒 {0,0}（stock 定理：页惰性分配于首次加载后且 stock 永不 reload），sequence 冻结仅影响缓存失效事件（策略加载均在应用启动前完成，无实际影响），setenforce 路径不受影响
- **复测预期**：异常 ①② 消除；异常 ③ 与内核无关——「隐藏应用列表生效」是应用隐藏配置被检测器察觉的固有暴露，需在隐藏策略层取舍（不隐藏 = 检出应用、隐藏 = 检出隐藏行为）
## SukiSU Nova slim60.3（slim60.2 取证实锤修复：init 代客户端属性检查加入白名单，LSPosed 守护进程复活）
- **slim60.2 取证日志实锤**：/data/adb/lspd/log/kmsg.log 中 slim60dbg BLOCK 全集恰 2 条（均在守护进程崩溃瞬间）：node=access caller=u:r:init:s0 verdict=BLOCK payload=u:r:ksu:s0 u:object_r:ctl_start_prop/ctl_default_prop:s0 100 1——LSPosed 守护进程（KernelSU 环境 → u:r:ksu:s0 域）开机执行 SystemService.start("artd") 时，init（property_service 服务方）代客户端做 libselinux access 检查（scon = property socket 真实对端上下文，tclass 100 = property_service），查询含 ":ksu:" 被封口 -EINVAL → setprop 失败 → RuntimeException → 守护进程 System.exit(1) → lspbridge 连接拒绝 → 管理器无法打开（秘密代码 result=0 无响应）
- **slim60.3 对策**：slim60_su_chain_caller 允许名单 + u:r:init:——init 是系统根域不可能运行检测代码；其代客户端检查的 scon 恒为 property socket 真实对端凭证，检测器无法借道伪造 ksu 客户端 → 无 oracle 泄漏；检测器直接探测仍按原调用方域封死（与 slim59/60 逐字一致）。复测预期：LSPosed 守护进程存活、管理器可打开、无新增 BLOCK
- **归因链档案**：slim56 无门控教训 → slim59 去门控证死 ksud 链 → slim60.1 域门控复活 + 取证日志 → slim60.2 servicemanager 放行（管理器列表恢复）→ slim60.3 init 放行（LSPosed 守护进程复活）——误伤面规律：系统服务方代 ksu 客户端的 on-behalf-of 检查
## SukiSU Nova slim60.2（slim60.1 取证实锤修复：servicemanager 代客户端检查加入白名单，管理器超级用户页复活）
- **slim60.1 取证日志实锤**：dmesg | grep slim60dbg 每约 32 秒一条 node=access caller=u:r:servicemanager:s0 verdict=BLOCK payload=u:r:ksu:s0 u:object_r:user_service:s0 101 2（页面重试循环）——ksud 注册/查询 binder 服务时 servicemanager 代客户端执行 libselinux access 检查（scon = 客户端真实上下文，tclass 101 = service_manager），查询含 ":ksu:" 被封口 -EINVAL → ksud binder 服务死 → 管理器超级用户页永久转圈（角标 8 来自内核 allowlist、经 supercall 正常返回，与页面 0/0 形成矛盾表象）；MT 请求 su 走内核 exec 钩子、不经 servicemanager → 正常——slim60 域门控方向正确、su 链完全存活
- **slim60.2 对策**：slim60_su_chain_caller 允许名单 + u:r:servicemanager:——系统关键域不可能运行检测代码；其代客户端检查的 scon 恒为 binder 对端真实上下文，检测器无法借道伪造 ksu 客户端 → 无 oracle 泄漏；检测器直接探测仍按原调用方域封死（与 slim59/60 逐字一致）。复测预期：日志 caller=u:r:servicemanager:s0 verdict=PASS、管理器已授权列表恢复
- **CI 限制备忘**：GitHub 对含模板插值（美元双花括号占位符）的字符串值按 UTF-8 字节计长上限 21000（slim60.1：release 块 20839→22232 被拒）；本文件封口/取数/release 大块已抽干插值表达式，Integrate 块 18817 字节待后续版本处理
## SukiSU Nova slim60.1（取证版：slim60 语义逐字不动 + 封口判定逐笔日志，归因「超级用户页转圈」）
- **slim60 实机状态梯度（重要新证据）**：首页「工作中/Built-in」= supercall 链复活、ksud 核心 + miyume 树 KSU/SUSFS 集成全部正常（slim59「未安装」死因定案 = 无门控封口误杀 ksud 链；换树嫌疑排除）；但超级用户页持续转圈、已授权 0/0 = su/管理器链上仍有「调用时不在 u:r:su:/u:r:ksu 域」的写入者被域门控挡住（嫌疑：管理器自身 untrusted_app 域的 libselinux 预检 / ksud 早期 init 域阶段 / su 会话建立过渡窗口）
- **slim60.1 取证设计**：封口语义与 slim60 逐字一致；新增 seal_debug_log 输入（默认 true）——每一笔封口判定（命中 ksu/su 名单后的 PASS/BLOCK/sid_to_context 失败）pr_warn("slim60dbg: node= caller= verdict= payload=") 进 dmesg + console ring（recovery 下 /sys/fs/pstore/console-ramoops* 可取，无需 root）；只打探针流量，正常调用零输出；归因完成后 seal_debug_log=false = 与 slim60 逐字一致（日志编译期消除）
- **判读**：复现卡转圈 → 日志 caller=u:r:untrusted_app... verdict=BLOCK = 锁定误伤调用方（slim60.2 按证据收窄放行）；全程无 slim60dbg 输出 = 卡死不在封口（转向 ksud 会话/管理器 su 授权路径）。复测预期：检测面应答与 slim60 逐字一致（日志对检测器不可见，dmesg_restrict）
## SukiSU Nova slim60（entry-node avc-oracle 封口加调用方域门控·slim59 实机归因修复）
- **slim60 核心变更：修 slim59 实机「管理器完全失效/未安装」（KSU 全死），封口门控从 uid 换成调用方域**——slim59 刷入后管理器「未安装」级失效（supercall 链死），与 slim56 首版「无门控 → ksud 链路死」完全同形：slim59「su 链走 setprocattr、ksud 走 supercall、policy load 走 load 节点、均不经过 selinuxfs 六节点」的安全性论证至少一条不成立——ksud/管理器/su 链上存在经过这些节点的合法 ksu 型写入（如 ksu 管理文件的 restorecon/relabel 到 u:object_r:ksu_file:s0、context 合法性校验），无门控下全被 -EINVAL 打死 → ksud 启动期死 → 管理器 uid 未注册；而 uid 维度无法分离「uid0 检测器（app_zygote）」与 root 守护进程。对策：slim60_su_chain_caller 域门控——subject sid 的 context 前缀 ∈ {u:r:su:, u:r:ksu}（内核 exec 钩子直接置位，不依赖字符串解析）→ 放行走原生（ksud/su 链复活）；其余调用方（app_zygote uid0 检测器、untrusted_app、sh、zygote/init）维持 slim59 全套应答（live-only type -EINVAL、su 型 access 决策级 deny、su 型 validatetrans -EACCES）= 与 stock 语义逐字一致；sid→context 只在命中名单时查询，正常调用零开销；查询失败 fail-closed。新增 workflow 输入 oracle_seal_gate（默认 true）：置 false 构建「无封口版」用于 A/B 归因——无封口版活了 = 封口面仍有误伤；仍死 = 换树（miyume 0acc1004 首次开机验证）集成问题，recovery 下 /sys/fs/pstore/console-ramoops grep -i ksu 可判树侧钩子是否在跑

- **slim59 核心变更：v13 探针（root/uid10000 双 pass 实机）实锤 slim58 仍红真凶 = 封口 uid>=10000 门控对检测器完全失效**——春秋探针跑在 app_zygote 域，而 app_zygote 保留 root uid 0，stock policy 原生授予 app_zygote security:{compute_av,check_context}（本机 stock_policy.bin 解析实证 avd=0x9）→ access/context 两节点在 stock 上对 uid0 的 app_zygote 完全可达；我们 slim54~58 的所有封口都带 uid>=10000 门控 → 检测器的每一条 oracle 查询都原样穿过封口由 live policydb 应答。对策①：六个 oracle 节点（access/context/user/create/relabel/member，transaction 内核缓冲形态）+ validatetrans（__user 缓冲 copy_from_user 有界扫描）封口全部去 uid 门控，live-only type（ksu/ksu_file/su_key/su_file/magisk/magisk_file）→ -EINVAL（=stock 未知 type 语义，全调用方安全：su 链走 setprocattr、ksud 走 supercall、policy load 走 load 节点，均不经过这些节点；内核内部 avc_has_perm 亦不经 selinuxfs）。对策②：su 型 access 查询决策级伪装——sel_write_access 在 security_compute_av_user 后、scnprintf 前插块：查询含 ":su:" → avd.allowed=0、avd.auditallow=0，保留原生 auditdeny/seqno/flags（stock su 全部规则=dontaudit → auditdeny 逐字相同；seqno=1 双方一致）→ shell→su transition、su→shell_exec/toolbox_exec/servicemanager_prop/system_server/heapprofd 探针从 live allow 变 stock deny。对策③：validatetrans 含 su → -EACCES（stock 无任何 su transition allow 规则，v13 实测 denied 形态即 EACCES）。**安全性论证：setprocattr/load/supercall 三条提权与策略链路零改动，内核内部 su transition 实际执行不受节点封口影响**

- **slim58 核心变更：oracle 名单收窄到 live-only type，修「:su: 封口自伤」（slim57 仍红归因）**——用本机 policy dump 精确重算 oracle 向量全集：①su type 在 stock MIUI policy 里本来就存在（live/stock 均有；live-only 的 111 条 su 规则经甄别全是 vendor 新 policy 分片的 userfaultfd dontaudit，非 KSU 注入），而春秋 DirtySepolicy 判据族明确探测「shell→su 转换」——stock 上该查询解析成功返回 DENY 决策，slim56/57 的封口把 ":su:" 按名拦成 -EINVAL，把 stock 必须答决策的负控制查询自己改成了异常信号，封口反成泄漏源；②真正的 KSU 注入 live-only type = ksu、ksu_file、su_key（零规则孤立 type，本机 dump 实证）；su_file/magisk/magisk_file 两边 policy 均不存在（封了无害保留）。对策：slim57 入口名单与 slim54 susfs 名单均剔除 "su"、补入 "su_key"——修后 su 型查询与 stock 逐字一致（parse 成功→决策），ksu/ksu_file/su_key 型查询仍 -EINVAL；三节点封口结构、slim55 reboot gate、slim19/54 susfs 不变

- **slim57 run#6 刷机包修复（不改号，slim42/46 先例）：TWRP 刷入报 "Updater ended with ERROR: 1"**——真凶 = anykernel.sh 的 do.devicecheck=1：TWRP 环境（本机 A12 时代老 TWRP）getprop 取不到/取错 ro.product.device → 设备校验 abort("Unsupported Device!")；管理器刷入走 BOOTMODE=true 有真实 props 故历来不受影响。2026-11-24 已在 bakasu-modern 线实证修复（v5），slim 线当时漏改，本轮回补：do.devicecheck=0 + AK3 包结构自检（update-binary/Image.gz 必在、.git 必无）。**内核二进制与 run#5 完全一致，仅刷机包脚本修复，春秋检测面零变化**
- **slim57 核心变更：修 slim56 的 su 提权链误伤（首例实机负反馈）**——slim56 刷入后管理器 root 正常（supercall 授权链活着）但 su 提权失败 + 模块页空白（模块页靠 su shell 读 /data/adb/modules，两个症状一个根因 = su 提权链死）：slim56 把名单封口插在原生 string_to_context_struct，该函数服务【全部】字符串解析入口包括 setprocattr——su 提权链在 uid>=10000 阶段的 su-型 context 写入（setexeccon/setcon）命中名单被拦成 -EINVAL。slim54 时代此封口被 ksu_selinux_hide_running（默认 false）整体绕过从未真正跑过，这是它第一次生效也是第一次暴露误伤。对策：①幂等撤销 slim56 原生封口（setprocattr/create/relabel/member 全部入口恢复 stock 放行，su 链复活）；②封口改钉 selinuxfs.c 三个 oracle 专用入口（my_write_access=access 节点、my_write_context=context 节点、sel_write_user=user 节点，均 uid>=10000 写入者 + 定界模式匹配 ":ksu:"/":ksu_file:"/":su:"/":su_file:"/":magisk:"/":magisk_file:" → -EINVAL，定界冒号不误伤 system_app 等合法域名）；③setprocattr 刻意不拦（su 链专用；代价 = setcon 名单 type 从 stock -EINVAL 变 MAC 拒绝 EACCES，理论可探测但春秋实测入口是 access 节点，留 slim58 视实机结果）。**复测预期：su 提权恢复 → 模块页恢复；春秋 detected 面不变（access 节点查询仍 -EINVAL，与开关状态无关）**
- **slim56 核心变更：avc oracle 封口下沉到原生 string_to_context_struct（detected 真凶实锤修复，与 selinux_hide 开关状态无关；slim57 已将封口点改钉到 selinuxfs 入口节点，本条机制描述保留存档）**——slim55 刷入后仍红的真凶定位：①live/stock policy diff（本机 dump 解析）实证 stock MIUI 原生即有 `allow app_zygote selinuxfs:file { read,write,open,... }`（live 与 stock 逐字一致，非 KSU 注入）→ 春秋探针（app_zygote 域）可直接写 /sys/fs/selinux/access 对活 policydb 发起 avc 查询；②vendor susfs v2.3.0 的 my_write_access/my_write_context 钩子门控 `ksu_selinux_hide_running`（SukiSU Nova feature/selinux_hide.c 布尔，默认 false）→「隐藏 SELinux 修改」未开启时 app 查询直走原生 sel_write_access，slim54 的 susfs 路径封口被整体绕过；③活 policydb 含 SukiSU rules.c 注入的 ksu（permissive）/ksu_file（allow domain ksu_file:* ALL，108 类全覆盖）→ tcontext=ksu_file 解析成功返回决策，stock 对未知 type 一律 -EINVAL——查询成功本身即泄漏
- **slim55 核心变更：reboot supercall oracle 封口（detected 真凶，源码级实锤）**——本仓库 SukiSU Nova builtin（pin 4bec532）源码实锤：SukiSU_src/kernel/supercall/dispatch.c 的 ksu_handle_sys_reboot（SUSFS 变体）对 reboot(0xDEADBEEF, 0xCAFEBABE, ...) 的 fd 安装路径【无任何 uid/权限检查】——任何 app 一个调用即返回 0 并写入 KSU fd；stock 对非 root reboot() 一律 ns_capable 失败回 -EPERM（builtin SUSFS 变体不存在上游「uid!=0 → return 0」扩展分支，非 root 其他 magic2 落 -EINVAL → orig_flow 本就 stock 一致）。无需 root、无需时序、100% 确定性——与春秋 detected 详情页官方说明「根据当前设备的运行时行为，识别 KernelSU Root 实现的特征，无需授予本应用 Root 权限」逐字吻合；此前 v9 prctl 探针 EINVAL 假干净是因为 BakaSU supercall 走 reboot() 而非 prctl。对策（SukiSU Nova builtin 布局：SukiSU_src/kernel/supercall/dispatch.c，非上游 KernelSU/kernel/supercall.c 单文件）：dispatch.c 的 KSU_INSTALL_MAGIC2 分支加调用方门控——非 root 且非已注册管理器（ksu_manager_uid_authorized）return -EINVAL → kernel/reboot.c orig_flow 走真实 stock ns_capable 路径出 -EPERM（errno 与 fd 副作用双归一，无时序差）；builtin SUSFS 变体不存在上游「uid!=0 → return 0」分支，非 root 其他 magic2 本就落 -EINVAL → orig_flow 无需处理；reboot_gate 默认 true 已在 Integrate 步骤打同款门控，slim55 步骤负责校验并在 reboot_gate=false 时兜底；manager（注册 uid 识别）与 ksud（root）功能不受影响\n          - **slim54 核心变更：avc oracle 封口（detected 对症主攻，依据酷安 草帽hacker 春秋 native check 逆向报告）**——春秋走 libselinux 公开 API（avc oracle），不直接 open policy 文件，"hook 系统调用无法拦截"：ksud sepolicy patch 经 /sys/fs/selinux/load 重载 → 活 policydb 永久含 ksu/ksu_file 注入 type，stock 无此 type → context 字符串解析 -EINVAL；春秋 avc_has_perm(untrusted_app, ksu_file, file, read) 时 KSU 机解析成功返回决策（allow/deny 都算命中），查询成功本身即泄漏。对策：slim19 回移植的公共解析函数 susfs_string_to_context_struct（uid>=10000 的 access/context/setprocattr 全走此点）中 type 名精确匹配 KSU 注入名单（ksu/ksu_file/su/su_file/magisk/magisk_file）→ goto out → -EINVAL，与 stock "type 不存在" 语义逐字一致。root（uid 0）不走 susfs 过滤路径，ksud 用户态 libsepol patch 与 su 域运行时 sid 不受影响；误伤评估：量产 MIUI user build stock policy 不含名单内任意 type，SukiSU 管理器判 root 用 supercall 不依赖 libselinux 查询。刷入后验证（root 终端，等价春秋 app 侧查询语义）：`echo "u:r:untrusted_app:s0 u:r:ksu_file:s0 file read" > /sys/fs/selinux/access` 应写入失败（-EINVAL，与不存在的 foo type 一致）；policy 文件读取面维持 slim20 假页
- **slim53 核心变更：/data/adb 存在性应答 stock 化（detected 头号嫌疑对症）**——实机实锤（chunqiu_timing_audit v11，app uid 10331 与春秋同视角）：sus_path 只保护列出路径的**子路径**（/data/adb/ksu statx 49.4ns ≈ 真不存在 43.3ns，伪装干净），但**列出的路径本身**对非 root 仍应答 EACCES+221.8ns——stock 上 /data/adb 不存在，应答应为 ENOENT+~43ns；errno（EACCES≠ENOENT）与 5 倍时序差都可被无 root 检测器判定，且此时全部结构性面已清完仍单红 detected，此为仅剩的非 stock 运行时行为。对策：解析入口短路——fs/namei.c filename_lookup（stat/statx/newfstatat/faccessat/user_path 全走此点）与 fs/open.c do_sys_open（open/openat 全走此点）对非 root 且路径命中 /data/adb{,/*} 时 putname 后立即回 -ENOENT（≈40ns 与真不存在同级，errno+时序双归一）；root（uid 0）完全不受影响。同场实测 statx:newfstatat ratio 全 0.9 → slim45/46/52 对称性保持
- **slim52 核心变更：/data/local 两级目录 ino 全通道归一（stat 下沉 + getdents 封口）**——实机实锤（slim51 基线）：stat /data/local/tmp 已答 5680（slim50 钩子生效），但 stat /data/local 报 1893309、ls -ai /data 的 d_ino 报 1893375——slim50 钩子只盖住 vfs_statx 路径视图，fd 视图（open(O_PATH)+fstat 走 vfs_statx_fd 绕过钩子）与 getdents 枚举视图仍在泄漏真实 inode，三类视图互相矛盾。对策双插桩：① fs/stat.c 钩子从 vfs_statx 下沉到 vfs_getattr（security 门后）——stat/statx/newfstatat/fstat/O_PATH+fstat 全部通道单一汇聚点，两级映射 /data/local→5679、/data/local/tmp→5680（父子不同值，避免新矛盾）；② fs/readdir.c iterate_dir 包 dir_context actor——getdents/getdents64/compat/单条目四变体全覆盖，枚举视图与 stat 视图逐字一致。等额税保持 slim45/46 statx 时序对称化。刷入后验证：`stat /data/local` 应答 5679、`stat /data/local/tmp` 应答 5680、`ls -ai /data` 中 local 条目 d_ino 应为 5679
- **slim51 核心变更：/proc/sys/kernel 非 stock 节点名对非 root 隐藏（detected 对症主攻）**——实机实锤：非 root（adb shell 未 su）readdir /proc/sys/kernel 直接列出 proc_view_mask / proc_view_uid_mask，stock 内核不存在这两个节点名，检测器无需 Root 扫目录即「运行时行为特征」实锤。对策：fs/proc/proc_sysctl.c 两处插桩——① proc_sys_lookup 对非 root 按名探测回 -ENOENT（与 stock「节点不存在」语义一致，无矛盾结构）；② readdir 对非 root 跳过条目，目录清单与 stock 逐字一致。root（uid 0 / CAP_SYS_ADMIN）不受影响，运行期消融命令照常。刷入后验证：非 root `ls /proc/sys/kernel | grep proc_view` 应零命中；su 下同名命令应正常列出
- **slim50 核心变更：/data/local/tmp 目录 inode stock 化（Suspicious Surroundings (b) 对症主攻）**——实机实锤：(b) 详情页首次给出 "ino=1893375"，即 /data/local/tmp 的真实 f2fs inode；检测器 stat 该目录与 stock 形态比对（参考值 5680），后装内容改变 userdata 布局 → inode 漂移。对策：vfs_statx 末段（vfs_getattr 成功后、path_put 前）按路径改写 stat->ino=5680；5.4 上 stat/statx/newfstatat 全部汇聚 vfs_statx，单钩子三视图一致且对两类调用收等额税，statx:newfstatat 时序对称性保持。刷入后可用 `stat /data/local/tmp` 验证 ino 应答 5680；运行期等价对照：管理器 Susfs kstat 条目 path=/data/local/tmp ino=5680
- **slim49 核心变更：双线合流——版本串单源化（电脑端 slim48 全量移植）**——实机实锤 uname -v（Mar 2023，SukiSU 管理器伪装值）与 /proc/version（Oct 2026，编译期默认值）不一致：stock 上两串来自同一 uts 数据源、永远逐字一致，检测器各取一半做一致性比对即「运行时篡改」实锤。本版 KBUILD_BUILD_TIMESTAMP 默认改为 Mon Mar 20 12:57:12 UTC 2023（管理器伪装值 + Tampered kernel 实证通过值），新增 CI 断言 Image 内嵌 linux_banner 必须同时含 release 串与时间戳（同行相邻），不一致拒绝出包。**刷机后管理器 uname 伪装值必须与编译值逐字一致，或直接关闭伪装**
- **slim46 核心变更：/proc/config.gz 明文 "KernelSU" 泄漏根修**（合并手机端 slim44，实机取证）——`zcat /proc/config.gz | grep -i ksu` 命中 3 行，其中 2 行是 Kconfig 写入 .config 的菜单注释 "# KernelSU - SUSFS" / "# end of KernelSU - SUSFS"（IKCONFIG 嵌入后非 root 可读）；slim12 的锚定过滤器与校验断言都被注释行穿透。本版 ① 净化过滤器扩展为非锚定删除任何含 KernelSU/kernelsu/SukiSU/sukisu/SUSFS/susfs 子串的行；② 校验断言同步扩展：净化后配置对 `grep -iwE 'ksu|kernelsu|sukisu|susfs'`（词边界）必须零命中，否则构建失败（裸 -i 会误伤 stock 行 CHECKSUM 里的 ksu 子串，已实证修正）。修复后 /proc/config.gz 应答与 stock 一致（0 命中）
- **slim45 核心变更：statx 时序对称化（树侧 manual hook 镜像）**——春秋 4.6.4 detected 详情页官方判据 = "根据当前设备的运行时行为识别 KernelSU 特征"（社区定案：多次测量 newfstatat : statx 总耗时比值 > 1.2 判定存在）。SukiSU builtin 的 hook 是树侧 manual hook（fs/stat.c newfstatat 调用体内直接调 ksu_handle_stat，static_branch 门控），statx 无对应调用 → 税差暴露。本版把 newfstatat 的 hook 语句逐字镜像进 statx 系统调用体（vfs_statx 之前，flag→flags 适配）→ 税相同语义相同，statx 视图同步获得 su 路径过滤 → 比值回归 ~1.0。KernelSU 官方 CI 已修此问题，SukiSU builtin 未跟进，本版为 builtin 侧等价实现。刷入后可用 chunqiu-timing-audit.sh 实测比值验证
- **slim45 回退 slim44 bit0 实验**：camouflage 强制 81 → 80——detected 判据是"行为快慢"（时序）而非"存在与否"，bit0 维度不对症且背负 40% 假死案底。bit0 代码仍在内核，运行时 `echo 81 > /proc/sys/kernel/proc_view_mask` 可随时做消融对照
- **slim43/44 复测成绩**：「隐藏应用列表生效」在 uid 掩码开启下保持绿（ioprio -ESRCH 语义修正验证成功）+ Tampered kernel 消失；uid 视图名单（getpriority/ioprio 对名单 uid 回答 -ESRCH，与原生死 uid 逐字一致；默认内置 24 个实机采集 uid）
- slim41 全量：bit6 ioprio 存在性伪装、kallsyms 构建期子串净化（ksu→kxu / susfs→suxfs 恒为 0）、comm+cmdline 双别名（slim34/35/36）、mode 80（bit4 cmdline + bit6 ioprio）、gh CLI Release
- **slim22~31c 全量**（手机端实机迭代）：overlayfs statfs 伪装、/proc 守护进程隐藏、TracerPid 盾 + uid0 tracer 放行、kill/ptrace 探测伪装 + sysctl 运行时消融开关、unix/netlink socket 视图过滤、cmdline verifiedbootstate 过滤、getpriority 伪装 nice 0（ESRCH 语义修正版）
- **slim38 路线切换**：默认不隐藏 daemon（hide_procs=false），camouflage 模式强制 80（bit4 cmdline + bit6 ioprio）；改为 exec 时把 ksud 的 comm 换成普通名字（daemon_comm，默认 vendor.audio）——四面自洽，不制造"存在但看不见"的矛盾，也就没有 ESRCH 重试风暴；hide_procs=true 可回旧行为对照
- **slim37**：新增 bit6 ioprio_set/ioprio_get 存在性伪装（春秋实测探测主循环 5,560 次 ioprio_set 扫 pid，以 ESRCH/EPERM 判进程存在性）；实机复测 ioprio 面与 /proc 完全自洽（反向矛盾=0）
- **slim38**：kallsyms 符号名构建期子串净化——patch scripts/kallsyms.c 的 read_symbol()，符号名进入压缩管线前等长原地改写 ksu→kxu、susfs→suxfs。实机实测：ksu 词边界真命中 0，但仍有 127 条 chksum 类 "ksu" 子串与 102 条 "susfs" 子串残留，若检测器按裸子串 grep 即为命中；本版后 /proc/kallsyms 中两子串命中恒为 0（补丁已在厂商树与 vanilla v5.4 实测：端到端净化后 0 残留、host 编译+单测通过）
- Release 命名同步修正：zip/artifact/tag = slim41（此前停留在 slim34）
- slim20 核心：SELinux policy 假页（app/shell 读 policy 时服务 stock precompiled_sepolicy）+ status 假页 {0,0} 定格 + sus_avd spoof
- uname stock 化：.scmversion 纯数字串 --6-g59565037-ab63821773 + **uname -v stock 时间戳**（KBUILD_BUILD_TIMESTAMP 固定，input kbuild_build_timestamp 可填真机 stock 真实值，compile.h/Image 双重断言）
- 基线增益回填：cpufreq 无条件强制排序（替换 revert 法）、boot_opt 开机提速开关、blob:none clone、LSM file_permission 钩子移除、KSU_VERSION 限流告警、Image 字符串指纹自扫、Release 步骤
- Release 三处命名同步：zip/artifact/tag/name = slim51
- 刷机有风险，请备份原内核（Release zip 直接刷入，Artifact zip 需先解外层）

