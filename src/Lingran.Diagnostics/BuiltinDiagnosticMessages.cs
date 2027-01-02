namespace Lingran.Diagnostics;

internal static class BuiltinDiagnosticMessages
{
    internal static void AddTo(DiagnosticMessageCatalog c)
    {
        c.Add("state.measured", "Measured", "实测");
        c.Add("state.cached", "Cached", "缓存");
        c.Add("state.unavailable", "Could not probe", "无法探测");
        c.Add("state.unsupported", "Not supported", "不支持");
        c.Add("conclusion.supported", "Supported by evidence", "证据支持");
        c.Add("conclusion.not-supported", "Not supported by evidence", "证据不支持");
        c.Add("conclusion.indeterminate", "Cannot determine", "无法判定");
        c.Add("status.completed", "Completed", "已完成");
        c.Add("status.cancelled", "Cancelled", "已取消");
        c.Add("export.redacted", "[redacted]", "[已脱敏]");
        c.Add("evidence.probe.finding", "Probe observation", "探针观测");

        c.Add("remediation.default.title", "Review and confirm this suggested change", "审阅并确认此建议变更");
        c.Add("remediation.default.affected-connections", "Existing connections may be interrupted while the change is applied.", "应用变更时，现有连接可能中断。");
        c.Add("remediation.default.backup", "Back up the current settings before applying any change.", "应用任何变更前，先备份当前设置。");
        c.Add("remediation.default.rollback", "Restore the saved settings to roll back.", "恢复已保存的设置以回滚。");

        c.Add("diagnostic.limitation.point-in-time", "This result describes only the sampled moment and network; it is not proof about other times or networks.", "此结果仅描述采样时的时刻与网络，不能证明其他时间或网络的情况。");
        c.Add("diagnostic.cancelled", "The check was cancelled before it produced a usable result.", "检查在产生可用结果前被取消。");
        c.Add("diagnostic.cancelled-before-start", "The check did not start because the run was cancelled.", "运行已取消，检查未开始。");
        c.Add("diagnostic.timed-out", "The probe exceeded its per-check timeout; its partial work is not treated as evidence.", "探针超过单项超时；其未完成的工作不视为证据。");
        c.Add("diagnostic.probe-unavailable", "No probe is registered for this check, so nothing was measured.", "此检查未注册探针，未进行任何测量。");
        c.Add("diagnostic.probe-failed", "The probe failed; its result is unavailable.", "探针失败，结果无法获取。");
        c.Add("diagnostic.evidence-truncated", "Evidence exceeded the configured item or byte budget, so part of it was omitted and the conclusion cannot be confirmed.", "证据超出配置的条目或字节上限，部分内容被省略，结论无法确认。");
        c.Add("diagnostic.no-evidence-retained", "The probe claimed a measurement but no evidence survived validation or the budget, so it is reported as unavailable.", "探针声称已测量，但没有任何证据通过校验或预算，因此按无法探测报告。");
        c.Add("diagnostic.evidence-missing", "No evidence was supplied; a claim cannot be supported without it.", "未提供证据，无法支持任何断言。");
        c.Add("diagnostic.invalid-state", "The probe returned an undefined measurement state; it was replaced with unavailable.", "探针返回了未定义的测量状态，已改为无法探测。");
        c.Add("diagnostic.invalid-conclusion", "The probe returned an undefined conclusion; it was replaced with cannot determine.", "探针返回了未定义的结论，已改为无法判定。");
        c.Add("diagnostic.conclusion-discarded", "A conclusion was discarded because the state or evidence cannot support it.", "由于状态或证据不足以支持该结论，已丢弃原结论。");
        c.Add("diagnostic.invalid-remediation", "At least one malformed remediation suggestion was dropped.", "至少一条格式不完整的修复建议已被丢弃。");
        c.Add("diagnostic.cached-observed-at-missing", "Cached evidence has no observation time, so its conclusion cannot be relied on.", "缓存证据没有观测时间，其结论不可依赖。");
        c.Add("diagnostic.invalid-evidence", "At least one evidence item was malformed and dropped.", "至少一条证据格式不完整，已被丢弃。");


        // Config-derived probe limitation text (desktop Tools check cards).
        c.Add("config.dns-fake-ip.config-and-facts-only", "Evaluates the validated client fake-IP settings and caller-supplied occupied CIDRs only; it does not inspect DNS listeners, OS routes, interfaces or live queries.", "仅评估通过校验的客户端 Fake-IP 设置与调用方提供的已占用 CIDR；不检查 DNS 监听器、操作系统路由、网络接口或实时查询。");
        c.Add("config.dns-fake-ip.occupied-ranges-required", "Fake-IP is enabled but no occupied CIDR ranges were supplied, so overlap with local resolvers, loopback services or reserved ranges cannot be assessed.", "Fake-IP 已启用，但未提供已占用 CIDR 范围，因此无法评估是否与本地解析器、回环服务或保留范围重叠。");
        c.Add("config.dns-fake-ip.invalid-facts", "The caller-supplied occupied prefixes are malformed or exceed the fixed limit; only counts are reported.", "调用方提供的已占用前缀格式有误或超过固定上限；仅报告计数。");
        c.Add("config.dns-fake-ip.invalid-config", "The client configuration carried a malformed fake-IP prefix.", "客户端配置包含格式有误的 Fake-IP 前缀。");
        c.Add("config.encrypted-dns.config-and-facts-only", "Combines validated client DNS settings with caller-supplied observations only; it performs no DNS resolution, TLS handshake, trust-store access or live fallback check.", "仅结合通过校验的客户端 DNS 设置与调用方提供的观测；不执行 DNS 解析、TLS 握手、信任库访问或实时回退检查。");
        c.Add("config.encrypted-dns.not-configured", "The client uses system DNS, so there is no encrypted upstream configuration for this check to evaluate.", "客户端使用系统 DNS，因此没有可供此检查评估的加密上游配置。");
        c.Add("config.encrypted-dns.observations-missing", "Encrypted upstream configuration is present but caller observations for certificate validation, bootstrap resolution or plaintext fallback are incomplete.", "存在加密上游配置，但调用方关于证书校验、引导解析或明文回退的观测不完整。");
        c.Add("config.lingran-auth.config-and-facts-only", "Reads credential references (not their contents) from the validated client configuration and combines them with caller-supplied observations only; it does not read secrets, verify certificates or check a clock.", "仅从通过校验的客户端配置读取凭据引用（而非其内容），并结合调用方提供的观测；不读取密钥、不验证证书，也不检查时钟。");
        c.Add("config.lingran-auth.observations-missing", "Credential references are present but caller observations for certificate identity, authentication material or clock validity are incomplete.", "存在凭据引用，但调用方关于证书身份、认证材料或时钟有效性的观测不完整。");
        c.Add("config.lingran-auth.invalid-config", "The validated client configuration did not resolve its default pool members to nodes.", "通过校验的客户端配置未能把默认出口池成员解析为节点。");
        c.Add("config.local-ports-acl.config-and-facts-only", "Evaluates the validated local listener plan against caller-supplied observations only; it does not inspect sockets, firewall rules, ACLs, processes or users.", "仅根据调用方提供的观测评估通过校验的本地监听计划；不检查套接字、防火墙规则、ACL、进程或用户。");
        c.Add("config.local-ports-acl.observations-missing", "Listener or access-control observations are incomplete, so actual binding and admission cannot be compared with the client plan.", "监听器或访问控制观测不完整，无法将实际绑定与准入情况与客户端计划进行比较。");
        c.Add("config.system-proxy.plan-and-facts-only", "Compares the validated system-proxy plan with caller-supplied observations only; it does not read or change operating-system proxy settings, PAC files or environment variables.", "仅将通过校验的系统代理计划与调用方提供的观测进行比较；不读取也不更改操作系统代理设置、PAC 文件或环境变量。");
        c.Add("config.system-proxy.invalid-facts", "The caller-supplied system-proxy applied state is not a recognized value.", "调用方提供的系统代理已应用状态不是可识别的值。");
        c.Add("config.rules-snapshot.builtin-only", "Validates only the embedded built-in catalog (all-or-nothing hash, shape and load checks). It does not inspect an active, modified or downloaded snapshot and makes no signature-trust or legal-review claim.", "仅验证内嵌的内置规则目录（哈希、结构和加载的全有或全无检查）。不检查正在使用的、被修改的或下载的快照，也不作签名信任或法律审查方面的宣称。");
        c.Add("net.local-proxy.listener-only", "Only the configured loopback listener was contacted. This checks a no-auth SOCKS5 greeting or an asterisk-form HTTP OPTIONS response; it does not verify forwarding, outbound path, authentication configuration or leak prevention.", "仅联系已配置的回环监听器。此检查发送无认证的 SOCKS5 问候或星号形式的 HTTP OPTIONS 请求；不验证转发、出站路径、认证配置或泄漏防护。");
        c.Add("net.tcp-tls.handshake-only", "Only TCP reachability and TLS certificate validation are exercised. Certificate revocation is not checked. No HTTP request, proxy or application data is sent.", "仅测试 TCP 可达性与 TLS 证书验证。不检查证书吊销。不发送任何 HTTP 请求、代理或应用数据。");

        c.Add("export.title", "Lingran diagnostic report", "Lingran 诊断报告");
        c.Add("export.field.group", "Group", "分组");
        c.Add("group.configuration", "Configuration checks", "配置检查");
        c.Add("group.network", "Network checks", "网络检查");
        c.Add("export.field.generated", "Generated", "生成时间");
        c.Add("export.field.status", "Status", "状态");
        c.Add("export.field.target", "Target", "目标");
        c.Add("export.field.network", "Network", "网络");
        c.Add("export.field.check", "Check ID", "检查 ID");
        c.Add("export.field.claim", "Claim", "待验证断言");
        c.Add("export.field.started", "Started", "开始时间");
        c.Add("export.field.completed", "Completed", "完成时间");
        c.Add("export.field.observed", "Observed", "观测时间");
        c.Add("export.field.state", "Measurement state", "测量状态");
        c.Add("export.field.conclusion", "Evidence conclusion", "证据结论");
        c.Add("export.field.classification", "Classification", "分类");
        c.Add("export.field.metadata", "Metadata", "元数据");
        c.Add("export.field.evidence", "Evidence", "证据");
        c.Add("export.field.limitations", "Limitations", "局限");
        c.Add("export.field.remediations", "Suggested changes (preview only)", "修复建议（仅预览）");
        c.Add("export.none", "None", "无");
        c.Add("export.preview.only", "Preview only; nothing is changed automatically.", "仅预览；不会自动更改任何内容。");
        c.Add("export.preview.confirm", "Requires your explicit confirmation.", "需要你的明确确认。");
        c.Add("export.preview.rollback", "Can be rolled back using the listed rollback step.", "可按所列回滚步骤恢复。");
        c.Add("export.preview.no-rollback", "No rollback information is available.", "没有可用的回滚信息。");
        c.Add("export.label.affected-connections", "Affected connections", "受影响的连接");
        c.Add("export.label.backup", "Backup", "备份");
        c.Add("export.label.rollback", "Rollback", "回滚");

        c.Add("leak.allow.tunnel", "Allowed: the traffic uses the tunnel backed by a verified policy snapshot.", "允许：流量走已校验策略快照的隧道。");
        c.Add("leak.allow.protected-local", "Allowed: this is an explicitly protected local safety path, not an external egress.", "允许：这是明确受保护的本地安全路径，不是外部出口。");
        c.Add("leak.allow.direct-keep-internet", "Allowed as the explicit direct keep-internet exception; a continuous warning must stay visible and this choice is logged.", "作为用户明确开启的直连保网例外放行；必须持续显示警示，且此次选择会记入日志。");
        c.Add("leak.block.unknown-input", "Blocked (fail closed): the traffic category or egress path is unknown or undefined.", "阻断（失败关闭）：流量类别或出口路径未知或未定义。");
        c.Add("leak.block.protected-local-mismatch", "Blocked (fail closed): a protected local category cannot use another egress path.", "阻断（失败关闭）：受保护的本地类别不能使用其他出口路径。");
        c.Add("leak.block.policy-unverified", "Blocked (fail closed): the policy snapshot is unverified or contains unsupported rule facts, so the tunnel cannot be trusted.", "阻断（失败关闭）：策略快照未校验或包含不支持的规则事实，无法信任隧道。");
        c.Add("leak.block.strict-category", "Blocked (fail closed): DNS, IPv6, WebRTC and STUN cannot use the direct keep-internet exception.", "阻断（失败关闭）：DNS、IPv6、WebRTC 与 STUN 不能使用直连保网例外。");
        c.Add("leak.block.direct-not-allowed", "Blocked (fail closed): direct egress requires the user's explicit keep-internet exception.", "阻断（失败关闭）：直连出口需要用户明确开启直连保网例外。");
        c.Add("leak.block.consent-incomplete", "Blocked (fail closed): the direct keep-internet exception needs user consent, acknowledged warning, and a continuously active warning.", "阻断（失败关闭）：直连保网例外需要用户同意、确认警示，并持续保持警示。");
        c.Add("leak.block.local-bypass-not-protected", "Blocked (fail closed): only an explicit protected local category may use the local safety bypass.", "阻断（失败关闭）：只有明确受保护的本地类别才能使用本地安全绕过。");
        c.Add("leak.log.direct-keep-internet", "Direct keep-internet exception active; scope limited to ordinary traffic and continuing warning required.", "直连保网例外生效；范围仅限普通流量，并须持续警示。");

        c.Add("dns.limitation.fixed-vectors-only", "This judgment covers only the fixed vectors supplied to the run; it is not proof that no other DNS interference exists.", "该判断只覆盖本次固定向量，不能证明不存在其他 DNS 干扰。");
        c.Add("dns.limitation.single-anomaly", "A single differing vector is below the threshold for pollution evidence and is not a pollution conclusion.", "仅一个向量存在差异，未达到污染证据阈值，不能据此判定污染。");
        c.Add("dns.limitation.insufficient-coverage", "Coverage or the trusted control is insufficient for a conclusion; the result is indeterminate.", "覆盖范围或可信对照不足，结论为无法判定。");
        c.Add("dns.limitation.control-conflict", "Trusted controls (verified encrypted or verified local) disagreed, so no trusted baseline exists for this comparison.", "可信对照（经验证的加密解析器或本地解析器）彼此不一致，无法形成可信基线。");
        c.Add("dns.limitation.no-trusted-control", "At least one vector has no usable trusted control (verified encrypted or verified local); it is excluded from confirmation.", "至少一个向量缺少可用的可信对照（经验证的加密解析器或本地解析器），不能用于确认。");
        c.Add("dns.limitation.incomplete-observations", "Some observations timed out, failed or carried no answer and were treated as missing, not as healthy.", "部分观测超时、失败或没有回答，按缺失处理，不当作正常。");

        AddCheck(c, "config.tun-driver",
            "TUN driver and ownership", "TUN 驱动、权限与所有权",
            "The TUN driver is installed, the adapter is owned by this application, and the necessary permissions are present.",
            "TUN 驱动已安装，适配器归本应用所有，所需权限齐全。",
            "Install or repair the signed TUN driver, release the adapter from the previous owner, and grant only the required network permissions. Re-check before enabling the tunnel.",
            "安装或修复已签名的 TUN 驱动，解除旧进程对适配器的占用，并只授予必需的网络权限。启用隧道前请重新检查。");
        AddCheck(c, "config.system-routing",
            "System routes and endpoint bypass", "系统路由与 endpoint 绕过",
            "System routes send intended traffic into the tunnel, while the carrier endpoint retains an explicit reachable bypass without capturing unrelated traffic.",
            "系统路由把预期流量送入隧道，同时 carrier endpoint 保留明确且可达的绕过路由，不劫持无关流量。",
            "Review the route table and endpoint bypass entries, remove stale or conflicting routes, and apply the planned route change only after confirming its affected connections and rollback.",
            "检查路由表与 endpoint 绕过项，清除过期或冲突的路由；确认受影响连接与回滚方式后，再应用计划的路由变更。");
        AddCheck(c, "config.dns-fake-ip",
            "DNS and Fake-IP conflict", "DNS 与 Fake-IP 冲突",
            "DNS listeners and Fake-IP ranges do not overlap local resolvers, loopback services, or reserved address ranges used by the network.",
            "DNS 监听地址和 Fake-IP 网段不与本地解析器、回环服务或网络保留地址范围重叠。",
            "Choose a non-overlapping Fake-IP range and DNS listener, refresh the DNS cache, and reconcile the resolver list in one confirmed change.",
            "选择不重叠的 Fake-IP 网段与 DNS 监听地址，刷新 DNS 缓存，并在一次确认的变更中统一解析器列表。");
        AddCheck(c, "config.encrypted-dns",
            "Encrypted DNS certificate and bootstrap", "加密 DNS 证书与 bootstrap",
            "The encrypted DNS upstream certificate validates against its configured trust anchor and its bootstrap addresses resolve the upstream without falling back to plaintext.",
            "加密 DNS 上游证书能通过配置的信任锚校验，bootstrap 地址能解析上游，且不回落明文 DNS。",
            "Correct the upstream hostname or bootstrap address, install the intended trust anchor, check system time, and disable plaintext fallback until the encrypted path validates.",
            "修正上游主机名或 bootstrap 地址，安装预期信任锚，检查系统时间，并在加密链路通过校验前禁用明文回落。");
        AddCheck(c, "config.rules-snapshot",
            "Rule set v5 and snapshot integrity", "规则 v5 与快照完整性",
            "The active rule set uses the supported v5 format and matches a complete, verified snapshot without unknown rule facts.",
            "当前规则集使用受支持的 v5 格式，与完整且已校验的快照一致，不存在未知的规则事实。",
            "Reload the signed v5 rule snapshot, discard the incomplete copy, and resolve unknown or unsupported rule facts before enabling policy-based routing.",
            "重新加载已签名的 v5 规则快照，丢弃不完整副本，并在启用按策略路由前解决未知或不支持的规则事实。");
        AddCheck(c, "config.lingran-auth",
            "Lingran authentication, certificate and clock", "Lingran 认证、证书与时钟",
            "The Lingran server certificate matches the configured identity, the authentication material is valid, and the system clock is within its validity window.",
            "Lingran 服务端证书与配置的身份一致，认证材料有效，系统时钟处于证书有效期内。",
            "Compare the configured server identity with the certificate, renew expired authentication material, and synchronize the clock; never bypass certificate validation.",
            "核对配置的服务端身份与证书，续期已过期的认证材料并同步时钟；不要绕过证书校验。");
        AddCheck(c, "config.carrier-reachability",
            "Carrier reachability", "carrier 可达性",
            "The configured Lingran carrier endpoint has a bounded, reachable path and its current connection is ready for tunnel traffic.",
            "配置的 Lingran carrier endpoint 存在有界且可达的路径，当前连接已可承载隧道流量。",
            "Check the endpoint name, port, and bypass route, look for a current carrier address, then reconnect or switch only as the policy allows.",
            "检查 endpoint 的主机名、端口与绕过路由，查找当前 carrier 地址，再按策略允许的方式重连或切换。");
        AddCheck(c, "config.local-ports-acl",
            "Local ports and ACL", "本地端口与 ACL",
            "The local proxy listeners are bound as intended and their access control lists admit only the expected local users or processes.",
            "本地代理监听端口按预期绑定，其访问控制列表只允许预期的本地用户或进程。",
            "Bind the local proxy ports to loopback, tighten the listener ACL, stop the conflicting process, and verify the ports are not reachable from the external interface.",
            "将本地代理端口绑定到回环地址，收紧监听 ACL，停止冲突进程，并确认这些端口无法从外部接口访问。");
        AddCheck(c, "config.system-proxy",
            "System proxy settings", "系统代理设置",
            "System proxy settings point to the intended local proxy or remain disabled, with no stale or bypassing configuration left behind.",
            "系统代理设置指向预期的本地代理或保持关闭，没有遗留的过期或绕过配置。",
            "Preview the system proxy change, snapshot the previous settings, apply only the confirmed value, and restore the snapshot if the proxy is unavailable.",
            "预览系统代理变更，备份原设置，只应用用户确认的值；代理不可用时从备份恢复。");
        AddCheck(c, "config.firewall-cleanup",
            "Firewall and cleanup log", "防火墙与清理记录",
            "Firewall rules and owned cleanup records are consistent, minimal, and contain no stale entries from previous runs.",
            "防火墙规则与本应用拥有的清理记录一致且最小化，不包含上次运行遗留的条目。",
            "Remove only rules recorded as owned by this application after previewing them, then rebuild the cleanup records from the active configuration.",
            "预览后只移除记录为本应用拥有的规则，再根据当前配置重建清理记录。");
        AddCheck(c, "config.data-integrity",
            "Data version, disk space and update signature", "数据版本、磁盘空间与更新签名",
            "The data store has sufficient free space, its version is supported, and any pending update has a valid signature for the pinned publisher.",
            "数据存储有足够可用空间，版本受支持，且待安装更新的签名对固定发布者有效。",
            "Free space in the controlled data directory, keep the supported data version, and reject an update whose signature cannot be verified; retry the signed package only.",
            "释放受控数据目录的空间，保留受支持的数据版本；拒绝无法验证签名的更新，仅重试已签名的安装包。");

        AddCheck(c, "net.interface-route",
            "Physical interface and routes", "物理接口与路由",
            "A physical interface is up, has a usable address and default route, and the next hop is reachable.",
            "物理接口处于启用状态，有可用地址和默认路由，且下一跳可达。",
            "Bring up the intended interface, renew its address lease, restore a valid default route, and retest before changing tunnel settings.",
            "启用预期接口，续租地址，恢复有效的默认路由，然后在调整隧道设置前重新检测。");
        AddCheck(c, "net.tun-split-route",
            "TUN and split routes", "TUN 与 split 路由",
            "TUN traffic and split routes cover exactly the configured destinations without routing loops or unrelated capture.",
            "TUN 流量与 split 路由恰好覆盖配置的目的地，无环路，也不劫持无关流量。",
            "Compare active routes with the intended split list, fix overlaps or missing prefixes, and preview the route replacement with its rollback before applying it.",
            "将当前路由与预期 split 列表对比，修复重叠或缺失前缀；应用前预览路由替换及回滚方案。");
        AddCheck(c, "net.dns-encrypted-response",
            "Encrypted DNS responses", "DNS 加密与响应",
            "Queries sent through the configured encrypted resolver receive a valid, non-truncated response over the authenticated channel.",
            "通过配置的加密解析器发出的查询在已认证的通道上收到有效且未截断的响应。",
            "Repair the encrypted DNS channel and its certificate chain, check the resolver address, and keep plaintext fallback disabled while it is unavailable.",
            "修复加密 DNS 通道及证书链，检查解析器地址，在不可用期间保持明文回落关闭。");
        AddCheck(c, "net.dns-leak",
            "DNS pollution and leaks", "DNS 污染与泄漏",
            "Repeated controlled comparisons against trusted controls (verified encrypted or verified local) show resolver-level interception or a policy leak on this network.",
            "针对可信对照（经验证的加密解析器或本地解析器）的多次受控比较显示，此网络存在解析器层面的劫持或策略泄漏。",
            "Review the fixed-vector evidence and resolver metadata, verify the trusted control, and route DNS through the verified tunnel; do not change policy from a single anomaly.",
            "复核固定向量的证据与解析器元数据，确认可信对照，并让 DNS 经已校验的隧道解析；不要凭单个异常更改策略。");
        AddCheck(c, "net.ipv4-egress-geo",
            "IPv4 egress and geography", "IPv4 出口与地理",
            "The observed IPv4 egress matches the expected exit region for the selected policy.",
            "实际观测到的 IPv4 出口符合所选策略预期的出口地区。",
            "Confirm the expected exit region, inspect the current route and tunnel, and choose another verified carrier only after reviewing the mismatch.",
            "确认预期出口地区，检查当前路由与隧道；复核不匹配后再选择另一个已验证的 carrier。");
        AddCheck(c, "net.ipv6-bypass",
            "IPv6 and routing bypass", "IPv6 与路由旁路",
            "IPv6 is blocked or routed entirely through the verified tunnel, with no native IPv6 path outside policy.",
            "IPv6 已被阻断，或完全经已校验的隧道路由，不存在策略之外的原生 IPv6 路径。",
            "Disable the native IPv6 path on the interface or route it through the verified tunnel, then confirm no outside IPv6 route remains; do not rely on a single UI switch.",
            "在接口上关闭原生 IPv6 路径或将其路由进已校验隧道，再确认没有遗留的策略外 IPv6 路由；不要只依赖一个界面开关。");
        AddCheck(c, "net.webrtc-stun",
            "WebRTC and STUN", "WebRTC 与 STUN",
            "WebRTC and STUN traffic in scope cannot use an outside-policy path, and the policy queue blocks it by default.",
            "范围内的 WebRTC 与 STUN 流量无法经策略外路径，策略队列默认阻断。",
            "Block WebRTC and STUN outside the verified tunnel, confirm browser policy and the egress adapter both fail closed, and keep the strict policy active for these categories.",
            "在已校验隧道之外阻断 WebRTC 与 STUN，确认真实浏览器策略与出口适配器都失败关闭，并对这些类别保持严格策略。");
        AddCheck(c, "net.tcp-tls",
            "TCP, TLS certificate and clock", "TCP/TLS 证书与时钟",
            "A bounded TCP connection to the intended target completes a TLS handshake whose certificate and validity window validate.",
            "到预期目标的有界 TCP 连接完成 TLS 握手，证书及其有效期校验通过。",
            "Check routing and the target port for TCP, repair certificate trust or synchronization for TLS, and do not disable verification to make the probe pass.",
            "检查到达目标的 TCP 路由与端口；TLS 问题请修复证书信任或时间同步，不要为了让探针通过而关闭校验。");
        AddCheck(c, "net.quic-udp",
            "QUIC and UDP", "QUIC 与 UDP",
            "A bounded QUIC or UDP exchange to the intended target receives a valid response, or the configured fallback is explicitly active.",
            "到预期目标的有界 QUIC 或 UDP 交换收到有效响应，或已明确启用配置的回退。",
            "Check the UDP path and target port; if UDP is blocked, use the explicitly configured TLS-TCP fallback rather than silently downgrading the carrier.",
            "检查 UDP 路径与目标端口；若 UDP 被封，使用明确配置的 TLS-TCP 回退，而不是静默降级 carrier。");
        AddCheck(c, "net.udp-blocked-tls-tcp",
            "TLS-TCP fallback when UDP is blocked", "UDP 被封时的 TLS-TCP",
            "When UDP is blocked, the configured TLS-TCP fallback is reachable, authenticated, and its use is recorded rather than silent.",
            "UDP 被封时，配置的 TLS-TCP 回退可达且已认证，其启用会被记录而非静默发生。",
            "Verify the fallback target and its reachability, then trigger the configured TLS-TCP only after confirmation and record why it was selected.",
            "验证回退目标及其可达性，确认后再启用配置的 TLS-TCP，并记录选择它的原因。");
        AddCheck(c, "net.mtu-fragment",
            "MTU and fragmentation", "MTU 与分片",
            "The path supports the configured MTU without fragmentation that breaks the connection, and a lower probe size is reported separately.",
            "路径支持配置的 MTU，不会出现破坏连接的分片；较小的探测大小会单独报告。",
            "Lower the tunnel MTU to the largest verified size, keep probe payloads bounded, and retest after the confirmed change rather than guessing a value.",
            "将隧道 MTU 降到经验证的最大值，保持探测载荷有界，并在确认的变更后复测，而不是猜测数值。");
        AddCheck(c, "net.latency-loss-jitter",
            "Latency, loss and jitter", "丢包、延迟与抖动",
            "Bounded samples meet the configured latency, loss, and jitter thresholds for the target.",
            "有界采样满足针对目标配置的延迟、丢包与抖动阈值。",
            "Repeat the bounded sample on the same network, inspect carrier and queue health, and switch according to policy only after enough samples exist; report small samples as insufficient.",
            "在同一网络重复有界采样，检查 carrier 与队列状态；只有样本足够后才按策略切换，小样本必须报告为不足。");
        AddCheck(c, "net.local-proxy",
            "Local SOCKS and HTTP proxy", "本地代理 SOCKS/HTTP",
            "The local SOCKS and HTTP proxy listeners accept a bounded test request and use the expected outbound path.",
            "本地 SOCKS 与 HTTP 代理监听端口接受有界测试请求，并使用预期的出站路径。",
            "Confirm the listeners are on loopback with the correct ports and ACL, restart only the owned proxy service, and re-test both protocols.",
            "确认监听位于回环地址、端口与 ACL 正确，只重启本应用拥有的代理服务，并重新测试两种协议。");
        AddCheck(c, "net.lan-sharing",
            "LAN sharing, source authentication and NAT return", "LAN 共享、来源认证与 NAT 回程",
            "LAN sharing admits only authenticated sources and return traffic follows the configured NAT path.",
            "LAN 共享只允许已认证来源，回程流量遵循配置的 NAT 路径。",
            "Restrict sharing to the intended subnet and authenticated clients, check the NAT return path, and disable sharing if either check cannot be verified.",
            "将共享限制到预期子网和已认证客户端，检查 NAT 回程路径；任一项无法验证时关闭共享。");
    }

    private static void AddCheck(DiagnosticMessageCatalog c, string id, string enTitle, string zhTitle, string enClaim, string zhClaim, string enRemediation, string zhRemediation)
    {
        c.Add($"check.{id}.title", enTitle, zhTitle);
        c.Add($"check.{id}.claim", enClaim, zhClaim);
        c.Add($"check.{id}.remediation", enRemediation, zhRemediation);
    }
}
