namespace TsubasaSharp.Desktop.Core.Localization;

/// <summary>Paired display copy for every public configuration diagnostic code.</summary>
/// <remarks>
/// These strings are presentation only. Core validation diagnostics remain the source of
/// the code, path and original detail; no input value is ever included in the catalog.
/// </remarks>
public static class ConfigDiagnosticTextCatalog
{
    /// <summary>Maps each config.* code to its English and Simplified Chinese explanation.</summary>
    public static IReadOnlyDictionary<string, LocalizedText> Texts { get; } = Create();

    private static Dictionary<string, LocalizedText> Create() => new(StringComparer.Ordinal)
    {
        ["config.invalid_json"] = new("The JSON document is malformed.", "JSON 文档格式错误。"),
        ["config.json_depth_exceeded"] = new("The JSON document exceeds the maximum nesting depth.", "JSON 文档超过最大嵌套深度。"),
        ["config.document_too_large"] = new("The document exceeds the maximum allowed UTF-8 size.", "文档超过允许的最大 UTF-8 大小。"),
        ["config.expected_object"] = new("Expected a JSON object.", "此处应为 JSON 对象。"),
        ["config.missing_field"] = new("A required field is missing.", "缺少必填字段。"),
        ["config.unknown_field"] = new("The field is not recognized by schema version 1.", "架构版本 1 无法识别该字段。"),
        ["config.duplicate_field"] = new("The field appears more than once.", "该字段出现了多次。"),
        ["config.invalid_type"] = new("The value has the wrong JSON type.", "值的 JSON 类型不正确。"),
        ["config.invalid_enum"] = new("The value is not one of the allowed options.", "该值不在允许的选项中。"),
        ["config.missing_version"] = new("The required schema version field is missing.", "缺少必需的架构版本字段。"),
        ["config.invalid_version"] = new("The schema version must be the integer 1.", "架构版本必须是整数 1。"),
        ["config.legacy_version"] = new("Legacy configuration versions cannot be imported and are not migrated.", "旧版配置无法导入，也不会自动迁移。"),
        ["config.unsupported_version"] = new("This schema version is not supported; only version 1 is accepted.", "不支持此架构版本；仅接受版本 1。"),
        ["config.empty_string"] = new("The value must not be empty or whitespace.", "该值不能为空或仅含空白。"),
        ["config.string_too_long"] = new("The value exceeds its maximum length.", "该值超过最大长度。"),
        ["config.invalid_text"] = new("The text contains characters that are not allowed.", "文本包含不允许的字符。"),
        ["config.invalid_identifier"] = new("The identifier must match the allowed ASCII identifier format and length.", "标识符必须符合允许的 ASCII 标识符格式与长度。"),
        ["config.invalid_hostname"] = new("The value is not a valid host name.", "该值不是有效的主机名。"),
        ["config.invalid_ip_address"] = new("The value is not a valid IP address literal.", "该值不是有效的 IP 地址字面量。"),
        ["config.invalid_port"] = new("The port must be an integer from 1 to 65535.", "端口必须是 1 到 65535 的整数。"),
        ["config.invalid_cidr"] = new("The value is not a valid CIDR prefix.", "该值不是有效的 CIDR 前缀。"),
        ["config.invalid_url"] = new("The URL is not an absolute HTTPS URL with a host.", "该 URL 不是包含主机的绝对 HTTPS URL。"),
        ["config.insecure_url"] = new("The URL must use HTTPS.", "URL 必须使用 HTTPS。"),
        ["config.url_userinfo_forbidden"] = new("The URL must not contain user information.", "URL 不得包含用户信息。"),
        ["config.url_component_not_allowed"] = new("The URL must not contain a query or fragment.", "URL 不得包含查询或片段。"),
        ["config.restricted_network_target"] = new("The mirror target must be a public internet host, not a local, private or metadata address.", "镜像目标必须是公共互联网主机，不能是本地、私有或元数据地址。"),
        ["config.invalid_email"] = new("The value is not a valid contact email address.", "该值不是有效的联系邮箱地址。"),
        ["config.invalid_language"] = new("The value is not a valid language tag.", "该值不是有效的语言标记。"),
        ["config.path_not_absolute"] = new("The path must be absolute.", "路径必须是绝对路径。"),
        ["config.invalid_path"] = new("The path is not valid.", "路径无效。"),
        ["config.list_too_short"] = new("The list has fewer items than required.", "列表项数少于要求。"),
        ["config.list_too_long"] = new("The list exceeds its maximum item count.", "列表项数超过上限。"),
        ["config.duplicate_value"] = new("The same value appears more than once.", "同一值出现了多次。"),
        ["config.duplicate_id"] = new("The identifier is already used by another item.", "该标识符已被另一个条目使用。"),
        ["config.out_of_range"] = new("The number is outside its allowed range.", "数值超出允许范围。"),
        ["config.required_field"] = new("A required value is missing.", "缺少必需的值。"),
        ["config.reference_not_found"] = new("The referenced identifier does not exist.", "引用的标识符不存在。"),
        ["config.option_not_allowed"] = new("The option is not allowed in this context.", "此上下文中不允许该选项。"),
        ["config.listen_port_conflict"] = new("Two listeners conflict on the same address and port.", "两个监听器在同一地址和端口上冲突。"),
        ["config.quic_stream_listener_mismatch"] = new("The HTTP/3 exit profile requires quicStream.bind and port to match one configured listener.", "HTTP/3 出口配置要求 quicStream.bind 与端口匹配一个已配置的监听器。"),
        ["config.port_conflict"] = new("The local proxy and LAN share ports conflict.", "本地代理与局域网共享端口冲突。"),
        ["config.self_signed_risk_not_acknowledged"] = new("A self-signed certificate requires acknowledgeRisk to be true.", "使用自签名证书需要将 acknowledgeRisk 设为 true。"),
        ["config.acme_terms_not_agreed"] = new("ACME requires agreeing to the terms of service.", "ACME 需要同意服务条款。"),
        ["config.acme_issuance_not_enabled"] = new("ACME issuance is not enabled for this section.", "此配置段未启用 ACME 签发。"),
        ["config.acme_challenge_required"] = new("ACME requires a challenge method.", "ACME 需要指定质询方式。"),
        ["config.acme_dns_provider_required"] = new("ACME DNS-01 requires a DNS provider.", "ACME DNS-01 需要 DNS 提供商。"),
        ["config.acme_dns_credential_required"] = new("ACME DNS-01 requires a DNS credential reference.", "ACME DNS-01 需要 DNS 凭据引用。"),
        ["config.cover_section_required"] = new("The cover section for the selected mode is missing.", "缺少所选模式对应的 cover 配置段。"),
        ["config.cover_section_not_allowed"] = new("The cover section does not match the selected mode.", "cover 配置段与所选模式不匹配。"),
        ["config.lan_share_unauthenticated_risk_not_acknowledged"] = new("Unauthenticated LAN sharing requires acknowledgeUnauthenticatedRisk to be true.", "未认证的局域网共享需要将 acknowledgeUnauthenticatedRisk 设为 true。"),
        ["config.lan_share_sources_required"] = new("An enabled LAN share bound beyond loopback requires allowedSources.", "已启用的局域网共享若绑定到环回之外，需要 allowedSources。"),
        ["config.tun_routes_required"] = new("Split TUN mode requires at least one route.", "分流 TUN 模式至少需要一条路由。"),
        ["config.tun_routes_not_allowed"] = new("TUN routes are not allowed in this mode.", "此模式不允许 TUN 路由。"),
        ["config.tun_ipv6_route_requires_ipv6"] = new("An IPv6 TUN route requires includeIpv6 to be true.", "IPv6 TUN 路由需要将 includeIpv6 设为 true。"),
        ["config.dns_custom_settings_not_allowed"] = new("Custom DNS settings are not allowed when DNS mode is system.", "DNS 模式为 system 时不允许自定义 DNS 设置。"),
        ["config.fake_ip_prefixes_required"] = new("Enabled Fake-IP requires at least one prefix.", "启用 Fake-IP 时至少需要一个前缀。"),
        ["config.fake_ip_prefixes_not_allowed"] = new("Fake-IP prefixes are not allowed while Fake-IP is disabled.", "Fake-IP 禁用时不允许设置 Fake-IP 前缀。"),
        ["config.manual_selector_required"] = new("Manual selection requires manualNodeId.", "手动选择需要 manualNodeId。"),
        ["config.manual_selector_not_allowed"] = new("manualNodeId is only allowed with the manual selector.", "仅在手动选择器下允许 manualNodeId。"),
        ["config.external_reference_required"] = new("Exactly one of path or secret is required.", "path 或 secret 中必须且只能设置一个。"),
        ["config.external_reference_conflict"] = new("Only one of path or secret may be set.", "path 与 secret 只能设置一个。"),
        ["config.local_proxy_bind_not_loopback"] = new("The local proxy bind address must be loopback.", "本地代理绑定地址必须是环回地址。"),
        ["config.invalid_secret_name"] = new("The secret name must be a non-empty, trimmed single-line value within the allowed length.", "密钥名称必须是非空、去除首尾空白的单行值，且不超过允许长度。"),
        ["config.redacted_document"] = new("Redacted output is for display only and cannot be imported as a configuration document.", "脱敏输出仅供显示，不能作为配置文档导入。"),
    };
}
