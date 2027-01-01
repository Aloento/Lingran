using System.Buffers;
using System.Collections.Immutable;
using System.Text;
using System.Text.Json;

namespace Lingran.Config;

/// <summary>Canonical, deterministic UTF-8 JSON writers for valid v1 models.</summary>
internal static class ConfigJsonWriter
{
    private static readonly JsonWriterOptions WriterOptions = new()
    {
        Indented = true,
        NewLine = "\n",
    };

    public static string WriteServer(ServerConfig config, bool redacted)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, WriterOptions))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", config.Version);
            if (redacted)
            {
                writer.WriteBoolean("redacted", true);
            }

            WriteStringArray(writer, "domains", config.Domains);
            writer.WritePropertyName("listeners");
            writer.WriteStartArray();
            foreach (var listener in Enumerate(config.Listeners))
            {
                WriteListener(writer, listener);
            }

            writer.WriteEndArray();
            writer.WritePropertyName("certificate");
            WriteCertificate(writer, config.Certificate, redacted);
            writer.WritePropertyName("cover");
            WriteCover(writer, config.Cover);
            if (config.QuicStream is not null)
            {
                writer.WritePropertyName("quicStream");
                WriteServerQuicStream(writer, config.QuicStream);
            }
            if (config.L3 is not null)
            {
                writer.WritePropertyName("l3");
                WriteServerL3(writer, config.L3);
            }

            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan) + "\n";
    }

    public static string WriteClient(ClientConfig config, bool redacted)
    {
        var buffer = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(buffer, WriterOptions))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", config.Version);
            if (redacted)
            {
                writer.WriteBoolean("redacted", true);
            }

            writer.WritePropertyName("localProxy");
            WriteLocalProxy(writer, config.LocalProxy);
            writer.WritePropertyName("nodes");
            writer.WriteStartArray();
            foreach (var node in Enumerate(config.Nodes))
            {
                WriteNode(writer, node, redacted);
            }

            writer.WriteEndArray();
            writer.WritePropertyName("pools");
            writer.WriteStartArray();
            foreach (var pool in Enumerate(config.Pools))
            {
                WritePool(writer, pool);
            }

            writer.WriteEndArray();
            writer.WritePropertyName("policy");
            WritePolicy(writer, config.Policy);
            writer.WritePropertyName("dns");
            WriteDns(writer, config.Dns);
            writer.WritePropertyName("tun");
            WriteTun(writer, config.Tun);
            writer.WritePropertyName("systemProxy");
            WriteSystemProxy(writer, config.SystemProxy);
            writer.WritePropertyName("lanShare");
            WriteLanShare(writer, config.LanShare);
            if (config.QuicStream is not null)
            {
                writer.WritePropertyName("quicStream");
                WriteClientQuicStream(writer, config.QuicStream);
            }
            if (config.L3 is not null)
            {
                writer.WritePropertyName("l3");
                WriteClientL3(writer, config.L3);
            }
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(buffer.WrittenSpan) + "\n";
    }

    private static IEnumerable<T> Enumerate<T>(ImmutableArray<T> values) =>
        values.IsDefault ? Enumerable.Empty<T>() : values;

    private static void WriteStringArray(Utf8JsonWriter writer, string name, ImmutableArray<string> values)
    {
        writer.WritePropertyName(name);
        writer.WriteStartArray();
        foreach (var value in Enumerate(values))
        {
            writer.WriteStringValue(value);
        }

        writer.WriteEndArray();
    }

    private static void WriteListener(Utf8JsonWriter writer, ListenerConfig? listener)
    {
        if (listener is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("id", listener.Id);
        writer.WriteString("bind", listener.Bind);
        writer.WriteNumber("port", listener.Port);
        writer.WriteEndObject();
    }

    private static void WriteServerQuicStream(Utf8JsonWriter writer, ServerQuicStreamConfig quicStream)
    {
        writer.WriteStartObject();
        writer.WriteString("profile", WriteQuicStreamProfile(quicStream.Profile));
        if (quicStream.TlsBackend != QuicStreamTlsBackend.Auto)
            writer.WriteString("tlsBackend", WriteQuicStreamTlsBackend(quicStream.TlsBackend));
        if (quicStream.TcpFallback)
            writer.WriteBoolean("tcpFallback", true);
        writer.WriteString("bind", quicStream.Bind);
        writer.WriteNumber("port", quicStream.Port);
        writer.WriteString("tokenStoreDirectory", quicStream.TokenStoreDirectory);
        writer.WritePropertyName("allow");
        WriteAllowRules(writer, quicStream.Allow);
        if (quicStream.UdpExit is not null)
        {
            writer.WritePropertyName("udpExit");
            writer.WriteStartObject();
            writer.WritePropertyName("allow");
            WriteAllowRules(writer, quicStream.UdpExit.Allow);
            writer.WriteNumber("socketReceiveBufferBytes", quicStream.UdpExit.SocketReceiveBufferBytes);
            writer.WriteEndObject();
        }
        writer.WriteNumber("streamReceiveWindowBytes", quicStream.StreamReceiveWindowBytes);
        writer.WriteNumber("streamReceiveBufferBytes", quicStream.StreamReceiveBufferBytes);
        if (quicStream.TlsTcpFlowWindowBytes != ConfigDefaults.TlsTcpFlowWindowBytes)
            writer.WriteNumber("tlsTcpFlowWindowBytes", quicStream.TlsTcpFlowWindowBytes);
        writer.WriteNumber("connectionFlowControlWindowBytes", quicStream.ConnectionFlowControlWindowBytes);
        writer.WriteNumber("receiveWindowBudgetBytes", quicStream.ReceiveWindowBudgetBytes);
        writer.WriteString("congestionControl", WriteCongestionControl(quicStream.CongestionControl));
        if (quicStream.BbrInflightGain is double bbrInflightGain)
            writer.WriteNumber("bbrInflightGain", bbrInflightGain);
        writer.WriteNumber("maxConcurrentSessions", quicStream.MaxConcurrentSessions);
        writer.WriteNumber("maxConcurrentFlowsPerConnection", quicStream.MaxConcurrentFlowsPerConnection);
        writer.WriteNumber("maxConcurrentFlows", quicStream.MaxConcurrentFlows);
        if (!quicStream.Fec.Equals(new QuicStreamFecConfig()))
        {
            writer.WritePropertyName("fec");
            WriteQuicStreamFec(writer, quicStream.Fec);
        }
        if (!quicStream.UdpFec.Equals(new QuicStreamUdpFecConfig()))
        {
            writer.WritePropertyName("udpFec");
            WriteQuicStreamUdpFec(writer, quicStream.UdpFec);
        }
        writer.WriteEndObject();
    }

    private static void WriteClientQuicStream(Utf8JsonWriter writer, ClientQuicStreamConfig quicStream)
    {
        writer.WriteStartObject();
        writer.WriteString("profile", WriteQuicStreamProfile(quicStream.Profile));
        if (quicStream.TlsBackend != QuicStreamTlsBackend.Auto)
            writer.WriteString("tlsBackend", WriteQuicStreamTlsBackend(quicStream.TlsBackend));
        if (quicStream.LookProfile != QuicStreamLookProfile.Default)
            writer.WriteString("lookProfile", WriteQuicStreamLookProfile(quicStream.LookProfile));
        if (quicStream.LookProfile != QuicStreamLookProfile.U2Look)
        {
            writer.WriteNumber("streamReceiveWindowBytes", quicStream.StreamReceiveWindowBytes);
            writer.WriteNumber("streamReceiveBufferBytes", quicStream.StreamReceiveBufferBytes);
            writer.WriteNumber("connectionFlowControlWindowBytes", quicStream.ConnectionFlowControlWindowBytes);
        }
        if (quicStream.TlsTcpFlowWindowBytes != ConfigDefaults.TlsTcpFlowWindowBytes)
            writer.WriteNumber("tlsTcpFlowWindowBytes", quicStream.TlsTcpFlowWindowBytes);
        writer.WriteString("congestionControl", WriteCongestionControl(quicStream.CongestionControl));
        if (quicStream.BbrInflightGain is double bbrInflightGain)
            writer.WriteNumber("bbrInflightGain", bbrInflightGain);
        if (quicStream.TcpFallback)
            writer.WriteBoolean("tcpFallback", true);
        writer.WriteBoolean("enableDatagrams", quicStream.EnableDatagrams);
        if (!quicStream.Fec.Equals(new QuicStreamFecConfig()))
        {
            writer.WritePropertyName("fec");
            WriteQuicStreamFec(writer, quicStream.Fec);
        }
        if (!quicStream.UdpFec.Equals(new QuicStreamUdpFecConfig()))
        {
            writer.WritePropertyName("udpFec");
            WriteQuicStreamUdpFec(writer, quicStream.UdpFec);
        }
        writer.WriteEndObject();
    }

    private static void WriteQuicStreamFec(Utf8JsonWriter writer, QuicStreamFecConfig fec)
    {
        writer.WriteStartObject();
        writer.WriteBoolean("enabled", fec.Enabled);
        writer.WriteBoolean("tcpFec", fec.TcpFec);
        writer.WriteBoolean("udpFec", fec.UdpFec);
        writer.WriteNumber("maxBlockK", fec.MaxBlockK);
        writer.WriteNumber("maxParityR", fec.MaxParityR);
        writer.WriteNumber("maxSymbolBytes", fec.MaxSymbolBytes);
        writer.WriteNumber("blockFlushMs", fec.BlockFlushMs);
        writer.WriteNumber("targetResidual", fec.TargetResidual);
        writer.WriteNumber("maxOverheadRatio", fec.MaxOverheadRatio);
        writer.WriteNumber("reportIntervalMs", fec.ReportIntervalMs);
        writer.WriteBoolean("harqEnabled", fec.HarqEnabled);
        writer.WriteBoolean("directRetransmitEnabled", fec.DirectRetransmitEnabled);
        writer.WriteNumber("flowWindowBytes", fec.FlowWindowBytes);
        writer.WriteNumber("connectionWindowBytes", fec.ConnectionWindowBytes);
        writer.WriteNumber("maxBlocksAhead", fec.MaxBlocksAhead);
        writer.WriteBoolean("allowPlainFallback", fec.AllowPlainFallback);
        writer.WriteEndObject();
    }

    private static void WriteQuicStreamUdpFec(Utf8JsonWriter writer, QuicStreamUdpFecConfig udpFec)
    {
        writer.WriteStartObject();
        writer.WriteBoolean("enabled", udpFec.Enabled);
        writer.WriteString("mode", udpFec.Mode switch
        {
            QuicStreamUdpFecMode.Tail => "tail",
            QuicStreamUdpFecMode.Block => "block",
            QuicStreamUdpFecMode.Both => "both",
            _ => "tail",
        });
        writer.WriteNumber("smallDatagramBytes", udpFec.SmallDatagramBytes);
        writer.WriteNumber("smallMaxPacketsPerSecond", udpFec.SmallMaxPacketsPerSecond);
        writer.WriteNumber("tailMinLoss", udpFec.TailMinLoss);
        writer.WriteBoolean("allowPlainFallback", udpFec.AllowPlainFallback);
        writer.WriteNumber("maxBlockK", udpFec.MaxBlockK);
        writer.WriteNumber("maxParityR", udpFec.MaxParityR);
        writer.WriteNumber("maxSymbolBytes", udpFec.MaxSymbolBytes);
        writer.WriteNumber("blockFlushMs", udpFec.BlockFlushMs);
        writer.WriteNumber("targetResidual", udpFec.TargetResidual);
        writer.WriteNumber("maxOverheadRatio", udpFec.MaxOverheadRatio);
        writer.WriteNumber("reportIntervalMs", udpFec.ReportIntervalMs);
        writer.WriteNumber("flowWindowBytes", udpFec.FlowWindowBytes);
        writer.WriteNumber("connectionWindowBytes", udpFec.ConnectionWindowBytes);
        writer.WriteNumber("maxBlocksAhead", udpFec.MaxBlocksAhead);
        writer.WriteEndObject();
    }

    private static void WriteClientL3(Utf8JsonWriter writer, ClientL3Config l3)
    {
        writer.WriteStartObject();
        writer.WriteString("nodeId", l3.NodeId);
        writer.WriteNumber("port", l3.Port);
        writer.WritePropertyName("capture");
        writer.WriteStartObject();
        writer.WriteString("mode", l3.Capture.Mode == L3ClientCaptureMode.Full ? "full" : "split");
        WriteStringArray(writer, "routes", l3.Capture.Routes);
        writer.WriteEndObject();
        if (l3.InterfaceName is not null) writer.WriteString("interfaceName", l3.InterfaceName);
        writer.WriteNumber("requestedMtu", l3.RequestedMtu);
        writer.WriteNumber("captureTable", l3.CaptureTable);
        writer.WriteNumber("bypassRuleBasePriority", l3.BypassRuleBasePriority);
        writer.WriteNumber("dispatchRulePriority", l3.DispatchRulePriority);
        writer.WriteEndObject();
    }

    private static void WriteServerL3(Utf8JsonWriter writer, ServerL3Config l3)
    {
        writer.WriteStartObject();
        writer.WriteString("bind", l3.Bind);
        writer.WriteNumber("port", l3.Port);
        writer.WriteString("tokenStoreDirectory", l3.TokenStoreDirectory);
        writer.WritePropertyName("allow");
        writer.WriteStartArray();
        foreach (var rule in Enumerate(l3.Allow))
        {
            writer.WriteStartObject();
            writer.WriteString("cidr", rule.Cidr);
            WriteStringArray(writer, "protocols", rule.Protocols);
            writer.WritePropertyName("ports");
            writer.WriteStartArray();
            foreach (var port in Enumerate(rule.Ports)) writer.WriteNumberValue(port);
            writer.WriteEndArray();
            writer.WriteBoolean("anyPorts", rule.AnyPorts);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        writer.WriteString("egressInterface", l3.EgressInterface);
        writer.WriteString("stateDirectory", l3.StateDirectory);
        if (l3.TunName is not null) writer.WriteString("tunName", l3.TunName);
        if (l3.PfAnchorName is not null) writer.WriteString("pfAnchorName", l3.PfAnchorName);
        writer.WriteString("nftTableName", l3.NftTableName);
        writer.WriteNumber("routeTable", l3.RouteTable);
        writer.WriteNumber("rulePriority", l3.RulePriority);
        writer.WriteBoolean("includeIpv6", l3.IncludeIpv6);
        writer.WriteString("ipv4Pool", l3.Ipv4Pool);
        writer.WriteString("ipv4Gateway", l3.Ipv4Gateway);
        if (l3.Ipv6Pool is not null) writer.WriteString("ipv6Pool", l3.Ipv6Pool);
        if (l3.Ipv6Gateway is not null) writer.WriteString("ipv6Gateway", l3.Ipv6Gateway);
        writer.WriteNumber("maxSessions", l3.MaxSessions);
        writer.WriteNumber("mtu", l3.Mtu);
        writer.WriteNumber("ttlSeconds", l3.TtlSeconds);
        if (l3.IpCommandPath is not null) writer.WriteString("ipCommandPath", l3.IpCommandPath);
        if (l3.NftCommandPath is not null) writer.WriteString("nftCommandPath", l3.NftCommandPath);
        if (l3.WinDivertDllDirectory is not null) writer.WriteString("winDivertDllDirectory", l3.WinDivertDllDirectory);
        if (l3.WinDivertExternalIpv4 is not null) writer.WriteString("winDivertExternalIpv4", l3.WinDivertExternalIpv4);
        if (l3.WinDivertExternalIpv6 is not null) writer.WriteString("winDivertExternalIpv6", l3.WinDivertExternalIpv6);
        writer.WriteNumber("winDivertUdpIdleSeconds", l3.WinDivertUdpIdleSeconds);
        writer.WriteNumber("winDivertTcpIdleSeconds", l3.WinDivertTcpIdleSeconds);
        writer.WriteNumber("winDivertIcmpIdleSeconds", l3.WinDivertIcmpIdleSeconds);
        writer.WriteNumber("winDivertPortRangeStart", l3.WinDivertPortRangeStart);
        writer.WriteNumber("winDivertPortRangeEnd", l3.WinDivertPortRangeEnd);
        writer.WriteNumber("winDivertWfpSublayerWeight", l3.WinDivertWfpSublayerWeight);
        writer.WriteEndObject();
    }

    private static string WriteCongestionControl(QuicStreamCongestionControl algorithm) => algorithm switch
    {
        QuicStreamCongestionControl.Cubic => "cubic",
        QuicStreamCongestionControl.Bbr => "bbr",
        _ => algorithm.ToString(),
    };

    private static string WriteQuicStreamProfile(QuicStreamProfile profile) => profile switch
    {
        QuicStreamProfile.LegacyV0 => "legacyV0",
        QuicStreamProfile.Http3Exit => "http3Exit",
        QuicStreamProfile.StreamCoreV1 => "streamCoreV1",
        QuicStreamProfile.TlsTcpV1 => "tlsTcpV1",
        _ => profile.ToString(),
    };

    private static string WriteQuicStreamTlsBackend(QuicStreamTlsBackend backend) => backend switch
    {
        QuicStreamTlsBackend.Auto => "auto",
        QuicStreamTlsBackend.Platform => "platform",
        QuicStreamTlsBackend.Portable => "portable",
        _ => backend.ToString(),
    };

    private static string WriteQuicStreamLookProfile(QuicStreamLookProfile lookProfile) => lookProfile switch
    {
        QuicStreamLookProfile.U2Look => "u2Look",
        _ => lookProfile.ToString(),
    };

    private static void WriteAllowRules(Utf8JsonWriter writer, ImmutableArray<ExitAllowRuleConfig> allow)
    {
        writer.WriteStartArray();
        foreach (var rule in Enumerate(allow))
        {
            writer.WriteStartObject();
            writer.WriteString("cidr", rule.Cidr);
            writer.WritePropertyName("ports");
            writer.WriteStartArray();
            foreach (var port in Enumerate(rule.Ports))
            {
                writer.WriteNumberValue(port);
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        writer.WriteEndArray();
    }

    private static void WriteCertificate(Utf8JsonWriter writer, CertificateConfig? certificate, bool redacted)
    {
        if (certificate is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("kind", certificate.Kind switch
        {
            CertificateKind.ManualPem => "manualPem",
            CertificateKind.ManualPfx => "manualPfx",
            CertificateKind.SelfSigned => "selfSigned",
            CertificateKind.Acme => "acme",
            _ => certificate.Kind.ToString(),
        });

        switch (certificate)
        {
            case ManualPemCertificateConfig pem:
                writer.WritePropertyName("certificate");
                WriteExternalReference(writer, pem.Certificate, redacted);
                writer.WritePropertyName("privateKey");
                WriteExternalReference(writer, pem.PrivateKey, redacted);
                if (pem.PrivateKeyPassword is not null)
                {
                    writer.WritePropertyName("privateKeyPassword");
                    WriteSecretReference(writer, pem.PrivateKeyPassword, redacted);
                }
                break;
            case ManualPfxCertificateConfig pfx:
                writer.WritePropertyName("file");
                WriteExternalReference(writer, pfx.File, redacted);
                if (pfx.Password is not null)
                {
                    writer.WritePropertyName("password");
                    WriteSecretReference(writer, pfx.Password, redacted);
                }
                break;
            case SelfSignedCertificateConfig selfSigned:
                writer.WriteBoolean("acknowledgeRisk", selfSigned.AcknowledgeRisk);
                break;
            case AcmeCertificateConfig acme:
                writer.WritePropertyName("account");
                WriteSecretReference(writer, acme.Account, redacted);
                writer.WriteString("directoryUrl", acme.DirectoryUrl);
                if (acme.ContactEmail is not null)
                {
                    writer.WriteString("contactEmail", acme.ContactEmail);
                }
                writer.WriteBoolean("termsOfServiceAgreed", acme.TermsOfServiceAgreed);
                writer.WriteBoolean("allowIssuance", acme.AllowIssuance);
                writer.WriteString("stateDirectory", acme.StateDirectory);
                writer.WritePropertyName("challenges");
                WriteAcmeChallenges(writer, acme.Challenges, redacted);
                writer.WritePropertyName("renewal");
                WriteAcmeRenewal(writer, acme.Renewal);
                break;
        }

        writer.WriteEndObject();
    }

    private static void WriteAcmeChallenges(Utf8JsonWriter writer, AcmeChallengeConfig? challenges, bool redacted)
    {
        if (challenges is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        if (challenges.Http01 is not null)
        {
            writer.WritePropertyName("http01");
            writer.WriteStartObject();
            writer.WriteString("bind", challenges.Http01.Bind);
            writer.WriteNumber("port", challenges.Http01.Port);
            writer.WriteEndObject();
        }
        if (challenges.TlsAlpn01 is not null)
        {
            writer.WritePropertyName("tlsAlpn01");
            writer.WriteStartObject();
            writer.WriteString("bind", challenges.TlsAlpn01.Bind);
            writer.WriteNumber("port", challenges.TlsAlpn01.Port);
            writer.WriteEndObject();
        }
        if (challenges.Dns01 is not null)
        {
            writer.WritePropertyName("dns01");
            writer.WriteStartObject();
            writer.WriteString("provider", challenges.Dns01.Provider switch
            {
                AcmeDnsProviderKind.Manual => "manual",
                AcmeDnsProviderKind.Cloudflare => "cloudflare",
                _ => challenges.Dns01.Provider.ToString(),
            });
            if (challenges.Dns01.Credential is not null)
            {
                writer.WritePropertyName("credential");
                WriteSecretReference(writer, challenges.Dns01.Credential, redacted);
            }
            writer.WriteEndObject();
        }
        writer.WriteEndObject();
    }

    private static void WriteAcmeRenewal(Utf8JsonWriter writer, AcmeRenewalConfig? renewal)
    {
        if (renewal is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteNumber("checkIntervalSeconds", renewal.CheckIntervalSeconds);
        writer.WriteNumber("renewBeforeFraction", renewal.RenewBeforeFraction);
        writer.WriteEndObject();
    }

    private static void WriteExternalReference(Utf8JsonWriter writer, ExternalReference? reference, bool redacted)
    {
        if (reference is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        if (reference.Path is not null)
        {
            writer.WriteString("path", reference.Path);
        }

        if (reference.Secret is not null)
        {
            writer.WritePropertyName("secret");
            WriteSecretReference(writer, reference.Secret, redacted);
        }

        writer.WriteEndObject();
    }

    private static void WriteSecretReference(Utf8JsonWriter writer, SecretReference? reference, bool redacted)
    {
        if (reference is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("kind", reference.Kind switch
        {
            SecretReferenceKind.Environment => "environment",
            SecretReferenceKind.File => "file",
            SecretReferenceKind.Store => "store",
            _ => reference.Kind.ToString(),
        });
        writer.WriteString("name", redacted ? SecretValue.Mask : reference.Name.HasValue ? reference.Name.Reveal() : string.Empty);
        writer.WriteEndObject();
    }

    private static void WriteCover(Utf8JsonWriter writer, CoverConfig? cover)
    {
        if (cover is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("mode", cover.Mode switch
        {
            CoverMode.Welcome => "welcome",
            CoverMode.Static => "static",
            CoverMode.Mirror => "mirror",
            _ => cover.Mode.ToString(),
        });
        switch (cover.Mode)
        {
            case CoverMode.Welcome:
                if (cover.Welcome is not null)
                {
                    writer.WritePropertyName("welcome");
                    WriteWelcome(writer, cover.Welcome);
                }
                break;
            case CoverMode.Static:
                if (cover.Static is not null)
                {
                    writer.WritePropertyName("static");
                    writer.WriteStartObject();
                    writer.WriteString("rootDirectory", cover.Static.RootDirectory);
                    writer.WriteEndObject();
                }
                break;
            case CoverMode.Mirror:
                if (cover.Mirror is not null)
                {
                    writer.WritePropertyName("mirror");
                    writer.WriteStartObject();
                    writer.WriteString("upstreamUrl", cover.Mirror.UpstreamUrl);
                    writer.WriteEndObject();
                }
                break;
        }

        writer.WriteEndObject();
    }

    private static void WriteWelcome(Utf8JsonWriter writer, WelcomeCoverConfig? welcome)
    {
        if (welcome is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        if (welcome.BrandName is not null)
        {
            writer.WriteString("brandName", welcome.BrandName);
        }

        if (welcome.Tagline is not null)
        {
            writer.WriteString("tagline", welcome.Tagline);
        }

        if (welcome.Description is not null)
        {
            writer.WriteString("description", welcome.Description);
        }

        if (welcome.ContactEmail is not null)
        {
            writer.WriteString("contactEmail", welcome.ContactEmail);
        }

        if (welcome.Language is not null)
        {
            writer.WriteString("language", welcome.Language);
        }

        writer.WriteEndObject();
    }

    private static void WriteLocalProxy(Utf8JsonWriter writer, LocalProxyConfig? localProxy)
    {
        if (localProxy is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("bind", localProxy.Bind);
        writer.WriteNumber("port", localProxy.Port);
        writer.WriteEndObject();
    }

    private static void WriteNode(Utf8JsonWriter writer, NodeConfig? node, bool redacted)
    {
        if (node is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("id", node.Id);
        if (node.Name is not null)
        {
            writer.WriteString("name", node.Name);
        }

        writer.WriteString("endpoint", node.Endpoint);
        if (node.ServerName is not null)
        {
            writer.WriteString("serverName", node.ServerName);
        }

        if (node.Credential is not null)
        {
            writer.WritePropertyName("credential");
            WriteSecretReference(writer, node.Credential, redacted);
        }

        writer.WriteEndObject();
    }

    private static void WritePool(Utf8JsonWriter writer, ExitPoolConfig? pool)
    {
        if (pool is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("id", pool.Id);
        WriteStringArray(writer, "members", pool.Members);
        writer.WriteString("selector", pool.Selector switch
        {
            ExitSelectorKind.Auto => "auto",
            ExitSelectorKind.Smart => "smart",
            ExitSelectorKind.Manual => "manual",
            ExitSelectorKind.Failover => "failover",
            ExitSelectorKind.LoadBalance => "loadBalance",
            _ => pool.Selector.ToString(),
        });
        if (pool.ManualNodeId is not null)
        {
            writer.WriteString("manualNodeId", pool.ManualNodeId);
        }

        writer.WriteEndObject();
    }

    private static void WritePolicy(Utf8JsonWriter writer, ClientPolicyConfig? policy)
    {
        if (policy is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("defaultPool", policy.DefaultPool);
        WriteStringArray(writer, "ruleSetIds", policy.RuleSetIds);
        if (policy.RulesVersion is { } rulesVersion)
        {
            writer.WriteNumber("rulesVersion", rulesVersion);
        }

        if (!policy.Rules.IsDefaultOrEmpty)
        {
            writer.WritePropertyName("rules");
            writer.WriteStartArray();
            foreach (var rule in policy.Rules)
            {
                WritePolicyRule(writer, rule);
            }

            writer.WriteEndArray();
        }

        writer.WriteEndObject();
    }

    private static void WritePolicyRule(Utf8JsonWriter writer, ClientPolicyRuleConfig rule)
    {
        writer.WriteStartObject();
        writer.WriteString("id", rule.Id);
        writer.WritePropertyName("match");
        WritePolicyRuleMatch(writer, rule.Match);
        writer.WriteString("action", rule.Action switch
        {
            ClientPolicyRuleAction.Block => "block",
            ClientPolicyRuleAction.Reject => "reject",
            ClientPolicyRuleAction.Route => "route",
            _ => rule.Action.ToString(),
        });
        if (rule.Pool is not null)
        {
            writer.WriteString("pool", rule.Pool);
        }

        writer.WriteEndObject();
    }

    private static void WritePolicyRuleMatch(Utf8JsonWriter writer, ClientPolicyRuleMatchConfig match)
    {
        writer.WriteStartObject();
        if (!match.DomainExact.IsDefaultOrEmpty)
            WriteStringArray(writer, "domainExact", match.DomainExact);
        if (!match.DomainSuffix.IsDefaultOrEmpty)
            WriteStringArray(writer, "domainSuffix", match.DomainSuffix);
        if (!match.DestinationCidr.IsDefaultOrEmpty)
            WriteStringArray(writer, "destinationCidr", match.DestinationCidr);
        if (!match.DestinationPorts.IsDefaultOrEmpty)
        {
            writer.WritePropertyName("destinationPorts");
            writer.WriteStartArray();
            foreach (var port in match.DestinationPorts)
            {
                writer.WriteNumberValue(port);
            }

            writer.WriteEndArray();
        }

        if (match.Transport is { } transport)
        {
            writer.WriteString("transport", transport switch
            {
                ClientPolicyRuleTransport.Tcp => "tcp",
                ClientPolicyRuleTransport.Udp => "udp",
                _ => transport.ToString(),
            });
        }

        if (match.RuleSet is not null)
        {
            writer.WriteString("ruleSet", match.RuleSet);
        }

        if (match.RuleSetVersion is not null)
        {
            writer.WriteString("ruleSetVersion", match.RuleSetVersion);
        }

        writer.WriteEndObject();
    }

    private static void WriteDns(Utf8JsonWriter writer, DnsConfig? dns)
    {
        if (dns is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("mode", dns.Mode switch
        {
            DnsMode.System => "system",
            DnsMode.Custom => "custom",
            _ => dns.Mode.ToString(),
        });
        writer.WritePropertyName("pools");
        writer.WriteStartArray();
        foreach (var pool in Enumerate(dns.Pools))
        {
            WriteDnsPool(writer, pool);
        }

        writer.WriteEndArray();
        if (dns.DefaultPool is not null)
        {
            writer.WriteString("defaultPool", dns.DefaultPool);
        }

        writer.WritePropertyName("fakeIp");
        WriteFakeIp(writer, dns.FakeIp);
        writer.WriteEndObject();
    }

    private static void WriteFakeIp(Utf8JsonWriter writer, FakeIpConfig? fakeIp)
    {
        if (fakeIp is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteBoolean("enabled", fakeIp.Enabled);
        WriteStringArray(writer, "prefixes", fakeIp.Prefixes);
        writer.WriteEndObject();
    }

    private static void WriteDnsPool(Utf8JsonWriter writer, DnsPoolConfig? pool)
    {
        if (pool is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("id", pool.Id);
        writer.WritePropertyName("upstreams");
        writer.WriteStartArray();
        foreach (var upstream in Enumerate(pool.Upstreams))
        {
            WriteUpstream(writer, upstream);
        }

        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    private static void WriteUpstream(Utf8JsonWriter writer, DnsUpstreamConfig? upstream)
    {
        if (upstream is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("type", upstream.Type switch
        {
            DnsUpstreamKind.Doh => "doh",
            DnsUpstreamKind.Dot => "dot",
            DnsUpstreamKind.Udp => "udp",
            DnsUpstreamKind.Tcp => "tcp",
            _ => upstream.Type.ToString(),
        });
        if (upstream.Url is not null)
        {
            writer.WriteString("url", upstream.Url);
        }

        if (upstream.Host is not null)
        {
            writer.WriteString("host", upstream.Host);
        }

        if (upstream.Address is not null)
        {
            writer.WriteString("address", upstream.Address);
        }

        if (upstream.Port is not null)
        {
            writer.WriteNumber("port", upstream.Port.Value);
        }

        writer.WriteEndObject();
    }

    private static void WriteTun(Utf8JsonWriter writer, TunConfig? tun)
    {
        if (tun is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteString("mode", tun.Mode switch
        {
            TunMode.Disabled => "disabled",
            TunMode.Split => "split",
            TunMode.Full => "full",
            _ => tun.Mode.ToString(),
        });
        writer.WriteBoolean("includeIpv6", tun.IncludeIpv6);
        WriteStringArray(writer, "routes", tun.Routes);
        writer.WriteEndObject();
    }

    private static void WriteSystemProxy(Utf8JsonWriter writer, SystemProxyConfig? systemProxy)
    {
        if (systemProxy is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteBoolean("enabled", systemProxy.Enabled);
        writer.WriteEndObject();
    }

    private static void WriteLanShare(Utf8JsonWriter writer, LanShareConfig? lanShare)
    {
        if (lanShare is null)
        {
            writer.WriteNullValue();
            return;
        }

        writer.WriteStartObject();
        writer.WriteBoolean("enabled", lanShare.Enabled);
        writer.WriteString("bind", lanShare.Bind);
        writer.WriteNumber("port", lanShare.Port);
        writer.WriteString("authentication", lanShare.Authentication switch
        {
            LanShareAuthentication.Required => "required",
            LanShareAuthentication.None => "none",
            _ => lanShare.Authentication.ToString(),
        });
        writer.WriteBoolean("acknowledgeUnauthenticatedRisk", lanShare.AcknowledgeUnauthenticatedRisk);
        WriteStringArray(writer, "allowedSources", lanShare.AllowedSources);
        writer.WriteNumber("maxConnections", lanShare.MaxConnections);
        if (lanShare.MaxBytesPerSecond is not null)
        {
            writer.WriteNumber("maxBytesPerSecond", lanShare.MaxBytesPerSecond.Value);
        }

        writer.WriteEndObject();
    }
}
