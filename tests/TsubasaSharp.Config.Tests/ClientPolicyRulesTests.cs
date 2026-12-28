using System.Collections.Immutable;
using System.Text.Json.Nodes;
using TsubasaSharp.Config;

namespace TsubasaSharp.Config.Tests;

public sealed class ClientPolicyRulesTests
{
    private static ClientPolicyRuleConfig RouteRule(string id = "private-route") => new()
    {
        Id = id,
        Match = new ClientPolicyRuleMatchConfig { DomainSuffix = ["probe.example"] },
        Action = ClientPolicyRuleAction.Route,
        Pool = "primary",
    };

    private static ClientConfig ValidClient() => Fixtures.Client() with
    {
        Policy = new ClientPolicyConfig
        {
            DefaultPool = "primary",
            RuleSetIds = ["airlane-private"],
            RulesVersion = 1,
            Rules =
            [
                new ClientPolicyRuleConfig
                {
                    Id = "all-match-fields",
                    Match = new ClientPolicyRuleMatchConfig
                    {
                        DomainExact = ["exact.example"],
                        DomainSuffix = ["probe.example"],
                        DestinationCidr = ["203.0.113.0/24"],
                        DestinationPorts = [443, 8443],
                        Transport = ClientPolicyRuleTransport.Tcp,
                        RuleSet = "airlane-private",
                        RuleSetVersion = "v20261227",
                    },
                    Action = ClientPolicyRuleAction.Route,
                    Pool = "primary",
                },
                new ClientPolicyRuleConfig
                {
                    Id = "udp-dns-block",
                    Match = new ClientPolicyRuleMatchConfig
                    {
                        DestinationPorts = [53],
                        Transport = ClientPolicyRuleTransport.Udp,
                    },
                    Action = ClientPolicyRuleAction.Block,
                },
                new ClientPolicyRuleConfig
                {
                    Id = "reject-exact",
                    Match = new ClientPolicyRuleMatchConfig { DomainExact = ["blocked.example"] },
                    Action = ClientPolicyRuleAction.Reject,
                },
            ],
        },
    };

    private static JsonObject ValidJson() => JsonNode.Parse(ConfigCodec.Serialize(ValidClient()))!.AsObject();

    private static void Contains(ClientConfig config, string code, string path)
    {
        var diagnostics = ConfigValidator.Validate(config);
        Assert.Contains(diagnostics, d => d.Code == code && d.Path == path);
    }

    private static ClientConfig With(ClientPolicyRuleConfig rule) => ValidClient() with
    {
        Policy = ValidClient().Policy with { Rules = [rule] },
    };

    [Fact]
    public void Rules_roundtrip_all_match_fields_actions_and_declared_sets()
    {
        ClientConfig client = ValidClient();
        Fixtures.AssertValid(client);

        string json = ConfigCodec.Serialize(client);
        ClientConfig parsed = Fixtures.Parse(ConfigCodec.ParseClient(json));

        Assert.Equal(client, parsed);
        Assert.Equal(json, ConfigCodec.Serialize(parsed));
        Assert.Equal(3, parsed.Policy.Rules.Length);
        Assert.Equal("all-match-fields", parsed.Policy.Rules[0].Id);
        Assert.Equal(new[] { "443", "8443" }, parsed.Policy.Rules[0].Match.DestinationPorts.Select(p => p.ToString()));
        Assert.Equal(ClientPolicyRuleTransport.Tcp, parsed.Policy.Rules[0].Match.Transport);
        Assert.Equal(ClientPolicyRuleAction.Block, parsed.Policy.Rules[1].Action);
        Assert.Equal(ClientPolicyRuleAction.Reject, parsed.Policy.Rules[2].Action);
        Assert.Contains("\"rulesVersion\": 1", json);
        Assert.DoesNotContain("\"domainExact\": []", json);
        Assert.DoesNotContain("\"destinationCidr\": []", json);
    }

    [Fact]
    public void Rules_require_version_one_when_present()
    {
        ClientPolicyConfig missing = ValidClient().Policy with { RulesVersion = null };
        Contains(ValidClient() with { Policy = missing }, ConfigErrorCodes.RequiredField, "$.policy.rulesVersion");

        ClientPolicyConfig future = ValidClient().Policy with { RulesVersion = 2 };
        Contains(ValidClient() with { Policy = future }, ConfigErrorCodes.UnsupportedVersion, "$.policy.rulesVersion");

        ClientPolicyConfig empty = new() { DefaultPool = "primary", RulesVersion = 2 };
        Contains(ValidClient() with { Policy = empty }, ConfigErrorCodes.UnsupportedVersion, "$.policy.rulesVersion");
    }

    [Fact]
    public void Rule_ids_are_valid_and_unique()
    {
        ClientPolicyRuleConfig invalid = RouteRule("bad id");
        Contains(With(invalid), ConfigErrorCodes.InvalidIdentifier, "$.policy.rules[0].id");

        ClientPolicyConfig duplicated = ValidClient().Policy with { Rules = [RouteRule(), RouteRule()] };
        Contains(ValidClient() with { Policy = duplicated }, ConfigErrorCodes.DuplicateValue, "$.policy.rules[1].id");
    }

    [Fact]
    public void Route_needs_an_existing_pool_and_block_reject_forbid_a_pool()
    {
        ClientPolicyRuleConfig noPool = RouteRule() with { Pool = null };
        Contains(With(noPool), ConfigErrorCodes.RequiredField, "$.policy.rules[0].pool");

        ClientPolicyRuleConfig unknownPool = RouteRule() with { Pool = "missing" };
        Contains(With(unknownPool), ConfigErrorCodes.ReferenceNotFound, "$.policy.rules[0].pool");

        ClientPolicyRuleConfig blockPool = RouteRule() with { Action = ClientPolicyRuleAction.Block, Pool = "primary" };
        Contains(With(blockPool), ConfigErrorCodes.OptionNotAllowed, "$.policy.rules[0].pool");

        ClientPolicyRuleConfig rejectPool = RouteRule() with { Action = ClientPolicyRuleAction.Reject, Pool = "primary" };
        Contains(With(rejectPool), ConfigErrorCodes.OptionNotAllowed, "$.policy.rules[0].pool");
    }

    [Fact]
    public void Only_block_reject_and_route_are_accepted_even_through_json()
    {
        foreach (string action in new[] { "direct", "dns", "os", "route-direct", "Block" })
        {
            JsonObject document = ValidJson();
            document["policy"]!["rules"]![0]!["action"] = action;
            Fixtures.AssertParseError(ConfigCodec.ParseClient(document.ToJsonString()), ConfigErrorCodes.InvalidEnum, "$.policy.rules[0].action");
        }

        ClientPolicyRuleConfig invalid = RouteRule() with { Action = (ClientPolicyRuleAction)99 };
        Contains(With(invalid), ConfigErrorCodes.InvalidEnum, "$.policy.rules[0].action");
    }

    [Fact]
    public void Empty_matches_and_empty_match_lists_are_rejected()
    {
        ClientPolicyRuleConfig empty = RouteRule() with { Match = new ClientPolicyRuleMatchConfig() };
        Contains(With(empty), ConfigErrorCodes.RequiredField, "$.policy.rules[0].match");

        JsonObject document = ValidJson();
        document["policy"]!["rules"]![0]!["match"] = new JsonObject { ["domainExact"] = new JsonArray() };
        Fixtures.AssertParseError(ConfigCodec.ParseClient(document.ToJsonString()), ConfigErrorCodes.ListTooShort, "$.policy.rules[0].match.domainExact");
    }

    [Fact]
    public void Match_values_are_strictly_validated()
    {
        foreach ((ClientPolicyRuleMatchConfig match, string code, string suffix) in new[]
        {
            (new ClientPolicyRuleMatchConfig { DomainExact = ["bad domain"] }, ConfigErrorCodes.InvalidHostname, ".domainExact[0]"),
            (new ClientPolicyRuleMatchConfig { DomainSuffix = ["*.example.com"] }, ConfigErrorCodes.InvalidHostname, ".domainSuffix[0]"),
            (new ClientPolicyRuleMatchConfig { DomainExact = ["a.example", "a.example"] }, ConfigErrorCodes.DuplicateValue, ".domainExact[1]"),
            (new ClientPolicyRuleMatchConfig { DestinationCidr = ["203.0.113.1/24"] }, ConfigErrorCodes.InvalidCidr, ".destinationCidr[0]"),
            (new ClientPolicyRuleMatchConfig { DestinationCidr = ["203.0.113.0/24", "203.0.113.0/24"] }, ConfigErrorCodes.DuplicateValue, ".destinationCidr[1]"),
            (new ClientPolicyRuleMatchConfig { DestinationPorts = [0] }, ConfigErrorCodes.InvalidPort, ".destinationPorts[0]"),
            (new ClientPolicyRuleMatchConfig { DestinationPorts = [65536] }, ConfigErrorCodes.InvalidPort, ".destinationPorts[0]"),
            (new ClientPolicyRuleMatchConfig { DestinationPorts = [443, 443] }, ConfigErrorCodes.DuplicateValue, ".destinationPorts[1]"),
        })
        {
            ClientConfig client = With(RouteRule() with { Match = match });
            Contains(client, code, "$.policy.rules[0].match" + suffix);
        }
    }

    [Fact]
    public void Rule_set_names_must_be_declared_and_versions_require_a_rule_set()
    {
        ClientConfig undeclared = With(RouteRule() with
        {
            Match = new ClientPolicyRuleMatchConfig { RuleSet = "not-declared" },
        });
        Contains(undeclared, ConfigErrorCodes.ReferenceNotFound, "$.policy.rules[0].match.ruleSet");

        ClientConfig versionOnly = With(RouteRule() with
        {
            Match = new ClientPolicyRuleMatchConfig { RuleSetVersion = "v1" },
        });
        Contains(versionOnly, ConfigErrorCodes.OptionNotAllowed, "$.policy.rules[0].match.ruleSetVersion");

        ClientConfig blankVersion = With(RouteRule() with
        {
            Match = new ClientPolicyRuleMatchConfig { RuleSet = "airlane-private", RuleSetVersion = " " },
        });
        Contains(blankVersion, ConfigErrorCodes.EmptyString, "$.policy.rules[0].match.ruleSetVersion");
    }

    [Fact]
    public void Unknown_and_duplicate_rule_fields_are_rejected_at_parse_time()
    {
        JsonObject unknownRule = ValidJson();
        unknownRule["policy"]!["rules"]![0]!["extra"] = true;
        Fixtures.AssertParseError(ConfigCodec.ParseClient(unknownRule.ToJsonString()), ConfigErrorCodes.UnknownField, "$.policy.rules[0].extra");

        JsonObject unknownMatch = ValidJson();
        unknownMatch["policy"]!["rules"]![0]!["match"]!["keyword"] = "example";
        Fixtures.AssertParseError(ConfigCodec.ParseClient(unknownMatch.ToJsonString()), ConfigErrorCodes.UnknownField, "$.policy.rules[0].match.keyword");

        string duplicate = ConfigCodec.Serialize(ValidClient()).Replace("\"id\": \"reject-exact\",", "\"id\": \"reject-exact\", \"id\": \"other\",", StringComparison.Ordinal);
        Fixtures.AssertParseError(ConfigCodec.ParseClient(duplicate), ConfigErrorCodes.DuplicateField, "$.policy.rules[2].id");
    }

    [Fact]
    public void Missing_required_rule_fields_are_reported()
    {
        foreach (string field in new[] { "id", "match", "action" })
        {
            JsonObject document = ValidJson();
            document["policy"]!["rules"]![0]!.AsObject().Remove(field);
            Fixtures.AssertParseError(ConfigCodec.ParseClient(document.ToJsonString()), ConfigErrorCodes.MissingField, "$.policy.rules[0]." + field);
        }
    }

    [Fact]
    public void Rule_set_and_rule_list_are_bounded()
    {
        ClientPolicyConfig tooManyRules = ValidClient().Policy with
        {
            Rules = [.. Enumerable.Range(0, ConfigLimits.MaxPolicyRules + 1).Select(i => RouteRule("r" + i))],
        };
        Contains(ValidClient() with { Policy = tooManyRules }, ConfigErrorCodes.ListTooLong, "$.policy.rules");

        var tooManyValues = new ClientPolicyRuleMatchConfig
        {
            DestinationPorts = [.. Enumerable.Range(1, ConfigLimits.MaxRuleMatchValues + 1)],
        };
        Contains(With(RouteRule() with { Match = tooManyValues }), ConfigErrorCodes.ListTooLong, "$.policy.rules[0].match.destinationPorts");
    }

    [Fact]
    public void Rule_matching_preserves_declared_order_and_does_not_change_old_canonical_output()
    {
        string json = ConfigCodec.Serialize(ValidClient());
        int first = json.IndexOf("\"all-match-fields\"", StringComparison.Ordinal);
        int second = json.IndexOf("\"udp-dns-block\"", StringComparison.Ordinal);
        int third = json.IndexOf("\"reject-exact\"", StringComparison.Ordinal);
        Assert.True(first >= 0 && first < second && second < third);
        Assert.DoesNotContain("\"rules\"", ConfigCodec.Serialize(Fixtures.Client()));
    }
}
