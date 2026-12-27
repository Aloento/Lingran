"""Unit tests for benchlib: adapters, scenario matrix, stats, comparisons, report."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import benchlib  # noqa: E402
from benchlib import (  # noqa: E402
    Adapter,
    AdapterError,
    Scenario,
    adapter_from_dict,
    aggregate_results,
    auto_comparison_pairs,
    builtin_adapters,
    compare_metric,
    describe,
    make_scenarios,
    netem_spec,
    parse_pairs,
    render_tokens,
    scenario_netem_text,
    select_adapters,
)


class AdapterTests(unittest.TestCase):
    def test_builtin_adapters_roundtrip_through_json_schema(self):
        for adapter in builtin_adapters().values():
            payload = adapter.to_dict()
            self.assertEqual(payload["schema"], "tsubasa-parity-adapter/1")
            clone = adapter_from_dict(json.loads(json.dumps(payload)))
            self.assertEqual(clone.id, adapter.id)
            self.assertEqual(clone.mode, adapter.mode)
            self.assertEqual(clone.carriers, adapter.carriers)
            self.assertEqual(clone.settings, adapter.settings)
            self.assertEqual(clone.transport_args, adapter.transport_args)
            self.assertEqual(clone.apps, adapter.apps)
            self.assertEqual(clone.needs_server_echo_alias, adapter.needs_server_echo_alias)

    def test_exported_our_tun_adapter_matches_builtin(self):
        expected = builtin_adapters()["our-tun"].to_dict()
        expected["description"] += " Exported copy for inspection/customization; the built-in adapter is the suite default."
        actual = json.loads((ROOT / "examples" / "our-tun.adapter.json").read_text(encoding="utf-8"))
        self.assertEqual(actual, expected)

    def test_legacy_our_direct_is_removed_and_defaults_are_latest_tun(self):
        registry = builtin_adapters()
        self.assertNotIn("our-direct", registry)
        self.assertEqual(benchlib.default_adapter_ids("netem"), ["upstream-tun", "our-tun"])
        self.assertEqual(benchlib.default_adapter_ids("loopback"), ["upstream-direct"])
        self.assertEqual([a.id for a in select_adapters(None)], ["upstream-tun", "our-tun"])
        self.assertIn("our-tun", registry)
        self.assertIn("upstream-yamabiko", registry)
        self.assertIn("upstream-yamabiko-udp", registry)

    def test_our_tun_adapter_is_the_latest_raw_ip_tun_path_with_three_carriers(self):
        ours = builtin_adapters()["our-tun"]
        self.assertEqual(ours.mode, "tun")
        self.assertEqual(ours.carriers, ["udp", "fake-tcp", "auto"])
        self.assertEqual(sorted(ours.settings), ["adaptive", "base"])
        self.assertEqual(ours.apps, ["udp-echo"])
        self.assertTrue(ours.needs_server_echo_alias)
        self.assertEqual(ours.transport_args, {
            "udp": ["--transport", "udp"],
            "fake-tcp": ["--transport", "faketcp"],
            "auto": ["--transport", "auto"],
        })
        self.assertEqual(ours.server_argv[2:4], ["serve", "--config"])
        self.assertNotIn("server", ours.server_argv[:4])
        # client argv is: python guard -- dotnet CLI tun ...
        self.assertEqual(ours.client_argv[:4], ["{python}", "{netns_etc_guard_py}", "--", "{dotnet}"])
        self.assertIn("tun", ours.client_argv)
        self.assertNotIn("client", ours.client_argv)
        self.assertIn("{transport_args}", ours.client_argv)
        self.assertNotIn("--transport", ours.client_argv)
        # serve reads carrier policy from the per-carrier config file, not a flag.
        self.assertIn("our-server-{setting}-{transport}.json", " ".join(ours.server_argv))
        self.assertNotIn("{transport_args}", ours.server_argv)
        self.assertNotIn("--transport", ours.server_argv)
        self.assertIn("--control", ours.client_argv)
        self.assertIn("--linux-dns-backend", ours.client_argv)
        self.assertEqual(ours.client_argv[ours.client_argv.index("--linux-dns-backend") + 1], "resolvconf")
        self.assertEqual(ours.client_argv[ours.client_argv.index("--ipv6") + 1], "off")
        ready_server = __import__("re").compile(ours.ready_regex_server)
        for transport in ("udp", "faketcp", "auto"):
            self.assertIsNotNone(ready_server.search(f"tsubasa-sharp serve: running protocol=latest-server transport={transport} streams=True listen=10.250.2.2:41000"))
        self.assertIsNone(ready_server.search("tsubasa-sharp serve: running protocol=latest-server transport=quic streams=True listen=10.250.2.2:41000"))
        self.assertEqual(ours.ready_regex_client, r'"event":"ready","command":"tun"')
        self.assertIsNotNone(__import__("re").compile(ours.ready_regex_client))
        ctx = {
            "run_dir": "run", "server_wire_addr": "10.250.2.2:41000", "password": "pw",
            "tun_client_name": "pbtunc", "server_ip": "10.250.2.2", "wire_port": "41000",
            "python": "python", "netns_etc_guard_py": "netns_etc_guard.py", "dotnet": "dotnet", "cli_dll": "cli.dll",
        }
        for transport, expected in (("udp", "udp"), ("fake-tcp", "faketcp"), ("auto", "auto")):
            for setting in ("base", "adaptive"):
                ctx.update({"setting": setting, "transport": transport})
                argv = render_tokens(
                    ours.client_argv, ctx, setting_args=ours.settings[setting],
                    transport_args=ours.transport_args[transport], adapter_id=ours.id,
                )
                self.assertEqual(argv[argv.index("--transport") + 1], expected)
                self.assertTrue(any(token.endswith(f"our-tun-{setting}-{transport}.json") for token in argv))

    def test_our_tun_files_are_real_latest_config_and_profile_documents(self):
        ours = builtin_adapters()["our-tun"]
        files = {item["path"]: item["content"] for item in ours.files}
        ctx = {"server_ip": "10.250.2.2", "wire_port": "41000", "password": "pb-test-pw"}
        carriers = (("udp", "udp", "udp"), ("fake-tcp", "faketcp", "fake-tcp"), ("auto", "auto", "auto"))
        self.assertEqual(len(files), 2 * len(carriers) * 2)
        for setting in ("base", "adaptive"):
            for transport, server_transport, client_carrier in carriers:
                server = json.loads(render_tokens([files[f"our-server-{setting}-{transport}.json"]], ctx, adapter_id=ours.id)[0])
                self.assertEqual((server["schema"], server["version"], server["mode"], server["streams"], server["transport"]), ("tsubasa-sharp.server.config", 4, "server", True, server_transport))
                self.assertEqual(server["listen"], {"host": "10.250.2.2", "port": 41000})
                self.assertEqual(server["advertise"], {"host": "10.250.2.2", "port": 41000})
                self.assertEqual(server["password"], "pb-test-pw")
                self.assertEqual(server["peers"], [])
                self.assertEqual(server["gateway"]["clientNetworks"], ["10.111.222.0/24"])
                self.assertEqual(server["gateway"]["localAddresses"], ["10.111.222.2"])
                self.assertFalse(server["gateway"]["enableIpv6"])
                self.assertEqual(server["gateway"]["maxPacketBytes"], 65575)
                self.assertEqual(server["gateway"]["allowedNetworks"], ["0.0.0.0/0"])
                profile_doc = json.loads(render_tokens([files[f"our-tun-{setting}-{transport}.json"]], ctx, adapter_id=ours.id)[0])
                self.assertEqual((profile_doc["schema"], profile_doc["version"]), ("tsubasa-sharp.client-profile", 1))
                profile = profile_doc["profile"]
                self.assertEqual((profile["serverHost"], profile["serverPort"]), ("10.250.2.2", 41000))
                self.assertEqual(profile["passwordEnvironmentVariable"], "TSUBASA_PARITY_PASSWORD")
                self.assertEqual((profile["obfsPrefix"], profile["carrier"]), ("off", client_carrier))
                self.assertNotIn("upstreamStreams", profile)
                if setting == "base":
                    expected = (16, 0, False, False)
                else:
                    expected = (16, 1, True, True)
                for doc in (server, profile):
                    self.assertEqual((doc["fecGeneration"], doc["fecRepairs"], doc["harq"], doc["reorder"]), expected)

    def test_proxy_adapters_declare_their_workloads_and_yamabiko_toml(self):
        registry = builtin_adapters()
        tcp = registry["upstream-yamabiko"]
        udp = registry["upstream-yamabiko-udp"]
        self.assertEqual((tcp.mode, tcp.apps, tcp.carriers, sorted(tcp.settings)), ("proxy", ["socks5-tcp"], ["udp"], ["adaptive"]))
        self.assertEqual((udp.mode, udp.apps, udp.carriers, sorted(udp.settings)), ("proxy", ["socks5-udp"], ["udp"], ["adaptive"]))
        for adapter in (tcp, udp):
            self.assertIn("-streams", adapter.server_argv)
            self.assertIn("-config", adapter.client_argv)
            self.assertTrue(any("yamabiko: SOCKS5/HTTP inbound on" in adapter.ready_regex_client for _ in [0]))
            self.assertIn("the exit takes streams", adapter.ready_regex_client)
        ctx = {"password": "pw", "server_wire_addr": "10.250.2.2:41000", "app_listen": "127.0.0.1:41001"}
        tcp_toml = render_tokens([tcp.files[0]["content"]], ctx, adapter_id=tcp.id)[0]
        udp_toml = render_tokens([udp.files[0]["content"]], ctx, adapter_id=udp.id)[0]
        for text in (tcp_toml, udp_toml):
            for needle in ('password = "pw"', 'server = "10.250.2.2:41000"', 'mode = "proxy"', 'socks-listen = "127.0.0.1:41001"', 'transport = "udp"', 'tun-addr = "10.252.0.2/24"', 'window = "none"', "calibrate = false", "pmtu = false", "enabled = true", "gen = 16", "target = 0.001", "harq = true", "tcp = true"):
                self.assertIn(needle, text)
            self.assertNotIn("{", text)
        self.assertIn("udp = false", tcp_toml)
        self.assertIn("udp = true", udp_toml)

    def test_our_proxy_adapter_uses_latest_relay_and_stream_proxy(self):
        socks = builtin_adapters()["our-socks5"]
        self.assertEqual((socks.mode, socks.apps, socks.carriers, sorted(socks.settings)), (
            "proxy", ["socks5-tcp", "socks5-udp"], ["udp", "fake-tcp", "auto"], ["adaptive"],
        ))
        self.assertFalse(socks.requires_root)
        self.assertTrue(socks.needs_server_echo_alias)
        self.assertEqual(socks.server_argv[:3], ["{dotnet}", "{cli_dll}", "relay"])
        self.assertEqual(socks.server_argv[socks.server_argv.index("--password") + 1], "{password}")
        self.assertEqual(socks.server_argv[socks.server_argv.index("--listen") + 1], "{server_wire_addr}")
        self.assertEqual(socks.client_argv[2], "socks5")
        self.assertEqual(socks.client_argv[socks.client_argv.index("--protocol") + 1], "socks5")
        self.assertEqual(socks.client_argv[socks.client_argv.index("--listen") + 1], "{app_listen}")
        self.assertIn("--control", socks.client_argv)
        for argv in (socks.server_argv, socks.client_argv):
            self.assertIn("{transport_args}", argv)
            self.assertIn("{setting_args}", argv)
        ready_regex = __import__("re").compile(socks.ready_regex_client)
        ready = json.dumps({"v": 1, "event": "ready", "command": "socks5", "listen": "127.0.0.1:41001", "server": "10.250.2.2:41000"}, separators=(",", ":"))
        self.assertIsNotNone(ready_regex.search(ready))
        self.assertIsNone(ready_regex.search(ready.replace("socks5", "other")))
        server_regex = __import__("re").compile(socks.ready_regex_server)
        for line in (
            "tsubasa-sharp relay: ready listen=10.250.2.2:41000 carriers=udp carrier-mode=udp capabilities=0x8199 streams=upstream udp=stream",
            "tsubasa-sharp relay: ready listen=10.250.2.2:41000 carriers=udp,fake-tcp carrier-mode=fake-tcp capabilities=0x8199 streams=upstream udp=stream",
            "tsubasa-sharp relay: ready listen=10.250.2.2:41000 carriers=udp,fake-tcp carrier-mode=auto capabilities=0x8199 streams=upstream udp=stream",
            "tsubasa-sharp relay: ready listen=10.250.2.2:41000 carriers=udp carrier-mode=auto capabilities=0x8199 streams=upstream udp=stream",
        ):
            self.assertIsNotNone(server_regex.search(line), line)
        # Pre-a6f5ac0 relay logs lacked carrier-mode; that banner is no longer latest readiness.
        self.assertIsNone(server_regex.search(
            "tsubasa-sharp relay: ready listen=10.250.2.2:41000 carriers=udp capabilities=0x8199 streams=upstream udp=stream"
        ))
        self.assertEqual(socks.settings, {"adaptive": []})
        self.assertEqual(socks.transport_args, {
            "udp": ["--carrier", "udp"],
            "fake-tcp": ["--carrier", "fake-tcp"],
            "auto": ["--carrier", "auto"],
        })
        self.assertIn("carrier-mode", socks.notes)
        self.assertIn("ignored by the stream proxy", socks.notes)
        self.assertIn("not a matched FEC comparison", socks.notes)
        self.assertIn("no pinned yamabiko baseline", socks.notes)
        self.assertEqual(socks.files[0]["path"], "our-proxy-profile.json")
        profile_doc = json.loads(render_tokens(
            [socks.files[0]["content"]],
            {"server_ip": "10.250.2.2", "wire_port": "41000"}, adapter_id=socks.id,
        )[0])["profile"]
        self.assertEqual((profile_doc["serverHost"], profile_doc["serverPort"], profile_doc["carrier"]), ("10.250.2.2", 41000, "udp"))
        self.assertEqual(profile_doc["passwordEnvironmentVariable"], "TSUBASA_PARITY_PASSWORD")
        self.assertNotIn("upstreamStreams", profile_doc)
        ctx = {
            "dotnet": "dotnet", "cli_dll": "cli.dll", "server_wire_addr": "10.250.2.2:41000",
            "password": "pw", "run_dir": "run", "app_listen": "127.0.0.1:41001",
        }
        for transport in ("udp", "fake-tcp", "auto"):
            tokens = {"setting": "adaptive", "transport": transport}
            server_argv = render_tokens(
                socks.server_argv, {**ctx, **tokens}, setting_args=socks.settings["adaptive"],
                transport_args=socks.transport_args[transport], adapter_id=socks.id,
            )
            client_argv = render_tokens(
                socks.client_argv, {**ctx, **tokens}, setting_args=socks.settings["adaptive"],
                transport_args=socks.transport_args[transport], adapter_id=socks.id,
            )
            for argv in (server_argv, client_argv):
                self.assertEqual(argv[argv.index("--carrier") + 1], transport)
            self.assertEqual(server_argv[2], "relay")
            self.assertEqual(client_argv[2], "socks5")

    def test_profiles_are_only_base_or_adaptive_and_no_builtin_claims_fixed_fec(self):
        self.assertEqual(benchlib.PROFILE_SETTINGS, ("base", "adaptive"))
        for adapter in builtin_adapters().values():
            self.assertTrue(adapter.settings, adapter.id)
            self.assertLessEqual(set(adapter.settings), {"base", "adaptive"}, adapter.id)
            self.assertNotIn("fec", adapter.settings, adapter.id)
        with self.assertRaisesRegex(AdapterError, "no fixed-FEC profile"):
            benchlib.our_tun_profile_knobs("fec")
        self.assertEqual(benchlib.our_tun_profile_knobs("base"), {"fec_generation": 16, "fec_repairs": 0, "harq": False, "reorder": False})
        # Opening repairs=1 is the seed for the adaptive controller, not a fixed count.
        self.assertEqual(benchlib.our_tun_profile_knobs("adaptive"), {"fec_generation": 16, "fec_repairs": 1, "harq": True, "reorder": True})

    def test_upstream_tun_explicitly_disables_defaults_and_profiles_differ(self):
        adapter = builtin_adapters()["upstream-tun"]
        self.assertEqual(sorted(adapter.settings), ["adaptive", "base"])
        ctx = {
            "upstream_tun": "tsubasa-tun", "server_wire_addr": "10.250.2.2:41000", "password": "pw",
            "tun_server_name": "pbtuns", "tun_server_addr": "10.252.0.1/24",
            "tun_client_name": "pbtunc", "tun_client_addr": "10.252.0.2/24",
        }
        rendered = {}
        for side, argv in (("server", adapter.server_argv), ("client", adapter.client_argv)):
            for setting in ("base", "adaptive"):
                result = render_tokens(
                    argv, ctx, setting_args=adapter.settings[setting],
                    transport_args=adapter.transport_args["udp"], adapter_id=adapter.id,
                )
                rendered[(side, setting)] = result
                self.assertEqual(result[result.index("-password") + 1], "pw")
                self.assertEqual(result[result.index("-window") + 1], "none")
                self.assertEqual(result[result.index("-look") + 1], "")
                self.assertEqual(result[result.index("-transport") + 1], "udp")
                for literal in ("-cc=false", "-obfs=false"):
                    self.assertIn(literal, result)
                if side == "client":
                    for literal in ("-calibrate=false", "-pmtu=false"):
                        self.assertIn(literal, result)
                    self.assertEqual(result[result.index("-paths") + 1], "1")
                else:
                    self.assertNotIn("-calibrate=false", result)
                    self.assertNotIn("-pmtu=false", result)
                    self.assertNotIn("-paths", result)
                if setting == "base":
                    self.assertEqual(result.count("-fec=false"), 1)
                    self.assertNotIn("-fec=true", result)
                else:
                    self.assertEqual(result.count("-fec=true"), 1)
                    self.assertNotIn("-fec=false", result)
                self.assertLess(result.index("-transport"), result.index("-fec=false" if setting == "base" else "-fec=true"))
        for side in ("server", "client"):
            base = rendered[(side, "base")]
            adaptive = rendered[(side, "adaptive")]
            self.assertNotEqual(base, adaptive)
            self.assertIn("-fec=false", base)
            self.assertIn("-harq=false", base)
            self.assertIn("-reorder=false", base)
            self.assertNotIn("-fec=true", base)
            self.assertIn("-fec=true", adaptive)
            self.assertIn("-harq=true", adaptive)
            self.assertIn("-reorder=true", adaptive)
            self.assertEqual(adaptive[adaptive.index("-fec-gen") + 1], "16")
            self.assertEqual(adaptive[adaptive.index("-fec-min") + 1], "0")
            self.assertEqual(adaptive[adaptive.index("-fec-target") + 1], "0.001")
            self.assertNotIn("-fec-min", base)

    def test_adapter_validation_rejects_bad_documents(self):
        base = builtin_adapters()["our-tun"].to_dict()

        def mutated(**changes):
            payload = json.loads(json.dumps(base))
            payload.update(changes)
            return payload

        with self.assertRaises(AdapterError):
            adapter_from_dict(mutated(schema="wrong"))
        with self.assertRaises(AdapterError):
            adapter_from_dict(mutated(carriers=["udp", "carrier-pigeon"]))
        bad = mutated(carriers=["udp", "auto"], transport_args={"udp": ["--transport", "udp"]})  # transport_args lacks auto
        with self.assertRaises(AdapterError):
            adapter_from_dict(bad)
        bad_argv = mutated(client_argv=["bin", "client"])  # no setting_args/transport_args
        with self.assertRaises(AdapterError):
            adapter_from_dict(bad_argv)
        bad_regex = mutated(ready_regex_server="[unclosed")
        with self.assertRaises(AdapterError):
            adapter_from_dict(bad_regex)
        with self.assertRaises(AdapterError):
            adapter_from_dict({"schema": "tsubasa-parity-adapter/1", "id": "bad id"})
        with self.assertRaises(AdapterError):
            adapter_from_dict(mutated(mode="carrier-pigeon"))
        with self.assertRaises(AdapterError):
            adapter_from_dict(mutated(apps=[]))
        with self.assertRaises(AdapterError):
            adapter_from_dict(mutated(apps=["udp-echo", "not-an-app"]))
        with self.assertRaises(AdapterError):
            adapter_from_dict(mutated(needs_server_echo_alias=True, mode="direct"))
        with self.assertRaises(AdapterError):
            adapter_from_dict(mutated(needs_server_echo_alias="yes"))

    def test_select_adapters_accepts_file_override(self):
        custom = builtin_adapters()["our-tun"].to_dict()
        custom["id"] = "our-final-direct"
        custom["description"] = "test final template"
        custom["carriers"] = ["udp", "fake-tcp", "auto"]
        custom["transport_args"] = {"udp": ["--transport", "udp"], "fake-tcp": ["--transport", "faketcp"], "auto": ["--transport", "auto"]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "adapter.json"
            path.write_text(json.dumps(custom), encoding="utf-8")
            selected = select_adapters(["upstream-direct", "our-final-direct"], [str(path)])
            self.assertEqual([a.id for a in selected], ["upstream-direct", "our-final-direct"])
            self.assertEqual(selected[1].carriers, ["udp", "fake-tcp", "auto"])
            with self.assertRaises(AdapterError):
                select_adapters(["does-not-exist"])

    def test_render_tokens_expands_argv_lists_and_inline_placeholders(self):
        ctx = {"server_wire_addr": "10.250.2.2:41000", "password": "pw", "echo_addr": "127.0.0.1:41002"}
        argv = render_tokens(
            ["bin", "--listen", "{server_wire_addr}", "--password={password}", "--up", "{echo_addr}", "{setting_args}", "{transport_args}"],
            ctx, setting_args=["--fec", "--harq"], transport_args=["-transport", "auto"], adapter_id="x",
        )
        self.assertEqual(argv, ["bin", "--listen", "10.250.2.2:41000", "--password=pw", "--up", "127.0.0.1:41002", "--fec", "--harq", "-transport", "auto"])
        with self.assertRaises(AdapterError) as raised:
            render_tokens(["bin", "{missing_key}"], ctx, adapter_id="x")
        self.assertIn("missing_key", str(raised.exception))
        with self.assertRaises(AdapterError):
            render_tokens(["bin", "{server_wire_addr}"], {"server_wire_addr": None}, adapter_id="x")


class ScenarioTests(unittest.TestCase):
    def test_loopback_matrix_is_zero_loss_only(self):
        scenarios = make_scenarios("loopback")
        self.assertEqual([s.setting for s in scenarios], ["base", "adaptive"])
        for scenario in scenarios:
            self.assertEqual(scenario.suite, "loopback")
            self.assertEqual(scenario.pps, 0)
            self.assertIsNone(netem_spec(scenario))
            self.assertFalse(scenario.uses_netem())
            self.assertEqual(scenario_netem_text(scenario), "host loopback, no qdisc")
            self.assertIsNone(scenario.fault)

    def test_netem_matrix_covers_requested_impairments(self):
        scenarios = make_scenarios("netem")
        ids = [s.id for s in scenarios]
        self.assertEqual(len(ids), len(set(ids)))
        loss = {s.id: s for s in scenarios if s.id.startswith("loss-")}
        self.assertEqual(sorted({s.loss_pct for s in loss.values()}), [0, 1, 5, 10, 20])
        self.assertEqual(set(loss), {f"loss-{pct:02d}-adaptive" for pct in (0, 1, 5, 10, 20)})
        self.assertTrue(all(s.setting == "adaptive" for s in loss.values()))
        self.assertFalse([sid for sid in ids if "fec" in sid])
        reorder = next(s for s in scenarios if s.id == "reorder-25-adaptive")
        self.assertEqual((reorder.reorder_pct, reorder.delay_ms, reorder.jitter_ms), (25, 20, 5))
        rtt = {s.id: s.delay_ms for s in scenarios if s.id.startswith("rtt-")}
        self.assertEqual(rtt, {"rtt-20-adaptive": 10, "rtt-100-adaptive": 50, "rtt-200-adaptive": 100})
        jitter = {s.id: (s.delay_ms, s.jitter_ms) for s in scenarios if s.id.startswith("jitter-")}
        self.assertEqual(jitter, {"jitter-20-adaptive": (60, 20), "jitter-40-adaptive": (80, 40)})
        recovery = [s for s in scenarios if s.id.startswith("recovery-")]
        self.assertEqual({s.id for s in recovery}, {"recovery-blackout-1s-adaptive", "recovery-blackout-3s-adaptive"})
        self.assertTrue(all(s.fault["kind"] == "blackout" and s.timeline for s in recovery))
        carrier = next(s for s in scenarios if s.id == "carrier-udp-block-auto")
        self.assertEqual((carrier.transport, carrier.setting), ("auto", "adaptive"))
        self.assertEqual(carrier.fault["kind"], "udp_block")
        self.assertTrue(carrier.timeline)
        proxy = {s.id: s for s in scenarios if s.id.startswith("proxy-")}
        expected_proxy = {}
        for proto, app in (("tcp", "socks5-tcp"), ("udp", "socks5-udp")):
            for transport, id_part in (("udp", ""), ("fake-tcp", "faketcp-"), ("auto", "auto-")):
                expected_proxy[f"proxy-{proto}-{id_part}adaptive"] = (app, transport)
        self.assertEqual({sid: (s.app, s.transport) for sid, s in proxy.items()}, expected_proxy)
        for scenario in proxy.values():
            self.assertEqual(scenario.setting, "adaptive")
            self.assertEqual(scenario.payload_bytes, 1024 if scenario.app == "socks5-udp" else 1200)
        fake = next(s for s in scenarios if s.id == "carrier-faketcp-adaptive")
        self.assertEqual((fake.transport, fake.setting, fake.app), ("fake-tcp", "adaptive", "udp-echo"))
        self.assertEqual({s.setting for s in scenarios}, {"base", "adaptive"})
        self.assertEqual(len(ids), 23)
        self.assertTrue(all(s.app == "udp-echo" for s in scenarios if not s.id.startswith("proxy-")))
        self.assertGreater(carrier.duration_s, carrier.fault["at_s"] + 5)

    def test_netem_spec_syntax(self):
        scenarios = {s.id: s for s in make_scenarios("netem")}
        self.assertEqual(
            netem_spec(scenarios["loss-05-adaptive"]),
            ["delay", "60ms", "loss", "5%", "rate", "100mbit", "limit", "20000"],
        )
        self.assertEqual(
            netem_spec(scenarios["reorder-25-adaptive"]),
            ["delay", "20ms", "5ms", "reorder", "25%", "50%", "rate", "100mbit", "limit", "20000"],
        )
        self.assertEqual(netem_spec(scenarios["throughput-clean-adaptive"]), None)
        self.assertEqual(netem_spec(scenarios["loss-01-adaptive"], loss_override=100.0), ["delay", "60ms", "loss", "100%", "rate", "100mbit", "limit", "20000"])
        blackout = netem_spec(scenarios["reorder-25-adaptive"], loss_override=100.0)
        self.assertNotIn("reorder", blackout)
        self.assertIn("100%", blackout)
        self.assertEqual(netem_spec(Scenario(id="plain", suite="netem", setting="base")), None)
        self.assertIn("blackout 1.0s", scenario_netem_text(scenarios["recovery-blackout-1s-adaptive"]))
        self.assertIn("UDP block", scenario_netem_text(scenarios["carrier-udp-block-auto"]))

    def test_netem_spec_never_emits_zero_loss(self):
        scenarios = {s.id: s for s in make_scenarios("netem")}
        spec = netem_spec(scenarios["loss-00-adaptive"], loss_override=0.0)
        self.assertNotIn("loss", spec)
        self.assertIn("delay", spec)


class StatsTests(unittest.TestCase):
    def test_aggregate_results_handles_statuses_and_rounds(self):
        results = [
            {"scenario_id": "s1", "adapter": "a", "round": 1, "status": "ok", "mode": "netem", "setting": "adaptive", "transport": "udp", "metrics": {"delivered_mbps": 10.0, "rtt_p50_ms": 5.0, "recovery_ms": None}},
            {"scenario_id": "s1", "adapter": "a", "round": 2, "status": "ok", "mode": "netem", "setting": "adaptive", "transport": "udp", "metrics": {"delivered_mbps": 20.0, "rtt_p50_ms": 7.0}},
            {"scenario_id": "s1", "adapter": "a", "round": 3, "status": "failed", "mode": "netem", "setting": "adaptive", "transport": "udp", "metrics": {}},
            {"scenario_id": "s1", "adapter": "a", "round": 4, "status": "skipped", "mode": "netem", "setting": "adaptive", "transport": "udp", "metrics": {}},
            {"scenario_id": "s2", "adapter": "b", "round": 1, "status": "ok", "mode": "netem", "setting": "base", "transport": "udp", "metrics": {"delivered_mbps": 5.0}},
        ]
        aggregates = aggregate_results(results)
        self.assertEqual(len(aggregates), 2)
        first = aggregates[0]
        self.assertEqual((first["scenario_id"], first["adapter"]), ("s1", "a"))
        self.assertEqual((first["rounds_ok"], first["rounds_total"]), (2, 4))
        self.assertEqual(first["metrics"]["delivered_mbps"]["median"], 15.0)
        self.assertEqual(first["metrics"]["delivered_mbps"]["n"], 2)
        self.assertEqual(first["metrics"]["delivered_mbps"]["min"], 10.0)
        self.assertEqual(first["metrics"]["delivered_mbps"]["max"], 20.0)
        self.assertNotIn("recovery_ms", first["metrics"])
        self.assertEqual(aggregates[1]["metrics"]["delivered_mbps"]["n"], 1)

    def test_compare_metric_is_range_based_and_direction_aware(self):
        baseline = describe([10.0, 11.0, 12.0])
        candidate = describe([15.0, 16.0, 17.0])
        higher = compare_metric(baseline, candidate, "higher_is_better")
        self.assertEqual(higher["range_position"], "above_baseline_range")
        self.assertEqual(higher["signal"], "improvement_signal")
        self.assertAlmostEqual(higher["delta_median"], 5.0)
        lower = compare_metric(baseline, candidate, "lower_is_better")
        self.assertEqual(lower["signal"], "regression_signal")
        self.assertFalse(higher["single_round_caveat"])
        overlap = compare_metric(describe([10.0, 20.0]), describe([12.0, 25.0]), "higher_is_better")
        self.assertEqual(overlap["range_position"], "overlapping_ranges")
        self.assertEqual(overlap["signal"], "within_variance")
        neutral = compare_metric(baseline, candidate, "neutral")
        self.assertEqual(neutral["signal"], "not_scored")
        single = compare_metric(describe([10.0]), describe([12.0]), "higher_is_better")
        self.assertTrue(single["single_round_caveat"])
        self.assertIsNone(compare_metric(None, candidate, "higher_is_better"))
        self.assertIsNone(compare_metric(baseline, None, "higher_is_better"))
        self.assertIsNone(compare_metric(describe([]), candidate, "higher_is_better"))

    def test_compare_metric_zero_baseline_has_no_percentage(self):
        entry = compare_metric(describe([0.0, 0.0]), describe([0.0, 1.0]), "higher_is_better")
        self.assertEqual(entry["range_position"], "overlapping_ranges")
        self.assertIsNone(entry["pct_change_median"])

    def test_parse_pairs(self):
        self.assertEqual(parse_pairs("upstream-direct:our-direct, a:b "), [("upstream-direct", "our-direct"), ("a", "b")])
        self.assertEqual(parse_pairs(None), [])
        with self.assertRaises(ValueError):
            parse_pairs("nocolon")

    def test_auto_pairs_are_mode_matched(self):
        adapters = select_adapters(["upstream-direct", "upstream-tun", "our-tun", "upstream-yamabiko"])
        self.assertEqual(auto_comparison_pairs(adapters), [("upstream-tun", "our-tun")])
        direct_like = Adapter(id="other-direct", mode="direct", server_argv=["s", "{setting_args}", "{transport_args}"], client_argv=["c", "{setting_args}", "{transport_args}"], settings={"base": []}, carriers=["udp"], transport_args={"udp": []})
        self.assertEqual(auto_comparison_pairs(adapters + [direct_like]), [("upstream-tun", "our-tun"), ("upstream-direct", "other-direct")])
        self.assertEqual(
            auto_comparison_pairs(select_adapters(list(builtin_adapters()))),
            [("upstream-tun", "our-tun"), ("upstream-yamabiko", "our-socks5"), ("upstream-yamabiko-udp", "our-socks5")],
        )

    def test_flatten_workload_metrics(self):
        flat = benchlib.flatten_workload_metrics({"offered_mbps": 1.0, "delivered_mbps": 2.0, "delivery_ratio": 1.0, "sent": 10, "echoes_unique": 10, "duplicates": 0, "rtt_ms": {"p50": 1.0, "p95": 2.0, "p99": 3.0, "max": 4.0}})
        self.assertEqual(flat["rtt_p50_ms"], 1.0)
        self.assertEqual(flat["rtt_max_ms"], 4.0)
        self.assertEqual(flat["echoes_unique"], 10)
        missing = benchlib.flatten_workload_metrics({})
        self.assertIsNone(missing["rtt_p95_ms"])

    def test_host_cpu_metrics_are_not_scored_as_adapter_signals(self):
        for metric in ("host_cpu_busy_seconds", "host_cpu_busy_pct", "host_cpu_us_per_mib_delivered"):
            self.assertEqual(benchlib.direction_for(metric), "neutral")
        self.assertEqual(benchlib.direction_for("tunnel_cpu_pct"), "lower_is_better")


class ReportTests(unittest.TestCase):
    def test_markdown_report_formats_cpu_percent_without_double_scaling(self):
        summary = {
            "schema": "tsubasa-parity-run/1",
            "generated_at": "2026-01-01T00:00:00Z",
            "suite": "loopback",
            "options": {"rounds": 2},
            "environment": {"platform": "TestOS 1 x86_64", "machine": "x86_64", "release": "1", "cpu_count": 2},
            "adapters": [
                {"id": "upstream-direct", "mode": "direct", "carriers": ["udp"]},
                {"id": "our-direct", "mode": "direct", "carriers": ["udp"]},
            ],
            "scenario_matrix": [{"id": "s1", "setting": "base", "transport": "udp", "netem_text": "host loopback, no qdisc"}],
            "results": [{"status": "ok"}, {"status": "skipped", "scenario_id": "s2", "adapter": "our-direct", "round": 1, "skip_reason": "carrier auto unsupported"}],
            "aggregates": [
                {
                    "scenario_id": "s1", "adapter": "our-direct", "setting": "base", "mode": "loopback", "rounds_ok": 2, "rounds_total": 2,
                    "metrics": {
                        "delivered_mbps": describe([100.0, 110.0]),
                        "delivery_ratio": describe([1.0, 1.0]),
                        "rtt_p50_ms": describe([1.0, 2.0]),
                        "rtt_p95_ms": describe([3.0, 4.0]),
                        "rtt_p99_ms": describe([5.0, 6.0]),
                        "tunnel_cpu_seconds": describe([1.0, 1.2]),
                        "tunnel_cpu_pct": describe([123.0, 125.0]),
                        "cpu_us_per_mib_delivered": describe([50.0, 52.0]),
                        "host_cpu_busy_seconds": describe([1.5, 1.7]),
                        "host_cpu_busy_pct": describe([75.0, 80.0]),
                        "host_cpu_us_per_mib_delivered": describe([700.0, 800.0]),
                    },
                }
            ],
            "comparisons": [],
        }
        report = benchlib.render_markdown(summary)
        self.assertIn("Tsubasa parity benchmark report", report)
        self.assertIn("124.0 [123.0, 125.0]", report)
        self.assertNotIn("12300", report)
        self.assertIn("carrier auto unsupported", report)
        self.assertIn("no baseline/candidate pair available", report)
        self.assertIn("| s1 | base | udp | host loopback, no qdisc |", report)
        self.assertIn("Whole-host CPU context (Linux `/proc/stat`, not per-netns)", report)
        self.assertIn("no per-network-namespace CPU accounting", report)
        self.assertIn("| s1 | our-direct | 2 | 1.600 [1.500, 1.700] | 77.5 [75.0, 80.0] | 750.0 [700.0, 800.0] |", report)
        self.assertIn("userspace Layer 3 gateway, UDP NAT and return path", report)
        self.assertIn("kernel TUN forwarding, UDP NAT, veth work and softirq are outside", report)

    def test_report_without_host_samples_says_so(self):
        summary = {
            "suite": "loopback", "options": {"rounds": 1}, "environment": {},
            "adapters": [], "scenario_matrix": [], "results": [],
            "aggregates": [{"scenario_id": "s1", "adapter": "a", "n": 0, "rounds_ok": 1, "metrics": {"tunnel_cpu_seconds": describe([1.0])}}],
            "comparisons": [],
        }
        report = benchlib.render_markdown(summary)
        self.assertIn("No whole-host CPU samples were recorded in this summary.", report)


if __name__ == "__main__":
    unittest.main()
