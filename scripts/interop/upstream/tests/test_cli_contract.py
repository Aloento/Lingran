"""Deterministic tests for our-side CLI command construction (latest-only CLI)."""
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cli_contract  # noqa: E402
from cli_contract import CliContractError, RoleSpec, RoleStatus  # noqa: E402


class SupportedRoleCommandTests(unittest.TestCase):
    def test_every_role_is_supported_and_invokable(self):
        self.assertEqual(
            list(cli_contract.ROLES),
            [
                "streams-server", "streams-client",
                "streams-server-look", "streams-client-obfs", "streams-client-obfs-tls",
                "streams-client-look", "streams-client-paths", "streams-client-look-paths",
                "streams-server-faketcp", "streams-client-faketcp", "vpn-gateway", "vpn-client",
            ],
        )
        for role, spec in cli_contract.ROLES.items():
            self.assertIs(spec.status, RoleStatus.SUPPORTED, role)
            self.assertIsNone(cli_contract.unavailable_reason(role), role)
            self.assertIsNone(cli_contract.unavailable_reason(role, allow_provisional=True), role)
            self.assertEqual(spec.role, role)
            self.assertTrue(spec.argv, role)
            self.assertEqual(spec.argv[0], spec.command, role)
            self.assertTrue(spec.feature, role)
            self.assertEqual(spec.reason, "", role)
        self.assertEqual(cli_contract.role_blockers(tuple(cli_contract.ROLES)), [])

    def test_streams_server_command(self):
        argv = cli_contract.argv_for("streams-server", listen="127.0.0.1:9000", password="pw")
        self.assertEqual(
            argv,
            ["relay", "--listen", "127.0.0.1:9000", "--password", "pw", "--carrier", "udp", "--pq", "require"],
        )

    def test_streams_client_command(self):
        argv = cli_contract.argv_for(
            "streams-client", listen="127.0.0.1:1080", server="127.0.0.1:9000", password="pw"
        )
        self.assertEqual(
            argv,
            ["socks5", "--listen", "127.0.0.1:1080", "--server", "127.0.0.1:9000", "--password", "pw",
             "--protocol", "socks5", "--pq", "require"],
        )

    def test_faketcp_server_command(self):
        argv = cli_contract.argv_for("streams-server-faketcp", listen="[::1]:9000", password="pw")
        self.assertEqual(
            argv,
            ["relay", "--listen", "[::1]:9000", "--password", "pw", "--carrier", "fake-tcp", "--pq", "require"],
        )

    def test_look_server_command(self):
        argv = cli_contract.argv_for(
            "streams-server-look", listen="127.0.0.1:9000", password="pw", look_site="127.0.0.1:9999"
        )
        self.assertEqual(
            argv,
            ["relay", "--listen", "127.0.0.1:9000", "--password", "pw", "--carrier", "udp", "--pq", "require",
             "--look", "quic", "--look-site", "127.0.0.1:9999"],
        )

    def test_obfs_and_look_client_commands(self):
        common = ["--listen", "127.0.0.1:1080", "--server", "127.0.0.1:9000", "--password", "pw",
                  "--protocol", "socks5", "--pq", "require"]
        values = {"listen": "127.0.0.1:1080", "server": "127.0.0.1:9000", "password": "pw"}
        self.assertEqual(cli_contract.argv_for("streams-client-obfs", **values), ["socks5", *common, "--obfs"])
        self.assertEqual(
            cli_contract.argv_for("streams-client-obfs-tls", **values),
            ["socks5", *common, "--obfs", "--obfs-prefix", "tls"],
        )
        self.assertEqual(
            cli_contract.argv_for("streams-client-look", look_name="example.com", **values),
            ["socks5", *common, "--look", "quic", "--look-name", "example.com"],
        )
        self.assertEqual(
            cli_contract.argv_for("streams-client-paths", paths="3", **values),
            ["socks5", *common, "--paths", "3"],
        )
        self.assertEqual(
            cli_contract.argv_for("streams-client-look-paths", look_name="example.com", paths="3", **values),
            ["socks5", *common, "--look", "quic", "--look-name", "example.com", "--paths", "3"],
        )

    def test_faketcp_client_command(self):
        argv = cli_contract.argv_for(
            "streams-client-faketcp", listen="127.0.0.1:1080", server="[::1]:9000", password="pw"
        )
        self.assertEqual(
            argv,
            ["socks5", "--listen", "127.0.0.1:1080", "--server", "[::1]:9000", "--password", "pw",
             "--protocol", "socks5", "--carrier", "fake-tcp", "--pq", "require"],
        )

    def test_vpn_gateway_command(self):
        argv = cli_contract.argv_for(
            "vpn-gateway", config="C:/tmp/gw.json", state_file="C:/tmp/state.json"
        )
        self.assertEqual(argv, ["serve", "--config", "C:/tmp/gw.json", "--state-file", "C:/tmp/state.json"])

    def test_vpn_client_command(self):
        argv = cli_contract.argv_for(
            "vpn-client", profile="C:/tmp/profile.json", password="pw", interface="tsi1oa",
            address="10.9.0.2", ipv6="off", run_seconds="90",
        )
        self.assertEqual(
            argv,
            ["tun", "--profile", "C:/tmp/profile.json", "--password", "pw", "--interface", "tsi1oa",
             "--address", "10.9.0.2", "--ipv6", "off", "--linux-dns-backend", "resolvconf",
             "--control", "--run-seconds", "90"],
        )

    def test_unused_placeholders_do_not_matter(self):
        argv = cli_contract.argv_for(
            "streams-client", listen="l", server="s", password="p", look_name="example.com",
            tun_addr="10.9.0.2/24", routes="10.9.0.1/32",
        )
        self.assertNotIn("look_name", argv)
        self.assertNotIn("10.9.0.2/24", argv)
        self.assertNotIn("example.com", argv)

    def test_missing_placeholder_is_a_contract_error(self):
        with self.assertRaises(CliContractError) as ctx:
            cli_contract.argv_for("streams-server", listen="127.0.0.1:1")
        self.assertIn("missing placeholder value", str(ctx.exception))
        self.assertIs(ctx.exception.status, RoleStatus.SUPPORTED)

    def test_unknown_role(self):
        with self.assertRaises(CliContractError):
            cli_contract.argv_for("does-not-exist")
        with self.assertRaises(CliContractError):
            cli_contract.unavailable_reason("does-not-exist")
        with self.assertRaises(KeyError):
            cli_contract.required_options("does-not-exist")


class SimulatedStatusTests(unittest.TestCase):
    """The gate mechanism stays covered even though the table currently has only supported roles."""

    def test_missing_and_awaiting_roles_are_blockers_unless_provisional(self):
        extra = {
            "sim-missing": RoleSpec("sim-missing", RoleStatus.MISSING, None, (), "removed feature", "no CLI path"),
            "sim-awaiting": RoleSpec(
                "sim-awaiting", RoleStatus.AWAITING_CONTRACT, "relay", ("relay", "--carrier", "{carrier}"),
                "unfinished feature", "flag not wired",
            ),
        }
        with mock.patch.dict(cli_contract.ROLES, extra):
            missing = cli_contract.unavailable_reason("sim-missing", allow_provisional=True)
            self.assertEqual(missing, "missing-feature [sim-missing]: removed feature: no CLI path")
            awaiting = cli_contract.unavailable_reason("sim-awaiting")
            self.assertEqual(awaiting, "awaiting-contract [sim-awaiting]: unfinished feature: flag not wired")
            self.assertIsNone(cli_contract.unavailable_reason("sim-awaiting", allow_provisional=True))
            blockers = cli_contract.role_blockers(("streams-server", "sim-missing", "sim-awaiting"))
            self.assertEqual(len(blockers), 2)
            self.assertTrue(blockers[0].startswith("missing-feature [sim-missing]"), blockers[0])
            self.assertTrue(blockers[1].startswith("awaiting-contract [sim-awaiting]"), blockers[1])
            argv = cli_contract.argv_for("sim-awaiting", allow_provisional=True, carrier="udp")
            self.assertEqual(argv, ["relay", "--carrier", "udp"])
            with self.assertRaises(CliContractError) as ctx:
                cli_contract.argv_for("sim-awaiting", carrier="udp")
            self.assertIn("awaiting-contract [sim-awaiting]", str(ctx.exception))


class OptionPreflightTests(unittest.TestCase):
    def test_required_options_deduplicated_and_ordered(self):
        self.assertEqual(
            cli_contract.required_options("streams-server"),
            ["--listen", "--password", "--carrier", "--pq"],
        )
        self.assertEqual(
            cli_contract.required_options("streams-client"),
            ["--listen", "--server", "--password", "--protocol", "--pq"],
        )
        self.assertEqual(
            cli_contract.required_options("streams-client-faketcp"),
            ["--listen", "--server", "--password", "--protocol", "--carrier", "--pq"],
        )
        self.assertEqual(cli_contract.required_options("vpn-gateway"), ["--config", "--state-file"])
        self.assertEqual(
            cli_contract.required_options("vpn-client"),
            ["--profile", "--password", "--interface", "--address", "--ipv6",
             "--linux-dns-backend", "--control", "--run-seconds"],
        )

    def test_unlisted_options_finds_wrong_contract(self):
        complete = " ".join(
            option for role in cli_contract.ROLES for option in cli_contract.required_options(role)
        )
        for role in cli_contract.ROLES:
            self.assertEqual(cli_contract.unlisted_options(role, complete), [], role)
        missing_carrier = complete.replace("--carrier", "")
        self.assertEqual(
            cli_contract.unlisted_options("streams-server-faketcp", missing_carrier), ["--carrier"]
        )
        missing_flag = complete.replace("--run-seconds", "")
        self.assertEqual(cli_contract.unlisted_options("vpn-client", missing_flag), ["--run-seconds"])

    def test_every_role_option_is_long_form(self):
        for role in cli_contract.ROLES:
            for option in cli_contract.required_options(role):
                self.assertTrue(option.startswith("--"), (role, option))
                self.assertNotIn(" ", option)
                self.assertNotIn("{", option)


class RoleTableTests(unittest.TestCase):
    def test_table_rows_matches_roles(self):
        rows = cli_contract.table_rows()
        self.assertEqual([row["role"] for row in rows], list(cli_contract.ROLES))
        for row in rows:
            self.assertEqual(row["status"], "supported", row["role"])
            self.assertTrue(row["command"], row["role"])
            self.assertTrue(row["argv"], row["role"])
            self.assertEqual(row["reason"], "", row["role"])
            self.assertTrue(row["feature"], row["role"])


if __name__ == "__main__":
    unittest.main()
