"""Pure model, scenario matrix and statistics for the Tsubasa parity benchmark.

No subprocesses or sockets here: everything in this module is deterministic and
covered by the stdlib unittest suite under ``tests/``.
"""

from __future__ import annotations

import json
import math
import re
import statistics
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Sequence

SCHEMA_ADAPTER = "tsubasa-parity-adapter/1"
SCHEMA_RUN = "tsubasa-parity-run/1"
PINNED_UPSTREAM_COMMIT = "0fcb1e03fa8871aedeba6797a397129bd3f711ff"
PINNED_YAMABIKO_COMMIT = "f1d997df287856a0b1fd35ba2fb879c212d7e290"

# The suite defaults used by parity_bench.py when --adapters is omitted.
DEFAULT_ADAPTER_IDS = {
    "netem": ("upstream-tun", "our-tun"),
    "loopback": ("upstream-direct",),
}

VALID_CARRIERS = ("udp", "fake-tcp", "auto")
# Both endpoints expose only FEC off and an adaptive-FEC profile. A fixed
# repair count is not a supported treatment in either pinned TUN CLI; see
# our_tun_profile_knobs() and the README's profile/flag table.
PROFILE_SETTINGS = ("base", "adaptive")
# Workload application protocols an adapter can drive (see workload.py).
VALID_APPS = ("udp-echo", "socks5-udp", "socks5-tcp")


class AdapterError(ValueError):
    """Raised for an invalid adapter document or unrenderable placeholder."""


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------


@dataclass
class Adapter:
    id: str
    description: str = ""
    mode: str = "direct"
    server_argv: list[str] = field(default_factory=list)
    client_argv: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    ready_regex_server: str = ""
    ready_regex_client: str = ""
    settings: dict[str, list[str]] = field(default_factory=dict)
    transport_args: dict[str, list[str]] = field(default_factory=dict)
    carriers: list[str] = field(default_factory=lambda: ["udp"])
    files: list[dict[str, str]] = field(default_factory=list)
    requires_root: bool = False
    notes: str = ""
    source: str = "builtin"
    apps: list[str] = field(default_factory=lambda: ["udp-echo"])
    # A userspace server (our-tun's Layer 3 gateway or our relay proxy) has no
    # kernel TUN that would make the shared echo IP local to the server
    # namespace. The runner adds TUN_SERVER_IP/32 on the server's lo instead.
    needs_server_echo_alias: bool = False

    def to_dict(self) -> dict:
        data = asdict(self)
        data["schema"] = SCHEMA_ADAPTER
        return data


_TOKEN_RE = re.compile(r"\{([a-z][a-z0-9_]*)\}")


def render_tokens(
    tokens: Sequence[str],
    context: dict[str, Any],
    *,
    setting_args: Sequence[str] = (),
    transport_args: Sequence[str] = (),
    adapter_id: str = "",
) -> list[str]:
    """Expand an argv template.

    ``{setting_args}`` and ``{transport_args}`` are whole-token expansions of
    argv lists.  Other ``{name}`` references are replaced inside a token by a
    context value.  Unknown names are an error rather than silently empty.
    """
    out: list[str] = []
    for token in tokens:
        if token == "{setting_args}":
            out.extend(str(x) for x in setting_args)
            continue
        if token == "{transport_args}":
            out.extend(str(x) for x in transport_args)
            continue

        def replace(match: re.Match[str]) -> str:
            key = match.group(1)
            if key not in context:
                raise AdapterError(
                    f"adapter {adapter_id or '?'}: no value for placeholder {{{key}}} in token {token!r}"
                )
            value = context[key]
            if value is None:
                raise AdapterError(
                    f"adapter {adapter_id or '?'}: placeholder {{{key}}} has no value in this mode"
                )
            return str(value)

        out.append(_TOKEN_RE.sub(replace, token))
    return out


def _string_list(value: Any, field_name: str, adapter_id: str) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(v, str) for v in value):
        raise AdapterError(f"adapter {adapter_id}: {field_name} must be a list of strings")
    return list(value)


def adapter_from_dict(payload: dict, *, source: str = "<memory>") -> Adapter:
    if not isinstance(payload, dict):
        raise AdapterError(f"adapter from {source} must be a JSON object")
    schema = payload.get("schema")
    if schema != SCHEMA_ADAPTER:
        raise AdapterError(f"adapter from {source}: schema must be {SCHEMA_ADAPTER!r}, got {schema!r}")
    adapter_id = payload.get("id")
    if not isinstance(adapter_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", adapter_id):
        raise AdapterError(f"adapter from {source}: id must match [A-Za-z0-9_.-]+")
    mode = payload.get("mode", "direct")
    if mode not in ("direct", "tun", "proxy"):
        raise AdapterError(f"adapter {adapter_id}: mode must be direct, tun or proxy")
    apps = payload.get("apps", ["udp-echo"])
    if not isinstance(apps, list) or not apps or any(app not in VALID_APPS for app in apps):
        raise AdapterError(f"adapter {adapter_id}: apps must be a non-empty list drawn from {list(VALID_APPS)}")
    needs_server_echo_alias = payload.get("needs_server_echo_alias", False)
    if not isinstance(needs_server_echo_alias, bool):
        raise AdapterError(f"adapter {adapter_id}: needs_server_echo_alias must be a boolean")
    if needs_server_echo_alias and mode not in ("tun", "proxy"):
        raise AdapterError(f"adapter {adapter_id}: needs_server_echo_alias is only valid for mode=tun or mode=proxy")
    settings = payload.get("settings")
    if not isinstance(settings, dict) or not settings:
        raise AdapterError(f"adapter {adapter_id}: settings must be a non-empty object")
    parsed_settings: dict[str, list[str]] = {}
    for key, value in settings.items():
        if not isinstance(key, str) or not key:
            raise AdapterError(f"adapter {adapter_id}: setting names must be non-empty strings")
        parsed_settings[key] = _string_list(value, f"settings.{key}", adapter_id)
    carriers = payload.get("carriers", ["udp"])
    if not isinstance(carriers, list) or not carriers:
        raise AdapterError(f"adapter {adapter_id}: carriers must be a non-empty list")
    for carrier in carriers:
        if carrier not in VALID_CARRIERS:
            raise AdapterError(f"adapter {adapter_id}: unknown carrier {carrier!r}")
    transport_args = payload.get("transport_args", {})
    if not isinstance(transport_args, dict):
        raise AdapterError(f"adapter {adapter_id}: transport_args must be an object")
    parsed_transport: dict[str, list[str]] = {}
    for key, value in transport_args.items():
        parsed_transport[key] = _string_list(value, f"transport_args.{key}", adapter_id)
    for carrier in carriers:
        if carrier not in parsed_transport:
            raise AdapterError(
                f"adapter {adapter_id}: carrier {carrier!r} listed but transport_args has no entry for it"
            )
    server_argv = _string_list(payload.get("server_argv", []), "server_argv", adapter_id)
    client_argv = _string_list(payload.get("client_argv", []), "client_argv", adapter_id)
    if not server_argv or not client_argv:
        raise AdapterError(f"adapter {adapter_id}: server_argv and client_argv are required")
    for field_name, argv in (("server_argv", server_argv), ("client_argv", client_argv)):
        # Flags can be routed inline, or a per-profile/per-carrier artifact can be
        # selected through its filename. Both variants must stay observable to
        # the schema so a custom adapter cannot silently ignore the harness choice.
        joined = " ".join(argv)
        if "{setting_args}" not in argv and "{setting}" not in joined:
            raise AdapterError(f"adapter {adapter_id}: {field_name} must contain {{setting_args}} or select a per-setting file with {{setting}}")
        if "{transport_args}" not in argv and "{transport}" not in joined:
            raise AdapterError(f"adapter {adapter_id}: {field_name} must contain {{transport_args}} or select a per-carrier file with {{transport}}")
    ready_server = payload.get("ready_regex_server", "")
    ready_client = payload.get("ready_regex_client", "")
    if not isinstance(ready_server, str) or not isinstance(ready_client, str):
        raise AdapterError(f"adapter {adapter_id}: ready regexes must be strings")
    for regex in (ready_server, ready_client):
        try:
            re.compile(regex)
        except re.error as exc:
            raise AdapterError(f"adapter {adapter_id}: invalid ready regex: {exc}") from exc
    env = payload.get("env", {})
    if not isinstance(env, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in env.items()):
        raise AdapterError(f"adapter {adapter_id}: env must be an object of string values")
    files = payload.get("files", [])
    if not isinstance(files, list):
        raise AdapterError(f"adapter {adapter_id}: files must be a list")
    parsed_files: list[dict[str, str]] = []
    for item in files:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get("content"), str):
            raise AdapterError(f"adapter {adapter_id}: each file needs string path and content")
        parsed_files.append({"path": item["path"], "content": item["content"]})
    return Adapter(
        id=adapter_id,
        description=str(payload.get("description", "")),
        mode=mode,
        server_argv=server_argv,
        client_argv=client_argv,
        env=dict(env),
        ready_regex_server=ready_server,
        ready_regex_client=ready_client,
        settings=parsed_settings,
        transport_args=parsed_transport,
        carriers=list(carriers),
        files=parsed_files,
        requires_root=bool(payload.get("requires_root", False)),
        notes=str(payload.get("notes", "")),
        source=source,
        apps=list(apps),
        needs_server_echo_alias=needs_server_echo_alias,
    )


def load_adapter_file(path: str) -> list[Adapter]:
    with open(path, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    if isinstance(payload, dict) and "adapters" in payload:
        items = payload["adapters"]
        if not isinstance(items, list):
            raise AdapterError(f"adapter file {path}: adapters must be a list")
    elif isinstance(payload, list):
        items = payload
    else:
        items = [payload]
    return [adapter_from_dict(item, source=path) for item in items]


OUR_TUN_PASSWORD_ENV = "TSUBASA_PARITY_PASSWORD"
OUR_TUN_CLIENT_V4 = "10.111.222.1"
OUR_TUN_GATEWAY_V4 = "10.111.222.2"
_JSON_PORT_PLACEHOLDER = '"@@wire_port@@"'
# The server config and client profile spell the same carrier policy differently.
OUR_TUN_SERVER_TRANSPORT = {"udp": "udp", "fake-tcp": "faketcp", "auto": "auto"}
OUR_TUN_CLIENT_CARRIER = {"udp": "udp", "fake-tcp": "fake-tcp", "auto": "auto"}


def our_tun_profile_knobs(setting: str) -> dict[str, Any]:
    """Latest TransportOptions knobs for the two supported benchmark profiles."""
    if setting == "base":
        return {"fec_generation": 16, "fec_repairs": 0, "harq": False, "reorder": False}
    if setting == "adaptive":
        # FEC-enabled LatestSession always runs AdaptiveFecController; there is
        # no fixed-repair CLI/profile switch. ``fecRepairs`` only seeds the
        # opening count (and is 1 here because HARQ requires a non-zero seed).
        # The adaptive controller may send fewer or more repairs afterwards.
        return {"fec_generation": 16, "fec_repairs": 1, "harq": True, "reorder": True}
    raise AdapterError(
        f"our-tun has no profile {setting!r}; supported profiles are base (FEC off) and adaptive "
        "(latest AdaptiveFecController; generation 16, opening repairs 1, HARQ/reorder on). "
        "There is no fixed-FEC profile: TunCommand rejects --fec-mode fixed and --fec-repairs only sets the opening count"
    )


def _json_template(document: dict[str, Any]) -> str:
    text = json.dumps(document, indent=2) + "\n"
    return text.replace(_JSON_PORT_PLACEHOLDER, "{wire_port}")


def our_tun_server_config(setting: str, transport: str = "udp") -> str:
    """Per-case strict unified server config (schema v4, streams enabled, shared password)."""
    knobs = our_tun_profile_knobs(setting)
    if transport not in OUR_TUN_SERVER_TRANSPORT:
        raise AdapterError(f"our-tun server config has no carrier {transport!r}; supported: {', '.join(OUR_TUN_SERVER_TRANSPORT)}")
    return _json_template({
        "schema": "tsubasa-sharp.server.config",
        "version": 4,
        "mode": "server",
        "streams": True,
        "transport": OUR_TUN_SERVER_TRANSPORT[transport],
        "listen": {"host": "{server_ip}", "port": "@@wire_port@@"},
        "advertise": {"host": "{server_ip}", "port": "@@wire_port@@"},
        "name": f"parity-our-tun-{setting}",
        "password": "{password}",
        "peers": [],
        "fecGeneration": knobs["fec_generation"],
        "fecRepairs": knobs["fec_repairs"],
        "harq": knobs["harq"],
        "reorder": knobs["reorder"],
        "gateway": {
            "allowedNetworks": ["0.0.0.0/0"],
            "clientNetworks": ["10.111.222.0/24"],
            "localAddresses": [OUR_TUN_GATEWAY_V4],
            "dnsUpstream": ["1.1.1.1", "9.9.9.9"],
            "maxPacketBytes": 65575,
            "maxSessions": 64,
            "maxDeclaredPrefixesPerClient": 8,
            "enableIpv6": False,
            "clientToClient": False,
        },
    })


def our_tun_client_profile(setting: str, transport: str = "udp") -> str:
    """Per-case strict client profile (schema v1) consumed by ``tun --profile``."""
    knobs = our_tun_profile_knobs(setting)
    if transport not in OUR_TUN_CLIENT_CARRIER:
        raise AdapterError(f"our-tun client profile has no carrier {transport!r}; supported: {', '.join(OUR_TUN_CLIENT_CARRIER)}")
    return _json_template({
        "schema": "tsubasa-sharp.client-profile",
        "version": 1,
        "profile": {
            "name": f"parity-our-tun-{setting}",
            "serverHost": "{server_ip}",
            "serverPort": "@@wire_port@@",
            "passwordEnvironmentVariable": OUR_TUN_PASSWORD_ENV,
            "fecGeneration": knobs["fec_generation"],
            "fecRepairs": knobs["fec_repairs"],
            "harq": knobs["harq"],
            "reorder": knobs["reorder"],
            "obfsPrefix": "off",
            "carrier": OUR_TUN_CLIENT_CARRIER[transport],
        },
    })


def our_proxy_client_profile() -> str:
    """Version-1 client profile for the stream proxy commands.

    The profile's carrier is a fixed UDP default; the our-socks5 adapter passes the
    scenario carrier explicitly on both relay and socks5 commands. The stream
    path does not implement outer FEC/HARQ/reorder, so these required profile
    values (matching adaptive) are ignored with a warning on stderr.
    """
    knobs = our_tun_profile_knobs("adaptive")
    return _json_template({
        "schema": "tsubasa-sharp.client-profile",
        "version": 1,
        "profile": {
            "name": "parity-our-proxy",
            "serverHost": "{server_ip}",
            "serverPort": "@@wire_port@@",
            "passwordEnvironmentVariable": OUR_TUN_PASSWORD_ENV,
            "fecGeneration": knobs["fec_generation"],
            "fecRepairs": knobs["fec_repairs"],
            "harq": knobs["harq"],
            "reorder": knobs["reorder"],
            "obfsPrefix": "off",
            "carrier": "udp",
        },
    })


def yamabiko_proxy_config(streams_udp: bool) -> str:
    """yamabiko f1d997d config for its SOCKS5/HTTP proxy mode (no kernel TUN).

    Uses the adaptive profile (FEC enabled, gen 16, min floor 0, target 0.001,
    HARQ and reorder on) and disables shaping/CC/obfs/calibration like the
    other upstream adapters. This is upstream's adaptive controller, not a
    fixed repair count. ``streams_udp`` selects datagram-on-stream UDP or the
    packet path for UDP; TCP always ends at the exit as a stream.
    """
    return "\n".join([
        "# Generated per case by scripts/bench/parity/benchlib.py (upstream-yamabiko* adapters).",
        '{} = "{{password}}"'.format("pass" + "word"),
        'server = "{server_wire_addr}"',
        'mode = "proxy"',
        'socks-listen = "{app_listen}"',
        'transport = "udp"',
        'tun-addr = "10.252.0.2/24"',
        "tun-mtu = 1380",
        "mtu = 1452",
        'window = "none"',
        "calibrate = false",
        "pmtu = false",
        "paths = 1",
        "reorder = true",
        'look = "none"',
        "",
        "[fec]",
        "enabled = true",
        "gen = 16",
        "min = 0",
        "target = 0.001",
        "harq = true",
        "",
        "[cc]",
        "enabled = false",
        "",
        "[obfs]",
        "enabled = false",
        "",
        "[streams]",
        "tcp = true",
        "udp = " + ("true" if streams_udp else "false"),
        "",
    ])


def builtin_adapters() -> dict[str, Adapter]:
    # Upstream's only FEC-on policy adapts repairs to measured loss. -fec-min is
    # a redundancy floor (0 allows upstream's calm floor), not a fixed count;
    # -fec-target is its residual-loss target. Our controller is a different
    # implementation and exposes neither knob, so this is an adaptive-vs-adaptive
    # treatment, not a matched FEC algorithm comparison.
    upstream_settings = {
        "base": ["-fec=false", "-harq=false", "-reorder=false"],
        "adaptive": ["-fec=true", "-harq=true", "-fec-gen", "16", "-fec-min", "0", "-fec-target", "0.001", "-reorder=true"],
    }
    upstream_transports = {
        "udp": ["-transport", "udp"],
        "fake-tcp": ["-transport", "faketcp"],
        "auto": ["-transport", "auto"],
    }
    # The server and client flag sets differ: -calibrate/-pmtu/-paths exist only
    # on the client, while -window exists on both (set to none = no shaping).
    server_common = ["-password", "{password}", "-window", "none", "-cc=false", "-obfs=false", "-look", ""]
    client_common = ["-password", "{password}", "-window", "none", "-calibrate=false", "-pmtu=false", "-cc=false", "-obfs=false", "-look", "", "-paths", "1"]
    our_files: list[dict[str, str]] = []
    for setting in PROFILE_SETTINGS:
        for carrier in VALID_CARRIERS:
            our_files.append({"path": f"our-server-{setting}-{carrier}.json", "content": our_tun_server_config(setting, carrier)})
            our_files.append({"path": f"our-tun-{setting}-{carrier}.json", "content": our_tun_client_profile(setting, carrier)})
    yamabiko_server_argv = [
        "{upstream_tun}", "-mode", "server", "-listen", "{server_wire_addr}", "-tun", "{tun_server_name}",
        "-tun-addr", "{tun_server_addr}", "-tun-mtu", "1380", "-password", "{password}", "-streams",
        "-transport", "udp", "-window", "none", "-cc=false", "-obfs=false", "-look", "",
        "-fec=true", "-harq=true", "-fec-gen", "16", "-fec-min", "0", "-fec-target", "0.001", "-reorder=true",
        "{transport_args}", "{setting_args}",
    ]
    yamabiko_ready = r"(?s)(?=.*yamabiko: SOCKS5/HTTP inbound on )(?=.*the exit takes streams)"
    adapters = [
        Adapter(
            id="upstream-direct",
            description="Pinned upstream tsubasa-server/tsubasa-client (UDP, faketcp, auto). Reference only: the current Tsubasa-Sharp CLI has no direct client/server mode.",
            mode="direct",
            server_argv=["{upstream_server}", "-listen", "{server_wire_addr}", "-upstream", "{echo_addr}"] + server_common + ["{transport_args}", "{setting_args}"],
            client_argv=["{upstream_client}", "-listen", "{app_listen}", "-server", "{server_wire_addr}"] + client_common + ["{transport_args}", "{setting_args}"],
            ready_regex_server=r"\| window IPtot ",
            ready_regex_client=r"tsubasa-client: .*\| window ",
            settings=upstream_settings,
            transport_args=upstream_transports,
            carriers=["udp", "fake-tcp", "auto"],
            requires_root=False,  # runner adds a root requirement for fake-tcp/auto transports
            notes="Reference only. server_common/client_common explicitly disable window shaping/calibration/PMTU/paths/CC/obfs/look; base turns FEC/HARQ/reorder off and adaptive selects upstream's only FEC-on controller (gen 16, -fec-min 0 floor, target 0.001, HARQ/reorder). Transport args precede setting args; -fec-min is not a fixed count.",
        ),
        Adapter(
            id="upstream-tun",
            description="Pinned upstream tsubasa-tun client/server with kernel TUN (Linux only, root).",
            mode="tun",
            server_argv=["{upstream_tun}", "-mode", "server", "-listen", "{server_wire_addr}", "-tun", "{tun_server_name}", "-tun-addr", "{tun_server_addr}", "-tun-mtu", "1380"] + server_common + ["{transport_args}", "{setting_args}"],
            client_argv=["{upstream_tun}", "-mode", "client", "-server", "{server_wire_addr}", "-tun", "{tun_client_name}", "-tun-addr", "{tun_client_addr}", "-tun-mtu", "1380"] + client_common + ["{transport_args}", "{setting_args}"],
            ready_regex_server=r"tsubasa-tun (?:server \[|dual UDP\+faketcp server|dual server:)",
            ready_regex_client=r"tsubasa-tun client: .* <->",
            settings=dict(upstream_settings),
            transport_args=dict(upstream_transports),
            carriers=["udp", "fake-tcp", "auto"],
            requires_root=True,
            notes=("Applies the same explicit server_common/client_common as upstream-direct: -window none, -cc=false, -obfs=false, -look ''; the client also gets -calibrate=false -pmtu=false -paths 1. "
                   "base = FEC/HARQ/reorder off. adaptive = upstream's only FEC-on controller: -fec=true -harq=true -fec-gen 16 -fec-min 0 -fec-target 0.001 -reorder=true. "
                   "-fec-min is a floor (keeping upstream's calm floor enabled), not a fixed repair count. Transport args precede setting args. "
                   "Nested inside fresh netns; needs /dev/net/tun on the Linux host and CAP_NET_ADMIN."),
        ),
        Adapter(
            id="our-tun",
            description="Current Tsubasa-Sharp CLI: `serve --config` latest Layer 3 gateway + `tun --profile` raw-IP TUN over the latest UDP, fake-TCP or auto carrier.",
            mode="tun",
            server_argv=["{dotnet}", "{cli_dll}", "serve", "--config", "{run_dir}/our-server-{setting}-{transport}.json", "--state-file", "{run_dir}/our-serve-{setting}-{transport}.state.json", "{setting_args}"],
            client_argv=["{python}", "{netns_etc_guard_py}", "--", "{dotnet}", "{cli_dll}", "tun", "--profile", "{run_dir}/our-tun-{setting}-{transport}.json", "--password", "{password}", "--interface", "{tun_client_name}", "--mtu", "1380", "--address", OUR_TUN_CLIENT_V4, "--ipv6", "off", "--linux-dns-backend", "resolvconf", "--journal", "{run_dir}/our-tun-{setting}-{transport}.journal.json", "--control", "{setting_args}", "{transport_args}"],
            env={"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1"},
            ready_regex_server=r"tsubasa-sharp serve: running protocol=latest-server transport=(?:udp|faketcp|auto) streams=(?:True|False) listen=",
            ready_regex_client=r'"event":"ready","command":"tun"',
            settings={setting: [] for setting in PROFILE_SETTINGS},
            transport_args={"udp": ["--transport", "udp"], "fake-tcp": ["--transport", "faketcp"], "auto": ["--transport", "auto"]},
            carriers=list(VALID_CARRIERS),
            files=our_files,
            requires_root=True,
            notes=("Latest raw-IP TUN path only over UDP, fake-TCP or auto. Per-case server config (schema v3, shared password, peers=[]) and client profile carry the profile and carrier: "
                   "base = FEC off/HARQ off/reorder off. adaptive = FEC enabled with the latest AdaptiveFecController (generation 16, opening repairs 1), HARQ on, reorder on. "
                   "No fixed-FEC profile exists: TunCommand rejects --fec-mode fixed, --fec-repairs is only the opening count, and the CLI/profile cannot set MinRedundancy or ResidualTarget. "
                   "Upstream adaptive uses its own controller with -fec-min 0 (a floor, not a fixed count) and target 0.001; this is adaptive-vs-adaptive, not a matched FEC algorithm. "
                   "--ipv6 off avoids requiring an IPv6 default route in the netns; the tun process runs under netns_etc_guard.py so its resolvconf DNS changes touch only a private tmpfs /etc, never the host. "
                   "The server config transport is udp, faketcp or auto; the client passes the matching --transport udp|faketcp|auto explicitly (overriding the profile carrier). "
                   "auto tries UDP and adds fake-TCP when the platform probe succeeds; in carrier-udp-block-auto the relay's UDP forwarding is then dropped and delivery must continue over fake-TCP. "
                   "fake-TCP/auto need Linux raw sockets plus RST suppression via iptables or nftables with CAP_NET_RAW/CAP_NET_ADMIN (root in the workflow). "
                   "The userspace gateway has no kernel TUN, so the runner makes the shared echo target 10.252.0.1/32 local on the server namespace's lo."),
            apps=["udp-echo"],
            needs_server_echo_alias=True,
        ),
        Adapter(
            id="upstream-yamabiko",
            description="Pinned yamabiko f1d997d in SOCKS5/HTTP proxy mode against the pinned upstream tsubasa-tun server (-streams): proxied TCP CONNECT as exit-side streams.",
            mode="proxy",
            server_argv=yamabiko_server_argv,
            client_argv=["{upstream_yamabiko}", "-config", "{run_dir}/yamabiko.toml", "{transport_args}", "{setting_args}"],
            ready_regex_server=r"tsubasa-tun (?:server \[|dual UDP\+faketcp server|dual server:)",
            ready_regex_client=yamabiko_ready,
            settings={"adaptive": []},
            transport_args={"udp": []},
            carriers=["udp"],
            files=[{"path": "yamabiko.toml", "content": yamabiko_proxy_config(streams_udp=False)}],
            requires_root=False,
            notes=("Runs only the proxy-tcp-adaptive scenario (app socks5-tcp). yamabiko listens on 127.0.0.1:app_port in the client netns; the workload opens a SOCKS5 CONNECT to echo_target and frames echo packets with a 4-byte length prefix. "
                   "The upstream tsubasa-tun server runs with -streams and the adaptive profile flags (fec.enabled=true, gen 16, min floor 0, target 0.001, harq=true, reorder=true) matching yamabiko's generated TOML. "
                   "The proxy adapters expose adaptive only; there is no fixed-repair proxy profile. TCP must end at the exit as a stream; readiness requires both the SOCKS inbound line and yamabiko's 'the exit takes streams' log. "
                   "No kernel TUN and no tun_device are needed for yamabiko itself; netns root is still required by the netem suite."),
            apps=["socks5-tcp"],
        ),
        Adapter(
            id="upstream-yamabiko-udp",
            description="Pinned yamabiko f1d997d SOCKS5 proxy mode with [streams] udp=true: proxied UDP as datagrams on exit-side streams.",
            mode="proxy",
            server_argv=yamabiko_server_argv,
            client_argv=["{upstream_yamabiko}", "-config", "{run_dir}/yamabiko.toml", "{transport_args}", "{setting_args}"],
            ready_regex_server=r"tsubasa-tun (?:server \[|dual UDP\+faketcp server|dual server:)",
            ready_regex_client=yamabiko_ready,
            settings={"adaptive": []},
            transport_args={"udp": []},
            carriers=["udp"],
            files=[{"path": "yamabiko.toml", "content": yamabiko_proxy_config(streams_udp=True)}],
            requires_root=False,
            notes=("Runs only the proxy-udp-adaptive scenario (app socks5-udp). Same adaptive profile and upstream -streams server as upstream-yamabiko, but [streams] udp=true makes yamabiko send SOCKS5 UDP ASSOCIATE flows as datagrams on streams; the workload wraps echo datagrams in RFC 1928 UDP request headers. "
                   "Readiness also requires 'the exit takes streams'; the pinned 0fcb1e0 server advertises datagram streams together with streams."),
            apps=["socks5-udp"],
        ),
    ]
    our_relay_server_argv = ["{dotnet}", "{cli_dll}", "relay", "--listen", "{server_wire_addr}", "--password", "{password}", "{setting_args}", "{transport_args}"]
    our_relay_ready = r"tsubasa-sharp relay: ready listen=\S+ carriers=(?:udp|udp,fake-tcp) carrier-mode=(?:udp|fake-tcp|auto) capabilities=0x[0-9A-Fa-f]+ streams=upstream udp=stream"
    our_relay_transport_args = {"udp": ["--carrier", "udp"], "fake-tcp": ["--carrier", "fake-tcp"], "auto": ["--carrier", "auto"]}
    our_proxy_notes = (
        "Current Tsubasa-Sharp CLI only: latest authenticated relay (`relay --carrier udp|fake-tcp|auto`) plus the SOCKS5 stream proxy (`socks5 --protocol socks5`) on the same host. "
        "The client and relay receive the same explicit `--carrier`: udp is UDP only; fake-tcp is plain raw-TCP fake-TCP (requires Linux raw sockets/RST suppression or Windows WinDivert as Administrator); auto starts on UDP and adds a measured fake-TCP fallback carrier when raw support is available, otherwise stays UDP-only. "
        "Relay readiness includes `carrier-mode=...` and reports `carriers=udp` or `carriers=udp,fake-tcp` depending on raw fake-TCP availability. "
        "The relay is the latest v2 authenticated transport (CapStream/CapDatagram; logs report `udp=stream`), with no outer FEC or reorder flag. "
        "The client profile's required FEC/HARQ/reorder fields are ignored by the stream proxy (one stderr warning); the proxy adapter exposes only the adaptive scenario label and is a proxy-path comparison, not a matched FEC comparison. "
        "The relay runs in the server netns and dials the shared echo target 10.252.0.1 directly (userspace, no kernel TUN), so the runner adds 10.252.0.1/32 on the server namespace's lo. "
        "The SOCKS5 proxy socket binds `app_listen` (127.0.0.1:app_port) in the client netns; readiness requires the relay ready line and the JSON control ready event. "
        "Netns root is required; no /dev/net/tun is needed for these proxy adapters."
    )
    adapters.extend([
        Adapter(
            id="our-socks5",
            description="Current Tsubasa-Sharp CLI latest relay (`relay --carrier udp|fake-tcp|auto`) + `socks5 --protocol socks5 --carrier ...` stream proxy; plain auto can add measured fake-TCP fallback where raw support exists.",
            mode="proxy",
            server_argv=our_relay_server_argv,
            client_argv=["{dotnet}", "{cli_dll}", "socks5", "--profile", "{run_dir}/our-proxy-profile.json", "--password", "{password}", "--listen", "{app_listen}", "--protocol", "socks5", "--control", "{setting_args}", "{transport_args}"],
            env={"DOTNET_CLI_TELEMETRY_OPTOUT": "1", "DOTNET_NOLOGO": "1"},
            ready_regex_server=our_relay_ready,
            ready_regex_client=r'"event":"ready","command":"socks5"',
            settings={"adaptive": []},
            transport_args=our_relay_transport_args,
            carriers=list(VALID_CARRIERS),
            files=[{"path": "our-proxy-profile.json", "content": our_proxy_client_profile()}],
            requires_root=False,
            notes=(our_proxy_notes + " Apps: `socks5-tcp` (CONNECT to echo_target, length-prefixed stream) and `socks5-udp` (RFC 1928 UDP ASSOCIATE; latest relay datagram streams accept at most 1136-byte payloads with 1200-byte stream packets, so every proxy-udp scenario sends 1024-byte packets). The profile carrier remains udp and the explicit --carrier overrides it for each scenario. Auto proxy scenarios have no UDP-block fault; they exercise carrier startup/fallback plumbing under impairment, not a forced failover. Fake-TCP/auto proxy scenarios currently have no pinned yamabiko baseline (yamabiko adapters are UDP only)."),
            apps=["socks5-tcp", "socks5-udp"],
            needs_server_echo_alias=True,
        ),
    ])
    return {adapter.id: adapter for adapter in adapters}


def default_adapter_ids(suite: str) -> list[str]:
    if suite not in DEFAULT_ADAPTER_IDS:
        raise ValueError(f"unknown suite {suite!r}")
    return list(DEFAULT_ADAPTER_IDS[suite])

def select_adapters(
    ids: Iterable[str] | None,
    files: Iterable[str] = (),
    *,
    use_builtins: bool = True,
) -> list[Adapter]:
    """Build the adapter list: built-ins first, then files override/add by id."""
    registry: dict[str, Adapter] = builtin_adapters() if use_builtins else {}
    for path in files:
        for adapter in load_adapter_file(path):
            adapter.source = path
            registry[adapter.id] = adapter
    if ids is None:
        wanted = default_adapter_ids("netem")
    else:
        wanted = [item.strip() for item in ids if item.strip()]
    result: list[Adapter] = []
    for adapter_id in wanted:
        if adapter_id not in registry:
            raise AdapterError(
                f"unknown adapter {adapter_id!r}; available: {', '.join(sorted(registry))} (or pass --adapter-file)"
            )
        result.append(registry[adapter_id])
    return result


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Scenario:
    id: str
    suite: str
    setting: str
    title: str = ""
    transport: str = "udp"
    delay_ms: float = 0.0
    jitter_ms: float = 0.0
    loss_pct: float = 0.0
    reorder_pct: float = 0.0
    reorder_corr_pct: float = 50.0
    rate_mbit: int = 0
    limit: int = 20000
    pps: int = 0
    window: int = 1024
    payload_bytes: int = 1200
    duration_s: float = 6.0
    warmup_s: float = 1.5
    drain_s: float = 1.2
    interval_ms: float = 500.0
    timeline: bool = False
    fault: dict | None = None
    # Workload application protocol this scenario needs (adapter.apps must
    # include it; runner picks the echo server and load client accordingly).
    app: str = "udp-echo"

    def to_dict(self) -> dict:
        return asdict(self)

    def uses_netem(self) -> bool:
        return self.suite == "netem" and (
            self.delay_ms > 0 or self.jitter_ms > 0 or self.loss_pct > 0 or self.reorder_pct > 0 or self.rate_mbit > 0
        )


def netem_spec(scenario: Scenario, *, loss_override: float | None = None) -> list[str] | None:
    """Return `tc qdisc ... netem` arguments for a scenario, or None for no qdisc.

    ``loss_override`` is used by the blackout fault (100) and by restore
    (``scenario.loss_pct``).  During a full blackout reorder is dropped so the
    qdisc stays a simple loss-100 tail drop.
    """
    if scenario.suite != "netem":
        return None
    loss = scenario.loss_pct if loss_override is None else loss_override
    reorder = scenario.reorder_pct if loss_override is None else 0.0
    if not (scenario.delay_ms > 0 or scenario.jitter_ms > 0 or loss > 0 or reorder > 0 or scenario.rate_mbit > 0):
        return None
    args: list[str] = []
    if scenario.delay_ms > 0 or scenario.jitter_ms > 0:
        args += ["delay", _fmt_ms(scenario.delay_ms)]
        if scenario.jitter_ms > 0:
            args.append(_fmt_ms(scenario.jitter_ms))
    if loss > 0:
        args += ["loss", f"{_fmt_num(loss)}%"]
    if reorder > 0:
        args += ["reorder", f"{_fmt_num(reorder)}%", f"{_fmt_num(scenario.reorder_corr_pct)}%"]
    if scenario.rate_mbit > 0:
        args += ["rate", f"{scenario.rate_mbit}mbit"]
    if scenario.limit > 0:
        args += ["limit", str(scenario.limit)]
    return args


def _fmt_num(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else f"{value:g}"


def _fmt_ms(value: float) -> str:
    return f"{_fmt_num(value)}ms"


def scenario_netem_text(scenario: Scenario) -> str:
    if scenario.suite == "loopback":
        return "host loopback, no qdisc"
    if not scenario.uses_netem():
        return "netns, no qdisc"
    bits: list[str] = []
    if scenario.delay_ms > 0 or scenario.jitter_ms > 0:
        text = f"delay {_fmt_num(scenario.delay_ms)}ms"
        if scenario.jitter_ms > 0:
            text += f" ±{_fmt_num(scenario.jitter_ms)}ms"
        bits.append(text)
    if scenario.loss_pct > 0:
        bits.append(f"loss {_fmt_num(scenario.loss_pct)}%")
    if scenario.reorder_pct > 0:
        bits.append(f"reorder {_fmt_num(scenario.reorder_pct)}%/{_fmt_num(scenario.reorder_corr_pct)}%")
    if scenario.rate_mbit > 0:
        bits.append(f"rate {scenario.rate_mbit} Mbit")
    if scenario.fault:
        if scenario.fault.get("kind") == "blackout":
            bits.append(f"blackout {scenario.fault.get('duration_s', 1.0)}s at t={scenario.fault.get('at_s', 0)}s")
        elif scenario.fault.get("kind") == "udp_block":
            bits.append(f"UDP block at t={scenario.fault.get('at_s', 0)}s")
    return ", ".join(bits)


def make_scenarios(suite: str) -> list[Scenario]:
    if suite not in ("loopback", "netem"):
        raise ValueError(f"unknown suite {suite!r}")
    scenarios: list[Scenario] = []
    if suite == "loopback":
        for setting in PROFILE_SETTINGS:
            scenarios.append(Scenario(
                id=f"loopback-throughput-{setting}", suite="loopback", setting=setting,
                title="No-impairment host-loopback windowed throughput/CPU; delivery_ratio reported",
                pps=0, window=128, duration_s=8.0, warmup_s=1.5, drain_s=1.2,
            ))
        return scenarios

    for setting in PROFILE_SETTINGS:
        scenarios.append(Scenario(
            id=f"throughput-clean-{setting}", suite="netem", setting=setting,
            title="No-impairment netns path (no qdisc): windowed throughput/CPU; delivery_ratio reported",
            pps=0, window=256, duration_s=8.0, warmup_s=1.5, drain_s=1.2,
        ))
    for loss in (0, 1, 5, 10, 20):
        scenarios.append(Scenario(
            id=f"loss-{loss:02d}-adaptive", suite="netem", setting="adaptive",
            title=f"Uniform {loss}% loss, 60 ms RTT, 100 Mbit, adaptive profile",
            delay_ms=60, loss_pct=loss, rate_mbit=100, pps=1000, duration_s=8.0,
            warmup_s=1.5, drain_s=1.2,
        ))
    scenarios.append(Scenario(
        id="reorder-25-adaptive", suite="netem", setting="adaptive",
        title="25% reorder (50% correlation), 20 ms delay, 5 ms jitter, adaptive profile",
        delay_ms=20, jitter_ms=5, reorder_pct=25, rate_mbit=100, pps=1000, duration_s=6.0,
    ))
    for rtt in (20, 100, 200):
        scenarios.append(Scenario(
            id=f"rtt-{rtt}-adaptive", suite="netem", setting="adaptive",
            title=f"{rtt} ms RTT ({rtt // 2} ms delay each way), no loss, 100 Mbit, adaptive profile",
            delay_ms=rtt / 2, rate_mbit=100, pps=1000, duration_s=6.0,
        ))
    scenarios.append(Scenario(
        id="jitter-20-adaptive", suite="netem", setting="adaptive",
        title="60 ms delay ±20 ms jitter, no loss, 100 Mbit, adaptive profile",
        delay_ms=60, jitter_ms=20, rate_mbit=100, pps=1000, duration_s=6.0,
    ))
    scenarios.append(Scenario(
        id="jitter-40-adaptive", suite="netem", setting="adaptive",
        title="80 ms delay ±40 ms jitter, no loss, 100 Mbit, adaptive profile",
        delay_ms=80, jitter_ms=40, rate_mbit=100, pps=1000, duration_s=6.0,
    ))
    recovery_common = dict(
        delay_ms=20, rate_mbit=100, pps=500, warmup_s=1.5, drain_s=2.0, timeline=True,
    )
    scenarios.append(Scenario(
        id="recovery-blackout-1s-adaptive", suite="netem", setting="adaptive",
        title="1.0 s full blackout at t=3.5 s, adaptive profile (40 ms RTT)", duration_s=12.0,
        fault={"kind": "blackout", "at_s": 3.5, "duration_s": 1.0}, **recovery_common,
    ))
    scenarios.append(Scenario(
        id="recovery-blackout-3s-adaptive", suite="netem", setting="adaptive",
        title="3.0 s full blackout at t=3.5 s (40 ms RTT), adaptive profile", duration_s=14.0,
        fault={"kind": "blackout", "at_s": 3.5, "duration_s": 3.0}, **recovery_common,
    ))
    scenarios.append(Scenario(
        id="carrier-udp-block-auto", suite="netem", setting="adaptive", transport="auto",
        title="UDP forwarding blocked at t=6 s; auto carrier must deliver through fake-TCP",
        delay_ms=20, rate_mbit=100, pps=400, duration_s=26.0, warmup_s=1.5, drain_s=2.0,
        timeline=True, fault={"kind": "udp_block", "at_s": 6.0},
    ))
    scenarios.append(Scenario(
        id="carrier-faketcp-adaptive", suite="netem", setting="adaptive", transport="fake-tcp",
        title="Explicit fake-TCP raw-IP carrier; 40 ms RTT, 100 Mbit, adaptive profile",
        delay_ms=20, rate_mbit=100, pps=400, duration_s=8.0, warmup_s=1.5, drain_s=2.0,
    ))
    # Proxy-mode scenarios: a workload app must match (SOCKS5 TCP vs UDP) and
    # the adapter must declare the carrier. Pinned yamabiko exposes SOCKS5 over
    # UDP only; our-socks5 supports all three latest relay/socks5 carriers.
    # TUN adapters and mismatched proxy adapters record explicit skips.
    proxy_matrix = (
        ("tcp", "socks5-tcp", "SOCKS5 proxy TCP CONNECT via exit-side streams", None),
        ("udp", "socks5-udp", "SOCKS5 proxy UDP ASSOCIATE as datagrams on streams", 1024),
    )
    for proto, app, title, payload_bytes in proxy_matrix:
        for transport, id_part, carrier_note in (
            ("udp", "", "UDP carrier"),
            ("fake-tcp", "faketcp-", "explicit fake-TCP carrier"),
            ("auto", "auto-", "auto carrier (UDP plus measured fake-TCP fallback where available)"),
        ):
            payload_note = ", 1024-byte payload" if payload_bytes is not None else ""
            extra = {} if payload_bytes is None else {"payload_bytes": payload_bytes}
            scenarios.append(Scenario(
                id=f"proxy-{proto}-{id_part}adaptive", suite="netem", setting="adaptive",
                app=app, transport=transport,
                title=f"{title}; {carrier_note}; 40 ms RTT, 100 Mbit, adaptive profile{payload_note}",
                delay_ms=20, rate_mbit=100, pps=200, duration_s=8.0, warmup_s=1.5, drain_s=2.0,
                **extra,
            ))
    return scenarios


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------


METRIC_DIRECTIONS: dict[str, str] = {
    "offered_mbps": "neutral",
    "delivered_mbps": "higher_is_better",
    "delivery_ratio": "higher_is_better",
    "sent": "neutral",
    "echoes_unique": "neutral",
    "duplicates": "lower_is_better",
    "rtt_p50_ms": "lower_is_better",
    "rtt_p95_ms": "lower_is_better",
    "rtt_p99_ms": "lower_is_better",
    "rtt_max_ms": "lower_is_better",
    "tunnel_cpu_seconds": "neutral",
    "tunnel_cpu_pct": "lower_is_better",
    "cpu_us_per_mib_delivered": "lower_is_better",
    # Whole-host figures include unrelated host tasks, load generator, echo and
    # netem softirq as well as both tunnel endpoints; keep them descriptive.
    "host_cpu_busy_seconds": "neutral",
    "host_cpu_busy_pct": "neutral",
    "host_cpu_us_per_mib_delivered": "neutral",
    "loadgen_cpu_pct": "neutral",
    "echo_cpu_pct": "neutral",
    "recovery_ms": "lower_is_better",
    "post_fault_delivery_ratio": "higher_is_better",
    "echoes_after_fault": "higher_is_better",
    "outage_echoes": "neutral",
    "tcp_forwarded_packets": "higher_is_better",
    "tcp_forwarded_bytes": "higher_is_better",
    "udp_dropped_packets_after_fault": "neutral",
    "fault_duration_ms": "neutral",
}


def direction_for(metric: str) -> str:
    return METRIC_DIRECTIONS.get(metric, "neutral")


def describe(values: Sequence[float]) -> dict:
    vals = sorted(float(v) for v in values if v is not None and math.isfinite(float(v)))
    if not vals:
        return {"n": 0, "median": None, "mean": None, "min": None, "max": None}
    return {
        "n": len(vals),
        "median": statistics.median(vals),
        "mean": statistics.fmean(vals),
        "min": vals[0],
        "max": vals[-1],
    }


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def aggregate_results(results: Sequence[dict]) -> list[dict]:
    """Group ok results by (scenario, adapter) and aggregate each metric over rounds."""
    groups: dict[tuple[str, str], dict] = {}
    for result in results:
        key = (str(result.get("scenario_id")), str(result.get("adapter")))
        group = groups.setdefault(key, {
            "scenario_id": key[0], "adapter": key[1], "mode": result.get("mode"),
            "setting": result.get("setting"), "transport": result.get("transport"),
            "rounds_total": 0, "rounds_ok": 0, "_values": {},
        })
        group["rounds_total"] += 1
        if result.get("status") != "ok":
            continue
        group["rounds_ok"] += 1
        for metric, value in (result.get("metrics") or {}).items():
            if _is_number(value):
                group["_values"].setdefault(metric, []).append(float(value))
    out: list[dict] = []
    for key in sorted(groups):
        group = groups[key]
        values = group.pop("_values")
        group["metrics"] = {name: describe(vals) for name, vals in sorted(values.items())}
        out.append(group)
    return out


def compare_metric(baseline: dict | None, candidate: dict | None, direction: str) -> dict | None:
    if baseline is None or candidate is None:
        return None
    if not baseline.get("n") or not candidate.get("n"):
        return None
    b_med = float(baseline["median"])
    c_med = float(candidate["median"])
    delta = c_med - b_med
    pct = (delta / b_med * 100.0) if b_med != 0 else None
    range_position = "not_scored"
    signal = "not_scored"
    if direction != "neutral":
        if float(candidate["min"]) > float(baseline["max"]):
            range_position = "above_baseline_range"
        elif float(candidate["max"]) < float(baseline["min"]):
            range_position = "below_baseline_range"
        else:
            range_position = "overlapping_ranges"
        if range_position == "overlapping_ranges":
            signal = "within_variance"
        elif (range_position == "above_baseline_range") == (direction == "higher_is_better"):
            signal = "improvement_signal"
        else:
            signal = "regression_signal"
    return {
        "direction": direction,
        "baseline": baseline,
        "candidate": candidate,
        "delta_median": delta,
        "pct_change_median": pct,
        "range_position": range_position,
        "signal": signal,
        "single_round_caveat": baseline.get("n", 0) < 2 or candidate.get("n", 0) < 2,
    }


def compare_aggregates(
    baseline_aggregates: Sequence[dict],
    candidate_aggregates: Sequence[dict],
    pairs: Sequence[tuple[str, str]],
    *,
    scenario_ids: Iterable[str] | None = None,
) -> list[dict]:
    """Compare metrics between adapter pairs, scenario by scenario.

    The only signal rule is non-overlap of the observed per-round ranges, so a
    single noisy round never becomes a hard pass/fail gate.  These signals are
    descriptive, not a hypothesis test.
    """
    base_index = {(g["scenario_id"], g["adapter"]): g for g in baseline_aggregates}
    cand_index = {(g["scenario_id"], g["adapter"]): g for g in candidate_aggregates}
    wanted = set(scenario_ids) if scenario_ids is not None else None
    comparisons: list[dict] = []
    for baseline_adapter, candidate_adapter in pairs:
        scenario_ids_set = sorted({sid for sid, aid in base_index if aid == baseline_adapter} & {sid for sid, aid in cand_index if aid == candidate_adapter})
        for scenario_id in scenario_ids_set:
            if wanted is not None and scenario_id not in wanted:
                continue
            b_group = base_index[(scenario_id, baseline_adapter)]
            c_group = cand_index[(scenario_id, candidate_adapter)]
            metrics: dict[str, dict] = {}
            names = sorted(set(b_group["metrics"]) | set(c_group["metrics"]))
            for name in names:
                entry = compare_metric(b_group["metrics"].get(name), c_group["metrics"].get(name), direction_for(name))
                if entry is not None:
                    metrics[name] = entry
            signals: dict[str, list[str]] = {"improvement_signal": [], "regression_signal": [], "within_variance": [], "not_scored": []}
            for name, entry in metrics.items():
                signals[entry["signal"]].append(name)
            comparisons.append({
                "scenario_id": scenario_id,
                "setting": b_group.get("setting"),
                "transport": b_group.get("transport"),
                "mode": b_group.get("mode"),
                "baseline_adapter": baseline_adapter,
                "candidate_adapter": candidate_adapter,
                "metrics": metrics,
                "signals": signals,
            })
    return comparisons


def auto_comparison_pairs(adapters: Sequence[Adapter]) -> list[tuple[str, str]]:
    """Pair every non-upstream adapter with an upstream adapter sharing mode, settings, a carrier and at least one workload app."""
    pairs: list[tuple[str, str]] = []
    for candidate in adapters:
        if candidate.id.startswith("upstream"):
            continue
        baselines = [
            a for a in adapters
            if a.id.startswith("upstream")
            and a.mode == candidate.mode
            and a.id != candidate.id
            and set(a.apps) & set(candidate.apps)
            and set(a.settings) & set(candidate.settings)
            and set(a.carriers) & set(candidate.carriers)
        ]
        for baseline in baselines:
            if baseline.id == candidate.id:
                continue
            pairs.append((baseline.id, candidate.id))
    return pairs


def parse_pairs(value: str | None) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if not value:
        return pairs
    for item in value.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError(f"pair {item!r} must be BASELINE_ADAPTER:CANDIDATE_ADAPTER")
        left, right = item.split(":", 1)
        pairs.append((left.strip(), right.strip()))
    return pairs


def flatten_workload_metrics(report: dict) -> dict[str, float | int | None]:
    """Fixed metric set extracted from workload.py report (shared by runner and tests)."""
    rtt = report.get("rtt_ms") or {}
    return {
        "offered_mbps": report.get("offered_mbps"),
        "delivered_mbps": report.get("delivered_mbps"),
        "delivery_ratio": report.get("delivery_ratio"),
        "sent": report.get("sent"),
        "echoes_unique": report.get("echoes_unique"),
        "duplicates": report.get("duplicates"),
        "rtt_p50_ms": rtt.get("p50"),
        "rtt_p95_ms": rtt.get("p95"),
        "rtt_p99_ms": rtt.get("p99"),
        "rtt_max_ms": rtt.get("max"),
    }


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------


def _num(value: Any, digits: int = 2) -> str:
    if value is None:
        return "—"
    try:
        return f"{float(value):.{digits}f}"
    except (TypeError, ValueError):
        return str(value)


def _stat(stat: dict | None, digits: int = 2, scale: float = 1.0, suffix: str = "") -> str:
    if not stat or not stat.get("n"):
        return "—"
    return (
        f"{_num(stat['median'] * scale, digits)}{suffix} "
        f"[{_num(stat['min'] * scale, digits)}, {_num(stat['max'] * scale, digits)}]"
    )


def render_markdown(summary: dict) -> str:
    env = summary.get("environment") or {}
    options = summary.get("options") or {}
    aggregates = summary.get("aggregates") or []
    results = summary.get("results") or []
    comparisons = summary.get("comparisons") or []
    scenarios = {s["id"]: s for s in summary.get("scenario_matrix") or []}
    adapters = summary.get("adapters") or []
    lines: list[str] = []
    lines.append("# Tsubasa parity benchmark report")
    lines.append("")
    lines.append(f"Generated: {summary.get('generated_at', '?')}")
    lines.append("")
    lines.append(f"- Suite: `{summary.get('suite', '?')}`; rounds requested: {options.get('rounds', '?')}; scenario count: {len(scenarios)}")
    lines.append(f"- Host: {env.get('platform', env.get('system', '?'))} / {env.get('machine', '?')}; kernel: {env.get('release', '?')}; CPU count: {env.get('cpu_count', '?')}")
    if env.get("cpu_model"):
        lines.append(f"- CPU model: {env.get('cpu_model')}")
    if env.get("hostname"):
        lines.append(f"- Hostname: {env.get('hostname')}")
    if summary.get("suite") == "netem" or any(r.get("mode") == "netem" for r in results):
        lines.append(f"- netem available: {env.get('netem_available')}; running as root: {env.get('is_root')}")
    lines.append("- Adapters: " + ", ".join(f"`{a.get('id')}` ({a.get('mode')}, carriers: {','.join(a.get('carriers') or [])})" for a in adapters))
    lines.append("")
    lines.append("## Scenario matrix")
    lines.append("")
    lines.append("| Scenario | Setting | Transport | Impairment / fault |")
    lines.append("|---|---|---|---|")
    for scenario in scenarios.values():
        lines.append(f"| {scenario.get('id')} | {scenario.get('setting')} | {scenario.get('transport')} | {scenario.get('netem_text', '')} |")
    lines.append("")
    status_counts: dict[str, int] = {}
    for result in results:
        status_counts[result.get("status", "?")] = status_counts.get(result.get("status", "?"), 0) + 1
    lines.append("Run results: " + ", ".join(f"{k}={v}" for k, v in sorted(status_counts.items())) if status_counts else "Run results: none")
    skipped = [r for r in results if r.get("status") != "ok"]
    if skipped:
        lines.append("")
        lines.append("Skipped/failed cases:")
        for result in skipped:
            lines.append(f"- `{result.get('scenario_id')}` × `{result.get('adapter')}` round {result.get('round')}: {result.get('status')} — {result.get('skip_reason') or result.get('skip_reason') or '?' }")
    lines.append("")
    lines.append("## Delivery, throughput and latency")
    lines.append("")
    lines.append("Cells: median [min, max] across completed rounds. Delivered Mbps counts unique measurement payload bytes echoed. RTT is the application round trip through the tunnel.")
    lines.append("")
    lines.append("| Scenario | Setting | Adapter | n | Delivered Mbps | Delivery % | RTT p50 ms | RTT p95 ms | RTT p99 ms |")
    lines.append("|---|---|---|---:|---:|---:|---:|---:|---:|")
    for group in aggregates:
        m = group.get("metrics") or {}
        lines.append("| {sid} | {setting} | {adapter} | {n} | {mbps} | {deliv} | {p50} | {p95} | {p99} |".format(
            sid=group["scenario_id"], setting=group.get("setting"), adapter=group["adapter"], n=group.get("rounds_ok", 0),
            mbps=_stat(m.get("delivered_mbps"), 2),
            deliv=_stat(m.get("delivery_ratio"), 2, 100.0),
            p50=_stat(m.get("rtt_p50_ms"), 2), p95=_stat(m.get("rtt_p95_ms"), 2), p99=_stat(m.get("rtt_p99_ms"), 2),
        ))
    lines.append("")
    lines.append("## CPU accounting and fault recovery")
    lines.append("")
    lines.append("**Process-tree tunnel CPU.** Tunnel CPU is server+client process-tree CPU time sampled between the workload measurement_begin/measurement_end markers. Percent is that CPU time divided by measurement wall time times 100 (100 = one full core consumed). µs/MiB is tunnel CPU seconds per delivered MiB (server+client combined). On our-tun this process tree includes the userspace Layer 3 gateway, UDP NAT and return path because they run inside `serve`; on upstream-tun kernel TUN forwarding, UDP NAT, veth work and softirq are outside the two user processes. Both sides exclude netem/tc softirq, the workload generator, the echo process and unrelated host tasks. It is userspace tunnel-process cost, not total system cost.")
    lines.append("")
    lines.append("| Scenario | Adapter | n | Tunnel CPU s | Tunnel CPU % | CPU µs/MiB delivered | Recovery ms | Post-fault delivery % |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|")
    for group in aggregates:
        m = group.get("metrics") or {}
        if not any(k in m for k in ("tunnel_cpu_seconds", "recovery_ms", "post_fault_delivery_ratio")):
            continue
        lines.append("| {sid} | {adapter} | {n} | {cpu} | {cpup} | {eff} | {rec} | {pfd} |".format(
            sid=group["scenario_id"], adapter=group["adapter"], n=group.get("rounds_ok", 0),
            cpu=_stat(m.get("tunnel_cpu_seconds"), 3),
            cpup=_stat(m.get("tunnel_cpu_pct"), 1),
            eff=_stat(m.get("cpu_us_per_mib_delivered"), 1),
            rec=_stat(m.get("recovery_ms"), 1),
            pfd=_stat(m.get("post_fault_delivery_ratio"), 2, 100.0),
        ))
    lines.append("")
    lines.append("**Whole-host CPU context (Linux `/proc/stat`, not per-netns).** Busy time is aggregate CPU user+nice+system+irq+softirq+steal (excluding idle and iowait) on all host CPUs between the same markers. Linux has no per-network-namespace CPU accounting: this includes unrelated host work, load generator, echo, both tunnel endpoints, kernel forwarding and netem softirq. Host busy % = busy CPU-seconds / measurement wall-seconds (100% = one full core; it can exceed 100%), and host CPU µs/MiB = busy CPU-seconds / delivered MiB. Use it as whole-host context alongside process-tree CPU, not as an adapter-attributable or pure transport metric.")
    lines.append("")
    host_groups = [g for g in aggregates if any(k in (g.get("metrics") or {}) for k in ("host_cpu_busy_seconds", "host_cpu_busy_pct", "host_cpu_us_per_mib_delivered"))]
    if host_groups:
        lines.append("| Scenario | Adapter | n | Host busy CPU s | Host busy CPU % | Host CPU µs/MiB delivered |")
        lines.append("|---|---|---:|---:|---:|---:|")
        for group in host_groups:
            m = group.get("metrics") or {}
            lines.append("| {sid} | {adapter} | {n} | {busy} | {pct} | {eff} |".format(
                sid=group["scenario_id"], adapter=group["adapter"], n=group.get("rounds_ok", 0),
                busy=_stat(m.get("host_cpu_busy_seconds"), 3),
                pct=_stat(m.get("host_cpu_busy_pct"), 1),
                eff=_stat(m.get("host_cpu_us_per_mib_delivered"), 1),
            ))
    else:
        lines.append("No whole-host CPU samples were recorded in this summary.")
    lines.append("")
    lines.append("## Noise-aware signals versus baseline")
    lines.append("")
    lines.append("The only signal rule is whether candidate round ranges and baseline round ranges overlap. It is descriptive and variance-sensitive, not a significance test or a gate. Fewer than 2 rounds per side is flagged in machine-readable output; treat those rows as smoke evidence only.")
    lines.append("")
    lines.append("| Scenario | Candidate vs baseline | Metric | Baseline median [range] | Candidate median [range] | Position / signal |")
    lines.append("|---|---|---|---|---|---|")
    for comparison in comparisons:
        for metric, entry in (comparison.get("metrics") or {}).items():
            if entry.get("direction") == "neutral":
                continue
            lines.append("| {sid} | {cand} vs {base} | {metric} | {b} | {c} | {pos} / {signal} |".format(
                sid=comparison["scenario_id"], cand=comparison["candidate_adapter"], base=comparison["baseline_adapter"], metric=metric,
                b=_stat(entry.get("baseline")), c=_stat(entry.get("candidate")),
                pos=entry.get("range_position"), signal=entry.get("signal"),
            ))
    if not comparisons:
        lines.append("| — | — | — | — | — | no baseline/candidate pair available |")
    lines.append("")
    lines.append("## Notes")
    lines.append("")
    lines.append("- `loopback` is a host-loopback, no-impairment path (no qdisc) throughput/CPU baseline only. Delivery at saturation is reported, not assumed. It says nothing about cross-network weak-network parity.")
    lines.append("- `netem` uses fresh Linux network namespaces with veth links and a router namespace; qdiscs are applied to both router egress interfaces.")
    lines.append("- Skipped cases are capability gaps or unmet host requirements, never scored as zero.")
    lines.append("")
    return "\n".join(lines)
