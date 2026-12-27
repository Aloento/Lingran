"""Declarative adapter table for the Tsubasa-Sharp side of interop scenarios.

Scenario logic names a role (for example ``streams-client``); it never spells out our
CLI arguments. The table below is the single place where our invocations live.

The contract follows the latest-only CLI: raw-IP VPN uses `serve` + `tun` profile/config
files, streams use the `relay` server and the `socks5` client. The removed direct
`client`/`server` commands and their legacy protocol switches are gone.

Every entry carries its contract status:

* ``supported``          - invocation exists in the current CommandLine help and is used now.
* ``awaiting-contract``  - candidate argv is recorded, but the latest feature/flag surface
                            is not wired or the contract is not frozen. Scenarios FAIL with
                            this explicit reason; ``--try-provisional`` may attempt argv.
* ``missing``            - no CLI invocation exists for the capability. Scenarios FAIL.

When a CLI contract changes, update only this table (argv, status, reason).
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class RoleStatus(str, Enum):
    SUPPORTED = "supported"
    AWAITING_CONTRACT = "awaiting-contract"
    MISSING = "missing"


@dataclass(frozen=True)
class RoleSpec:
    role: str
    status: RoleStatus
    command: str | None
    argv: tuple[str, ...] = ()
    feature: str = ""
    reason: str = ""


class CliContractError(Exception):
    """A role cannot be invoked now, with a status label and reason for the report."""

    def __init__(self, role: str, status: RoleStatus, feature: str, reason: str) -> None:
        self.role = role
        self.status = status
        self.feature = feature
        self.reason = reason
        label = "missing-feature" if status is RoleStatus.MISSING else "awaiting-contract"
        super().__init__(f"{label} [{role}]: {feature}: {reason}")


# ---------------------------------------------------------------------------
# The table. Placeholders are filled from host:port values, generated passwords,
# config file paths, and the host fixed by a scenario. Everything else is literal.
# ---------------------------------------------------------------------------
ROLES: dict[str, RoleSpec] = {
    spec.role: spec
    for spec in (
        RoleSpec(
            "streams-server",
            RoleStatus.SUPPORTED,
            "relay",
            (
                "relay", "--listen", "{listen}", "--password", "{password}",
                "--carrier", "udp", "--pq", "require",
            ),
            feature="latest upstream streams relay (CapStream/CapDatagram/Cap310/Cap312, post-quantum exchange)",
        ),
        RoleSpec(
            "streams-client",
            RoleStatus.SUPPORTED,
            "socks5",
            (
                "socks5", "--listen", "{listen}", "--server", "{server}",
                "--password", "{password}", "--protocol", "socks5", "--pq", "require",
            ),
            feature="latest upstream streams client behind our local SOCKS5 proxy",
        ),
        RoleSpec(
            "streams-server-look",
            RoleStatus.SUPPORTED,
            "relay",
            (
                "relay", "--listen", "{listen}", "--password", "{password}",
                "--carrier", "udp", "--pq", "require", "--look", "quic",
                "--look-site", "{look_site}",
            ),
            feature="our streams relay with the QUIC look front (automatic plain/obfs/look detection)",
        ),
        RoleSpec(
            "streams-client-obfs",
            RoleStatus.SUPPORTED,
            "socks5",
            (
                "socks5", "--listen", "{listen}", "--server", "{server}",
                "--password", "{password}", "--protocol", "socks5", "--pq", "require", "--obfs",
            ),
            feature="our streams SOCKS5 client wearing the default random obfuscation prefix",
        ),
        RoleSpec(
            "streams-client-obfs-tls",
            RoleStatus.SUPPORTED,
            "socks5",
            (
                "socks5", "--listen", "{listen}", "--server", "{server}",
                "--password", "{password}", "--protocol", "socks5", "--pq", "require",
                "--obfs", "--obfs-prefix", "tls",
            ),
            feature="our streams SOCKS5 client wearing the explicit TLS-record obfuscation prefix",
        ),
        RoleSpec(
            "streams-client-look",
            RoleStatus.SUPPORTED,
            "socks5",
            (
                "socks5", "--listen", "{listen}", "--server", "{server}",
                "--password", "{password}", "--protocol", "socks5", "--pq", "require",
                "--look", "quic", "--look-name", "{look_name}",
            ),
            feature="our streams SOCKS5 client under a QUIC look imitating a requested hostname",
        ),
        RoleSpec(
            "streams-client-paths",
            RoleStatus.SUPPORTED,
            "socks5",
            (
                "socks5", "--listen", "{listen}", "--server", "{server}",
                "--password", "{password}", "--protocol", "socks5", "--pq", "require",
                "--paths", "{paths}",
            ),
            feature="our streams SOCKS5 client over a plain UDP multipath session",
        ),
        RoleSpec(
            "streams-client-look-paths",
            RoleStatus.SUPPORTED,
            "socks5",
            (
                "socks5", "--listen", "{listen}", "--server", "{server}",
                "--password", "{password}", "--protocol", "socks5", "--pq", "require",
                "--look", "quic", "--look-name", "{look_name}", "--paths", "{paths}",
            ),
            feature="our streams SOCKS5 client over a QUIC look multipath session",
        ),
        RoleSpec(
            "streams-server-faketcp",
            RoleStatus.SUPPORTED,
            "relay",
            (
                "relay", "--listen", "{listen}", "--password", "{password}",
                "--carrier", "fake-tcp", "--pq", "require",
            ),
            feature="IPv6 fake-TCP carrier on our latest streams relay (signed SYN admission)",
        ),
        RoleSpec(
            "streams-client-faketcp",
            RoleStatus.SUPPORTED,
            "socks5",
            (
                "socks5", "--listen", "{listen}", "--server", "{server}",
                "--password", "{password}", "--protocol", "socks5",
                "--carrier", "fake-tcp", "--pq", "require",
            ),
            feature="IPv6 fake-TCP carrier on our latest streams SOCKS5 client",
        ),
        RoleSpec(
            "vpn-gateway",
            RoleStatus.SUPPORTED,
            "serve",
            ("serve", "--config", "{config}", "--state-file", "{state_file}"),
            feature="latest-only raw-IP VPN gateway (declared client addresses, local ICMP echo, TCP/UDP forwarding, clientToClient hub)",
        ),
        RoleSpec(
            "vpn-client",
            RoleStatus.SUPPORTED,
            "tun",
            (
                "tun", "--profile", "{profile}", "--password", "{password}",
                "--interface", "{interface}", "--address", "{address}", "--ipv6", "{ipv6}",
                "--linux-dns-backend", "resolvconf", "--control", "--run-seconds", "{run_seconds}",
            ),
            feature="latest raw-IP TUN client run inside a Linux network namespace",
        ),
    )
}


def unavailable_reason(role: str, *, allow_provisional: bool = False) -> str | None:
    """None when the role may run now, otherwise an explicit status/reason line."""
    try:
        spec = ROLES[role]
    except KeyError as exc:
        raise CliContractError(role, RoleStatus.MISSING, "unknown CLI role", "not present in cli_contract.ROLES") from exc
    if spec.status is RoleStatus.SUPPORTED:
        return None
    if spec.status is RoleStatus.AWAITING_CONTRACT and allow_provisional:
        return None
    label = "missing-feature" if spec.status is RoleStatus.MISSING else "awaiting-contract"
    return f"{label} [{role}]: {spec.feature}: {spec.reason}"


def role_blockers(roles: tuple[str, ...] | list[str], *, allow_provisional: bool = False) -> list[str]:
    """Reasons (possibly empty) why the our-side roles of a scenario cannot run."""
    reasons: list[str] = []
    for role in roles:
        reason = unavailable_reason(role, allow_provisional=allow_provisional)
        if reason is not None:
            reasons.append(reason)
    return reasons


def required_options(role: str) -> list[str]:
    """Long options the role argv uses, in order, without duplicates."""
    spec = ROLES[role]
    options: list[str] = []
    for token in spec.argv:
        if token.startswith("--"):
            name = token.split("=", 1)[0]
            if name not in options:
                options.append(name)
    return options


def unlisted_options(role: str, help_text: str) -> list[str]:
    """Options of a role argv that the current `<command> --help` output does not list."""
    return [option for option in required_options(role) if option not in help_text]


def argv_for(role: str, *, allow_provisional: bool = False, **values: str) -> list[str]:
    """Render the argv for role; raise CliContractError if it may not run now."""
    spec = ROLES.get(role)
    if spec is None:
        raise CliContractError(role, RoleStatus.MISSING, "unknown CLI role", "not present in cli_contract.ROLES")
    reason = unavailable_reason(role, allow_provisional=allow_provisional)
    if reason is not None:
        raise CliContractError(role, spec.status, spec.feature, spec.reason)
    argv: list[str] = []
    for token in spec.argv:
        try:
            argv.append(token.format_map(values))
        except KeyError as exc:
            raise CliContractError(role, spec.status, spec.feature, f"missing placeholder value {exc}") from exc
    return argv


def table_rows() -> list[dict[str, str]]:
    """JSON-friendly role table for --list-roles."""
    return [
        {
            "role": spec.role,
            "status": spec.status.value,
            "command": spec.command or "",
            "argv": list(spec.argv),
            "feature": spec.feature,
            "reason": spec.reason,
        }
        for spec in ROLES.values()
    ]


__all__ = [
    "CliContractError",
    "ROLES",
    "RoleSpec",
    "RoleStatus",
    "argv_for",
    "required_options",
    "role_blockers",
    "table_rows",
    "unavailable_reason",
    "unlisted_options",
]
