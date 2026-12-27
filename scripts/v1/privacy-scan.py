#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tsubasa-Sharp v1 privacy and credential gate (stdlib only, offline).

The scanner looks for private identifiers, credentials and sensitive artifacts in
source text, changed lines, commit metadata and reachable history. It never
prints the matched text: findings carry only a rule id, severity, path and line.

Modes (mutually exclusive):
  default / --tracked  tracked plus untracked non-ignored files (or --tracked only)
  --staged             added lines in the git index plus sensitive new file names
  --diff BASE..HEAD    added lines in a range, plus commit metadata for the range
  --diff BASE...HEAD   same, using the merge base
  --commits REVSPEC    commit author, committer, message and annotated tag metadata
  --history REVSPEC    every blob reachable from REVSPEC plus all range metadata
  positional paths     explicit files/directories (ignored files included)

Allowlisting is deliberately narrow and requires a written reason:
  * built-in placeholders: RFC 2606 example domains, RFC 5737 / RFC 3849 doc
    addresses, loopback, public DNS resolvers, well-known public documentation /
    package hosts and obviously invalid provider keys;
  * scripts/v1/privacy-allowlist.json: reviewed rule+value, rule+cidr or
    rule+path-pattern entries (reason required, >= 8 characters);
  * inline directives in comments: allow (same line), allow-next-line,
    allow-file, followed by comma-separated rule ids and reason="...".
    Invalid directives are reported as annotation.invalid.

Exit codes: 0 clean, 1 findings, 2 usage / configuration / git error.
"""
from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple
from urllib.parse import parse_qsl, urlsplit

TOOL = "privacy-scan"
VERSION = "1.0.0"
# Built by concatenation so this source file never contains a directive marker.
ANNOTATION_MARKER = "privacy" + "-scan:"
DEFAULT_ALLOWLIST_NAME = "privacy-allowlist.json"

SEVERITY = "error"

RULES: Dict[str, str] = {
    "ip.public": "Public global-unicast IP address outside the reviewed built-in placeholder list.",
    "ip.private": "RFC 1918 private IPv4 or IPv6 unique-local address outside the reviewed range allowlist.",
    "ip.linklocal": "Link-local IPv4 (169.254.0.0/16) or IPv6 (fe80::/10) address.",
    "ip.cgnat": "Shared address space (100.64.0.0/10) outside the reviewed allowlist.",
    "ip.mesh": "Overlay/Mesh address (100.96.0.0/12 or fd7a:115c:a1e0::/48).",
    "domain.url": "URL host that is not an RFC 2606 example domain or a built-in/reviewed public host.",
    "domain.fqdn": "Quoted lowercase FQDN that is not an example domain or a reviewed public host.",
    "domain.internal": "Internal-only hostname suffix (.internal, .local, .lan, .corp, ...).",
    "email.address": "Email address outside RFC 2606 examples, GitHub noreply addresses and reviewed public contacts.",
    "login.ssh": "SSH/SCP/SFTP/rsync target using a non-placeholder user@host login.",
    "secret.private-key": "PEM/OpenSSH/PGP/PuTTY private key block marker.",
    "secret.provider-token": "Cloud, package registry, VCS, chat or JWT credential with a known provider shape.",
    "secret.auth": "Authorization/Cookie/Bearer value, URL userinfo or secret query parameter.",
    "secret.assignment": "Likely literal password/secret/token/API-key assignment.",
    "secret.cli-arg": "Literal value passed to a secret-bearing command-line option.",
    "link.tsubasa": "Tsubasa owner/join/share link carrying a token-like payload.",
    "path.personal": "Personal home-directory path with a non-placeholder user name.",
    "file.sensitive": "Sensitive file type or location (dotenv, key material, capture, log, archive, local override).",
    "annotation.invalid": "Malformed privacy directive (unknown rule, missing reason or wildcard).",
}

IP_RULES = {"ip.public", "ip.private", "ip.linklocal", "ip.cgnat", "ip.mesh"}


# ---------------------------------------------------------------------------
# Built-in public placeholders (keeping these visible and narrow is intentional)
# ---------------------------------------------------------------------------

BUILTIN_ALLOWED_IPS: Dict[str, str] = {
    "1.1.1.1": "Cloudflare public DNS resolver",
    "1.0.0.1": "Cloudflare public DNS resolver",
    "8.8.8.8": "Google Public DNS resolver",
    "8.8.4.4": "Google Public DNS resolver",
    "9.9.9.9": "Quad9 public DNS resolver",
    "149.112.112.112": "Quad9 public DNS resolver",
    "208.67.222.222": "OpenDNS public resolver",
    "208.67.220.220": "OpenDNS public resolver",
    "94.140.14.14": "AdGuard public DNS resolver",
    "94.140.15.15": "AdGuard public DNS resolver",
    "1.2.3.4": "Widely used placeholder address in documentation and fixtures",
    "2606:4700:4700::1111": "Cloudflare public DNS resolver (IPv6)",
    "2606:4700:4700::1001": "Cloudflare public DNS resolver (IPv6)",
    "2001:4860:4860::8888": "Google Public DNS resolver (IPv6)",
    "2001:4860:4860::8844": "Google Public DNS resolver (IPv6)",
    "2620:fe::fe": "Quad9 public DNS resolver (IPv6)",
    "2620:fe::9": "Quad9 public DNS resolver (IPv6)",
}

BUILTIN_ALLOWED_HOSTS: Dict[str, str] = {
    "github.com": "Public source hosting and release hosting",
    "www.github.com": "Public source hosting and release hosting",
    "api.github.com": "Public GitHub API endpoint",
    "gist.github.com": "Public Gist hosting",
    "raw.githubusercontent.com": "Public raw content hosting for source repositories",
    "release-assets.githubusercontent.com": "Public GitHub release asset host",
    "objects.githubusercontent.com": "Public GitHub release asset host",
    "codeload.github.com": "Public GitHub source archive host",
    "learn.microsoft.com": "Public Microsoft documentation",
    "docs.microsoft.com": "Public Microsoft documentation",
    "dotnet.microsoft.com": "Public .NET downloads and documentation",
    "nuget.org": "Public NuGet package registry",
    "www.nuget.org": "Public NuGet package registry",
    "api.nuget.org": "Public NuGet package registry",
    "schemas.microsoft.com": "Public XML schema identifier",
    "schemas.android.com": "Public Android XML namespace",
    "developer.android.com": "Public Android developer documentation",
    "www.apple.com": "Public Apple documentation",
    "developer.apple.com": "Public Apple developer documentation",
    "python.org": "Public Python documentation and downloads",
    "www.python.org": "Public Python documentation and downloads",
    "docs.python.org": "Public Python documentation",
    "pypi.org": "Public Python package registry",
    "files.pythonhosted.org": "Public Python package file host",
    "packaging.python.org": "Public Python packaging documentation",
    "www.w3.org": "Public web standards documentation",
    "www.apache.org": "Public Apache license and project site",
    "www.gnu.org": "Public GNU license and project site",
    "fsf.org": "Public Free Software Foundation site",
    "www.fsf.org": "Public Free Software Foundation site",
    "creativecommons.org": "Public Creative Commons license site",
    "www.wintun.net": "Public Wintun driver project site",
    "git.zx2c4.com": "Public WireGuard-related project hosting",
    "go.dev": "Public Go language documentation",
    "pkg.go.dev": "Public Go package documentation",
    "proxy.golang.org": "Public Go module proxy",
    "sum.golang.org": "Public Go checksum database",
    "golang.org": "Public Go language site",
    "www.rfc-editor.org": "Public RFC publication site",
    "datatracker.ietf.org": "Public IETF standards tracker",
    "www.iana.org": "Public IANA registry",
    "www.ietf.org": "Public IETF site",
    "opensource.org": "Public Open Source Initiative site",
    "spdx.org": "Public SPDX license registry",
    "www.openssl.org": "Public OpenSSL project site",
    "www.rust-lang.org": "Public Rust language site",
    "doc.rust-lang.org": "Public Rust documentation",
    "crates.io": "Public Rust package registry",
    "static.crates.io": "Public Rust package file host",
    "index.crates.io": "Public Rust package registry index",
    "www.npmjs.com": "Public npm package registry",
    "registry.npmjs.org": "Public npm package registry",
    "deb.debian.org": "Public Debian package mirror",
    "archive.ubuntu.com": "Public Ubuntu package mirror",
    "security.ubuntu.com": "Public Ubuntu security mirror",
    "packages.debian.org": "Public Debian package site",
    "www.debian.org": "Public Debian project site",
    "ubuntu.com": "Public Ubuntu project site",
    "www.ubuntu.com": "Public Ubuntu project site",
    "docs.docker.com": "Public Docker documentation",
    "developer.mozilla.org": "Public MDN documentation",
    "www.mozilla.org": "Public Mozilla project site",
    "lvh.me": "Public wildcard DNS alias for loopback used in local integration tests",
}

BUILTIN_ALLOWED_EMAILS: Set[str] = {
    "git@github.com",
    "noreply@github.com",
}
BUILTIN_NOREPLY_EMAIL_SUFFIX = "@users.noreply.github.com"

PLACEHOLDER_USERS: Set[str] = {
    "alice", "bob", "carol", "dave", "runner", "runneradmin", "user", "username",
    "you", "yourname", "your-name", "example", "example-user", "example-owner",
    "test", "tester", "demo", "guest", "ci", "build", "builder", "agent", "dev",
    "developer", "root", "ubuntu", "admin", "administrator", "public", "default",
    "shared", "work", "workspace", "home", "sandbox", "app", "service", "svc",
    "operator", "maintainer", "owner",
}

PLACEHOLDER_HOSTS: Set[str] = {
    "host", "hostname", "server", "remote", "node", "target", "your-host",
    "example-host", "machine", "box", "localhost",
}

PLACEHOLDER_AUTH_VALUES: Set[str] = {
    "bearer", "token", "credentials", "credential", "password", "passwd",
    "secret", "apikey", "api_key", "access_token", "undefined", "null", "none",
    "changeme", "redacted", "placeholder", "example", "dummy", "fake",
    "sample", "authorization", "header.secret", "your-token", "your_token",
    "tokenvalue", "token-value", "value", "string", "secretvalue",
}

PLACEHOLDER_TOKEN_MARKERS = (
    "example", "placeholder", "dummy", "fake", "invalid", "redacted",
    "changeme", "sample", "notreal", "not-real", "secret", "your-", "your_",
)
PLACEHOLDER_TOKEN_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz", "0123456789", "1234567890",
)

SECRET_QUERY_PARAMS = {
    "token", "access_token", "api_key", "apikey", "key", "secret", "password",
    "pass", "pwd", "auth", "signature", "sig", "credential", "client_secret",
}

# ---------------------------------------------------------------------------
# Networks and host helpers
# ---------------------------------------------------------------------------

_NET_LOOPBACK4 = ipaddress.ip_network("127.0.0.0/8")
_NET_RFC1918 = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_NET_LINKLOCAL4 = ipaddress.ip_network("169.254.0.0/16")
_NET_MESH4 = ipaddress.ip_network("100.96.0.0/12")
_NET_CGNAT4 = ipaddress.ip_network("100.64.0.0/10")
_NET_DOC4 = tuple(ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
_NET_SPECIAL4 = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "198.18.0.0/15", "192.0.0.0/24", "192.88.99.0/24", "240.0.0.0/4",
)) + (ipaddress.ip_network("255.255.255.255/32"),)
_NET_DOC6 = ipaddress.ip_network("2001:db8::/32")
_NET_ULA6 = ipaddress.ip_network("fc00::/7")
_NET_MESH6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")
_NET_LL6 = ipaddress.ip_network("fe80::/10")
_NET_GLOBAL6 = ipaddress.ip_network("2000::/3")
_NET_MCAST6 = ipaddress.ip_network("ff00::/8")
_NET_SITE6 = ipaddress.ip_network("fec0::/10")

INTERNAL_HOST_SUFFIXES = (
    ".internal", ".local", ".lan", ".corp", ".intranet", ".home.arpa",
    ".localdomain", ".home",
)

# Labels that commonly are file extensions, not public TLDs. Lowercase quoted
# strings ending in one of these are treated as file names, not FQDNs.
FILE_LIKE_TLDS = {
    "json", "jsonc", "json5", "cs", "csproj", "sln", "slnf", "slnx", "props",
    "targets", "md", "markdown", "txt", "rst", "py", "pyc", "pyo", "sh", "bash",
    "zsh", "ps1", "psm1", "bat", "cmd", "yml", "yaml", "toml", "xml", "xaml",
    "axaml", "plist", "storyboard", "png", "jpg", "jpeg", "gif", "svg", "ico",
    "webp", "bmp", "pdf", "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar",
    "so", "dll", "dylib", "sys", "exe", "bin", "nupkg", "snupkg", "whl", "egg",
    "jar", "class", "pem", "crt", "cer", "key", "p12", "pfx", "p8", "ppk", "jks",
    "cshtml", "razor", "html", "htm", "css", "scss", "js", "jsx", "ts", "tsx",
    "vue", "wasm", "a", "o", "obj", "lib", "pdb", "m", "mm", "h", "c", "cpp",
    "hpp", "cc", "rs", "go", "java", "kt", "swift", "php", "rb", "pl", "lua",
    "sql", "proto", "graphql", "gql", "lock", "patch", "diff", "bak", "orig",
    "tmp", "temp", "local", "config", "conf", "ini", "cfg", "env", "gitignore",
    "gitattributes", "editorconfig", "user", "suo",
}

AUTH_PLACEHOLDER_MARKERS = (
    "example", "placeholder", "dummy", "fake", "redacted", "changeme", "sample",
    "your-", "your_",
)

# Public TLDs used to keep the quoted-FQDN rule free of code identifiers,
# package ids and bare dotted key names. Internal suffixes are still detected
# separately (domain.internal), before this list is consulted.
PUBLIC_TLDS = {
    "com", "net", "org", "io", "dev", "app", "co", "ai", "cloud", "xyz",
    "info", "biz", "me", "tv", "cc", "gg", "us", "uk", "de", "fr", "cn", "jp",
    "ru", "eu", "ca", "au", "nz", "nl", "se", "ch", "no", "fi", "dk", "es",
    "it", "pl", "cz", "at", "be", "ie", "pt", "gr", "ro", "hu", "bg", "lt",
    "lv", "ee", "sk", "ua", "by", "kz", "tr", "il", "ae", "sa", "za", "br",
    "mx", "ar", "cl", "in", "kr", "tw", "hk", "sg", "vn", "id", "th", "ph",
    "my", "pk", "bd", "lk", "np",
}

# Names that describe location/metadata rather than hold a credential value.
SECRET_NAME_SKIP_SUBSTRINGS = ("placeholder", "example", "dummy", "fake", "sample")
SECRET_NAME_SKIP_SUFFIXES = (
    "url", "uri", "endpoint", "host", "port", "path", "header", "name", "type",
    "kind", "prefix", "suffix", "format", "count", "length", "timeout",
    "lifetime", "expiry", "expiration", "issuer", "audience", "realm", "scheme",
    "algorithm", "alg", "claim", "field", "param", "label", "message",
    "prompt", "hint", "description", "help", "doc", "docs", "flag", "file",
    "filename", "keyname", "property", "option", "scope", "mode", "policy",
)

NON_SECRET_VALUES = {
    "null", "none", "nil", "undefined", "true", "false", "redacted",
    "placeholder", "example", "sample", "dummy", "fake", "todo", "tbd",
    "changeme", "required", "optional", "string", "number", "boolean",
    "integer", "object", "array", "bearer", "basic", "authorization",
    "content-type", "contenttype", "password", "passwd", "secret", "token",
    "api_key", "apikey", "open", "closed",
}

STRIP_PUNCT = ".,;:!?"


def _is_rfc2606_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    if not h:
        return False
    if h == "localhost":
        return True
    for d in ("example.com", "example.net", "example.org"):
        if h == d or h.endswith("." + d):
            return True
    for suffix in (".example", ".test", ".invalid", ".localhost"):
        if h.endswith(suffix) and len(h) > len(suffix):
            return True
    return False


def _is_internal_host(host: str) -> bool:
    h = host.lower().rstrip(".")
    for suffix in INTERNAL_HOST_SUFFIXES:
        if h.endswith(suffix) and len(h) > len(suffix):
            return True
    return False


def _host_allowed_by_builtin(host: str) -> bool:
    h = host.lower().rstrip(".")
    return h in BUILTIN_ALLOWED_HOSTS or _is_rfc2606_host(h)


def _is_placeholder_token(token: str) -> bool:
    low = token.lower()
    for marker in PLACEHOLDER_TOKEN_MARKERS:
        if marker in low:
            return True
    core = low
    for sep in ("_", ".", "-"):
        if sep in core:
            core = core.rsplit(sep, 1)[-1]
            break
    if len(set(core)) <= 2:
        return True
    for seq in PLACEHOLDER_TOKEN_SEQUENCES:
        if seq in core or seq[::-1] in core:
            return True
    return False


def _is_placeholder_auth(value: str) -> bool:
    low = value.lower().strip()
    if len(low) < 6:
        return True
    if low in PLACEHOLDER_AUTH_VALUES:
        return True
    if any(ch in value for ch in "<>{}[]$%*"):
        return True
    if set(low) <= set("x.*_-0"):
        return True
    for marker in AUTH_PLACEHOLDER_MARKERS:
        if marker in low:
            return True
    return False


def _looks_placeholder_secret(value: str, name: str) -> bool:
    v = value.strip()
    if len(v) < 3:
        return True
    low = v.lower()
    if low in NON_SECRET_VALUES:
        return True
    lname = name.lower().strip("\"'")
    if low == lname or low == lname.replace("_", "-") or low == lname.replace("-", "_"):
        return True
    # Constants that name an environment variable, not a credential value.
    if lname.startswith("env_") or lname.endswith(("_env", "environmentvariable", "envvar", "envvars", "envname")):
        if re.fullmatch(r"[A-Z][A-Z0-9_]{3,}", v):
            return True
    if "environmentvariable" in lname and re.fullmatch(r"[a-z][a-z0-9_]{2,}", v):
        return True
    if any(ch in v for ch in "<>$" + "{}"):
        return True
    if v.startswith(("%", "{{", "@", "+", "(")):
        return True
    if re.fullmatch(r"[*.xX_\-]+", v):
        return True
    if ")." in v or " => " in v or " + " in v or " ? " in v:
        return True
    for marker in (
        "example", "placeholder", "dummy", "fake", "sample", "your-", "your_",
        "redacted", "changeme", "change-me", "change_me", "not-a-real",
        "not-a-secret", "not-real", "notreal", "replace-with", "replace_me",
        "replace-me", "enter-password", "test-", "test_",
    ):
        if marker in low:
            return True
    return False


# ---------------------------------------------------------------------------
# Compiled patterns (constructed without literal credentials)
# ---------------------------------------------------------------------------

IPV4_CANDIDATE_RE = re.compile(r"(?<![0-9A-Za-z_.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![0-9A-Za-z_]|\.\d)")
IPV6_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f:])([0-9A-Fa-f:]{2,})(?:%[0-9A-Za-z_.-]+)?(?:/(\d{1,3}))?(?![0-9A-Fa-f:])")

URL_RE = re.compile(r"\b(?:https?|ftps?|wss?|ssh|sftp|git)://[^\s\"'\x60<>(){}\[\]|\\^]+", re.I)
QUOTED_FQDN_RE = re.compile(r"([\"'\x60])([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)\1")
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9][A-Za-z0-9._%+-]{0,63})@"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)"
)
SSH_CMD_RE = re.compile(r"(?i)\b(?:ssh|scp|sftp|rsync)\b([^\n]*)")
SSH_TARGET_RE = re.compile(r"(?<![\w.+-])([A-Za-z_][A-Za-z0-9_.-]{0,31})@([A-Za-z0-9][A-Za-z0-9.-]*)")

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIV" + r"ATE KEY-----|PuTTY-User-Key-File-\d+:|BEGIN PGP PRIV" + r"ATE KEY BLOCK"
)

PROVIDER_TOKEN_PATTERNS = [
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
]

AUTH_HEADER_RE = re.compile(r"(?i)\b(?:proxy-)?authorization\b[\"']?\s*[:=]\s*(?P<rest>[^\n]{1,300})")
COOKIE_HEADER_RE = re.compile(r"(?i)\b(?:set-)?cookie\b[\"']?\s*[:=]\s*(?P<rest>[^\n]{1,400})")
COOKIE_PAIR_RE = re.compile(
    r"(?<![\w-])([A-Za-z][A-Za-z0-9_.-]{0,40})=(?:\"([^\"]{6,})\"|([^\s;,\"']{6,}))"
)
BEARER_RE = re.compile(r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._~+/=-]{16,})")

SECRET_NAME_FRAGMENT = (
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|credential|psk|passphrase|auth[_-]?key)"
)
ASSIGN_QUOTED_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])(?P<name>(?:[A-Za-z_][A-Za-z0-9_.-]*)?" + SECRET_NAME_FRAGMENT + r"[A-Za-z0-9_.-]*)[\"']?\s*(?::=|=|:)\s*"
    r"(?P<q>[\"'])(?P<val>[^\"'\n]{3,300})(?P=q)"
)
ASSIGN_BARE_RE = re.compile(
    r"^(?P<indent>\s*)(?:(?P<prefix>export|set|ENV)\s+)?(?P<name>(?:[A-Za-z_][A-Za-z0-9_.-]*)?" + SECRET_NAME_FRAGMENT +
    r"[A-Za-z0-9_.-]*)\s*(?::=|=|:)\s*(?P<val>[^\s#\"'\x60]+)\s*(?:#.*)?$"
)
CLI_SECRET_RE = re.compile(
    r"(?i)(?:^|\s)--(?:password|passwd|pwd|secret|token|api[-_]?key|access[-_]?token|auth[-_]?token|psk)"
    r"(?:=|\s+)[\"']?(?P<val>[^\s\"'\x60]{8,})"
)
TSUBASA_LINK_RE = re.compile(r"\btsubasa-(?:owner|join|share):[A-Za-z0-9_-]{12,}\b")

WINDOWS_USER_PATH_RE = re.compile(r"(?i)[A-Z]:[\\/]+Users[\\/]+([A-Za-z0-9][A-Za-z0-9_.-]*)")
POSIX_USER_PATH_RE = re.compile(r"(?<![\w.])(?:/(?:home|Users)/)([A-Za-z0-9][A-Za-z0-9_.-]*)")

HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

SECRET_FILE_SUFFIXES = (
    ".pem", ".key", ".pfx", ".p12", ".p8", ".jks", ".keystore", ".ppk", ".kdbx",
    ".kdb", ".pcap", ".pcapng", ".cap", ".har", ".log", ".dmp", ".core", ".ovpn",
    ".mobileconfig", ".tfstate", ".tfvars", ".zip", ".tar", ".tgz", ".gz", ".7z",
    ".rar", ".nupkg", ".whl", ".jar",
)
SENSITIVE_DIRS = {".ssh", ".gnupg", ".aws", ".kube", ".docker", "secrets"}
PRIVATE_KEY_BASENAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
SENSITIVE_BASENAMES = {
    ".npmrc", ".netrc", ".pypirc", ".git-credentials", ".htpasswd", ".pgpass", ".my.cnf",
}
CREDENTIAL_FILE_RE = re.compile(
    r"^(?:.*[._-])?(?:credentials?|secrets?)(?:[._-].*)?\.(?:json|ya?ml|toml|ini|conf|cfg|txt|env|properties)$"
)
TEMPLATE_SUFFIXES = {".example", ".sample", ".template", ".dist", ".schema"}


# ---------------------------------------------------------------------------
# Allowlist configuration and inline annotations
# ---------------------------------------------------------------------------

@dataclass
class AllowEntry:
    rule: str
    reason: str
    value: Optional[str] = None
    cidr: Optional[object] = None
    path: Optional[str] = None


class ScanError(Exception):
    pass


def _normalize_allow_value(rule: str, value: str) -> str:
    if rule in IP_RULES:
        try:
            if "/" in value:
                return str(ipaddress.ip_network(value, strict=False))
            return str(ipaddress.ip_address(value))
        except ValueError:
            raise ScanError("allowlist entry for " + rule + " has an invalid IP value")
    if rule in ("domain.url", "domain.fqdn", "domain.internal"):
        return value.strip().lower().rstrip(".")
    if rule in ("email.address", "login.ssh", "path.personal"):
        return value.strip().lower()
    return value


def load_allowlist(path: Optional[Path], explicit: bool) -> List[AllowEntry]:
    if path is None:
        return []
    if not path.exists():
        if explicit:
            raise ScanError("allowlist file not found")
        return []
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        raise ScanError("cannot read allowlist file")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ScanError("allowlist is not valid JSON (line " + str(exc.lineno) + ")")
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("entries"), list):
        raise ScanError("allowlist must be an object with version 1 and an entries array")
    entries: List[AllowEntry] = []
    allowed_keys = {"rule", "reason", "value", "cidr", "path"}
    for index, item in enumerate(data["entries"]):
        if not isinstance(item, dict) or not set(item).issubset(allowed_keys):
            raise ScanError("allowlist entry " + str(index + 1) + " has an unexpected shape")
        rule = item.get("rule")
        reason = item.get("reason")
        if rule not in RULES:
            raise ScanError("allowlist entry " + str(index + 1) + " names an unknown rule")
        if not isinstance(reason, str) or len(reason.strip()) < 8:
            raise ScanError("allowlist entry " + str(index + 1) + " needs a reason of at least 8 characters")
        selectors = [k for k in ("value", "cidr", "path") if k in item]
        if len(selectors) != 1:
            raise ScanError("allowlist entry " + str(index + 1) + " must have exactly one of value, cidr or path")
        selector = selectors[0]
        raw_value = item[selector]
        if not isinstance(raw_value, str) or not raw_value.strip():
            raise ScanError("allowlist entry " + str(index + 1) + " has an empty selector")
        if selector == "cidr":
            if rule not in IP_RULES:
                raise ScanError("cidr selectors are only valid for IP rules")
            try:
                network = ipaddress.ip_network(raw_value, strict=False)
            except ValueError:
                raise ScanError("allowlist entry " + str(index + 1) + " has an invalid cidr")
            entries.append(AllowEntry(rule=rule, reason=reason.strip(), cidr=network))
        elif selector == "path":
            pattern = raw_value.replace("\\", "/").strip()
            if pattern.startswith("/") or ".." in pattern.split("/"):
                raise ScanError("allowlist path patterns must be repo-relative")
            if pattern in ("*", "**", "**/*", "*/**") or len(re.sub(r"[*?\[\]]", "", pattern)) < 3:
                raise ScanError("allowlist path patterns must be narrow (at least 3 literal characters)")
            entries.append(AllowEntry(rule=rule, reason=reason.strip(), path=pattern))
        else:
            entries.append(AllowEntry(rule=rule, reason=reason.strip(), value=_normalize_allow_value(rule, raw_value)))
    return entries


class Annotations:
    def __init__(self) -> None:
        self.allow_file: Set[str] = set()
        self.allow_line: Dict[int, Set[str]] = {}

    def add_line(self, line_no: int, rules: Sequence[str]) -> None:
        self.allow_line.setdefault(line_no, set()).update(rules)

    def allows(self, rule: str, line_no: int) -> bool:
        return rule in self.allow_file or rule in self.allow_line.get(line_no, ())


def _parse_directive(line: str) -> Tuple[Optional[str], List[str], Optional[str]]:
    idx = line.find(ANNOTATION_MARKER)
    if idx < 0:
        return None, [], None
    tail = line[idx + len(ANNOTATION_MARKER):]
    m = re.match(r"^\s*([a-z][a-z-]*)(.*)$", tail)
    if not m:
        return "", [], None
    cmd = m.group(1)
    rest = m.group(2)
    if cmd not in ("allow", "allow-next-line", "allow-file"):
        return "", [], None
    m2 = re.match(
        r"^\s*(?P<rules>[A-Za-z0-9_.,\s-]+?)\s+reason\s*=\s*(?P<q>[\"'])(?P<reason>.*?)(?P=q)\s*(?:\*/|-->)?\s*$",
        rest,
    )
    if not m2:
        return "", [], None
    rules = [r for r in re.split(r"[,\s]+", m2.group("rules").strip()) if r]
    reason = m2.group("reason").strip()
    if not rules or any((r not in RULES) or ("*" in r) for r in rules):
        return "", [], None
    if len(reason) < 8 or reason.lower() in ("todo", "tbd", "n/a", "none", "reason", "..."):
        return "", [], None
    return cmd, rules, reason


def parse_annotations(lines: Sequence[str]) -> Tuple[Annotations, List[int]]:
    annots = Annotations()
    invalid: List[int] = []
    for line_no, line in enumerate(lines, 1):
        if ANNOTATION_MARKER not in line:
            continue
        cmd, rules, _reason = _parse_directive(line)
        if not cmd:
            invalid.append(line_no)
            continue
        if cmd == "allow":
            annots.add_line(line_no, rules)
        elif cmd == "allow-next-line":
            annots.add_line(line_no + 1, rules)
        else:
            annots.allow_file.update(rules)
    return annots, invalid


# ---------------------------------------------------------------------------
# Findings, allowlist evaluation and scanning context
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    line: int


@dataclass
class ScanContext:
    entries: List[AllowEntry]
    findings: List[Finding] = field(default_factory=list)
    seen: Set[Tuple[str, str, int]] = field(default_factory=set)
    files: int = 0
    text_files: int = 0
    lines: int = 0
    allowlisted: int = 0

    def add(self, rule: str, path: str, line: int) -> None:
        key = (path, line, rule)
        if key not in self.seen:
            self.seen.add(key)
            self.findings.append(Finding(rule=rule, path=path, line=line))


def builtin_allows(rule: str, value: Optional[str]) -> bool:
    if value is None:
        return False
    if rule == "ip.public":
        addr = value.split("/", 1)[0]
        return addr in BUILTIN_ALLOWED_IPS
    if rule in ("domain.url", "domain.fqdn", "domain.internal"):
        return _host_allowed_by_builtin(value)
    if rule == "email.address":
        low = value.lower()
        if low in BUILTIN_ALLOWED_EMAILS:
            return True
        if low.endswith(BUILTIN_NOREPLY_EMAIL_SUFFIX):
            return True
        _, _, domain = low.partition("@")
        return _is_rfc2606_host(domain)
    if rule == "login.ssh":
        user, _, host = value.lower().partition("@")
        if host in PLACEHOLDER_HOSTS:
            return True
        if value.lower() == "git@github.com":
            return True
        return _host_allowed_by_builtin(host)
    if rule == "path.personal":
        return value.lower() in PLACEHOLDER_USERS
    if rule == "secret.provider-token":
        return _is_placeholder_token(value)
    return False


def is_allowlisted(ctx: ScanContext, rule: str, value: Optional[str], match_path: str) -> bool:
    if builtin_allows(rule, value):
        return True
    for entry in ctx.entries:
        if entry.rule != rule:
            continue
        if entry.path is not None and fnmatch.fnmatchcase(match_path, entry.path):
            return True
        if entry.value is not None and value is not None:
            if rule in ("domain.url", "domain.fqdn", "domain.internal", "email.address", "login.ssh", "path.personal"):
                if value.lower() == entry.value:
                    return True
            elif value == entry.value:
                return True
        if entry.cidr is not None and rule in IP_RULES and value is not None:
            addr_text = value.split("/", 1)[0]
            try:
                addr = ipaddress.ip_address(addr_text)
            except ValueError:
                continue
            if addr.version == entry.cidr.version and addr in entry.cidr:
                return True
    return False


# ---------------------------------------------------------------------------
# Line matchers
# ---------------------------------------------------------------------------

def _classify_ipv4(addr: "ipaddress.IPv4Address") -> Optional[str]:
    if addr in _NET_LOOPBACK4 or addr.is_unspecified:
        return None
    for net in _NET_RFC1918:
        if addr in net:
            return "ip.private"
    if addr in _NET_LINKLOCAL4:
        return "ip.linklocal"
    if addr in _NET_MESH4:
        return "ip.mesh"
    if addr in _NET_CGNAT4:
        return "ip.cgnat"
    for net in _NET_DOC4:
        if addr in net:
            return None
    if addr.is_multicast:
        return None
    for net in _NET_SPECIAL4:
        if addr in net:
            return None
    return "ip.public"


def _classify_ipv6(addr: "ipaddress.IPv6Address") -> Optional[str]:
    if addr == ipaddress.IPv6Address("::") or addr == ipaddress.IPv6Address("::1"):
        return None
    if addr in _NET_DOC6:
        return None
    if addr in _NET_MESH6:
        return "ip.mesh"
    if addr in _NET_ULA6:
        return "ip.private"
    if addr in _NET_LL6:
        return "ip.linklocal"
    if addr in _NET_MCAST6 or addr in _NET_SITE6:
        return None
    if addr in _NET_GLOBAL6:
        return "ip.public"
    return None


def iter_ip_matches(line: str) -> Iterator[Tuple[str, str]]:
    for m in IPV4_CANDIDATE_RE.finditer(line):
        text = m.group(1)
        parts = text.split(".")
        if any((not p) or len(p) > 3 or (not p.isdigit()) or int(p) > 255 or (len(p) > 1 and p[0] == "0") for p in parts):
            continue
        addr = ipaddress.IPv4Address(text)
        rule = _classify_ipv4(addr)
        if rule is None:
            continue
        prefix = m.group(2)
        value: str
        if prefix is not None and 8 <= int(prefix) <= 32:
            value = str(ipaddress.ip_network(text + "/" + prefix, strict=False))
        else:
            value = str(addr)
        yield rule, value
    for m in IPV6_CANDIDATE_RE.finditer(line):
        token = m.group(1)
        if ":" not in token:
            continue
        try:
            addr6 = ipaddress.IPv6Address(token)
        except ValueError:
            continue
        rule6 = _classify_ipv6(addr6)
        if rule6 is None:
            continue
        prefix6 = m.group(2)
        if prefix6 is not None and int(prefix6) <= 128:
            value6 = str(ipaddress.ip_network(token + "/" + prefix6, strict=False))
        else:
            value6 = str(addr6)
        yield rule6, value6


def _url_host_rule(host: str) -> Optional[str]:
    h = host.lower().rstrip(".")
    if not h:
        return None
    if _host_allowed_by_builtin(h):
        return None
    if _is_internal_host(h):
        return "domain.internal"
    return "domain.url"


def _iter_auth_matches(line: str) -> Iterator[Tuple[str, str]]:
    for m in AUTH_HEADER_RE.finditer(line):
        rest = m.group("rest").strip()
        rest = rest.lstrip("\"'\x60 \t")
        if not rest:
            continue
        if rest.startswith(("+", "$", "{", "[", "(", "new ", "await ", "AuthenticationHeaderValue", "CredentialCache", "Convert.", "Encoding.", "getenv", "os.", "process.env")):
            continue
        sm = re.match(r"(?i)(bearer|basic|token|digest)\s+", rest)
        cred_part = rest[sm.end():] if sm else rest
        cred_part = cred_part.lstrip("\"'\x60 \t")
        cm = re.match(r"[^\s\"',;})\]]+", cred_part)
        if not cm:
            continue
        cred = cm.group(0).rstrip(".,;:")
        if _is_placeholder_auth(cred):
            continue
        yield "secret.auth", cred
    for m in COOKIE_HEADER_RE.finditer(line):
        rest = m.group("rest")
        if rest.lstrip().startswith(("+", "$", "{", "[", "(", "new ", "await ")):
            continue
        for pm in COOKIE_PAIR_RE.finditer(rest):
            val = pm.group(2) if pm.group(2) is not None else pm.group(3)
            if not val or _is_placeholder_auth(val):
                continue
            yield "secret.auth", val
    for m in BEARER_RE.finditer(line):
        cred = m.group("v").rstrip(".,;:")
        # Low-entropy lowercase prose such as "bearer share-line" is not a token.
        if not any(ch.isdigit() for ch in cred) and not any(ch.isupper() for ch in cred):
            continue
        if _is_placeholder_auth(cred):
            continue
        yield "secret.auth", cred


def _iter_url_matches(line: str) -> Iterator[Tuple[str, str]]:
    for m in URL_RE.finditer(line):
        raw = m.group(0).rstrip(STRIP_PUNCT)
        try:
            parts = urlsplit(raw)
        except ValueError:
            continue
        host = (parts.hostname or "").rstrip(".")
        if host:
            try:
                ipaddress.ip_address(host)
                is_ip_literal = True
            except ValueError:
                is_ip_literal = False
            if not is_ip_literal:
                host_clean = host.lower()
                if "." in host_clean and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host_clean):
                    r = _url_host_rule(host_clean)
                    if r:
                        yield r, host_clean
        if parts.password is not None:
            user = parts.username or ""
            password = parts.password
            if not _is_placeholder_auth(password) and not _is_placeholder_auth(user + ":" + password):
                yield "secret.auth", user + ":" + password
        elif parts.username is not None and len(parts.username) >= 16 and not _is_placeholder_auth(parts.username):
            yield "secret.auth", parts.username
        if parts.query:
            for key, val in parse_qsl(parts.query, keep_blank_values=True):
                if key.lower() in SECRET_QUERY_PARAMS and val and not _is_placeholder_auth(val):
                    yield "secret.auth", key.lower() + "=" + val


def _iter_quoted_fqdn_matches(line: str) -> Iterator[Tuple[str, str]]:
    for m in QUOTED_FQDN_RE.finditer(line):
        token = m.group(2)
        if "." not in token:
            continue
        labels = token.split(".")
        if any((not lab) or len(lab) > 63 or lab[0] == "-" or lab[-1] == "-" for lab in labels):
            continue
        tld = labels[-1]
        if not re.fullmatch(r"[a-z]{2,24}", tld):
            continue
        if token in RULES:
            continue
        if _is_internal_host(token):
            yield "domain.internal", token
            continue
        if tld not in PUBLIC_TLDS:
            continue
        yield "domain.fqdn", token


def _iter_email_matches(line: str) -> Iterator[Tuple[str, str]]:
    for m in EMAIL_RE.finditer(line):
        local, domain = m.group(1), m.group(2)
        tld = domain.rsplit(".", 1)[-1]
        if not re.fullmatch(r"[A-Za-z]{2,24}", tld):
            continue
        if not domain[0].isalpha():
            continue
        yield "email.address", (local + "@" + domain).lower()


def _iter_ssh_matches(line: str) -> Iterator[Tuple[str, str]]:
    for m in SSH_CMD_RE.finditer(line):
        rest = m.group(1)
        for tm in SSH_TARGET_RE.finditer(rest):
            user, host = tm.group(1), tm.group(2).rstrip(".")
            value = (user + "@" + host).lower()
            if host.lower() in PLACEHOLDER_HOSTS:
                continue
            try:
                ipaddress.ip_address(host)
                yield "login.ssh", value
                continue
            except ValueError:
                pass
            if _host_allowed_by_builtin(host):
                continue
            yield "login.ssh", value


def _iter_assignment_matches(line: str) -> Iterator[Tuple[str, str]]:
    for m in ASSIGN_QUOTED_RE.finditer(line):
        name = m.group("name")
        val = m.group("val")
        lname = name.lower()
        if name in RULES:
            continue
        if any(s in lname for s in SECRET_NAME_SKIP_SUBSTRINGS):
            continue
        if any(lname.endswith(s) for s in SECRET_NAME_SKIP_SUFFIXES):
            continue
        if _looks_placeholder_secret(val, name):
            continue
        yield "secret.assignment", val
    bm = ASSIGN_BARE_RE.match(line)
    if bm:
        name = bm.group("name")
        val = bm.group("val").rstrip(",;")
        lname = name.lower()
        stripped = line.strip()
        prefix = bm.group("prefix")
        if prefix:
            config_like = True
        elif bm.group("indent"):
            # Indented YAML-style "secret: value" is accepted; indented code
            # assignments such as C# object initializers are not.
            config_like = ":" in stripped and not stripped.endswith((";", ","))
        else:
            config_like = not stripped.endswith((";", ","))
        if config_like and not any(s in lname for s in SECRET_NAME_SKIP_SUBSTRINGS) and not any(lname.endswith(s) for s in SECRET_NAME_SKIP_SUFFIXES):
            if val and not val.isdigit() and not _looks_placeholder_secret(val, name):
                if not any(ch in val for ch in "()[]{}"):
                    yield "secret.assignment", val
    for m in CLI_SECRET_RE.finditer(line):
        val = m.group("val").rstrip(",;):")
        if not val or val.startswith("-") or val.isupper() or _looks_placeholder_secret(val, "cli"):
            continue
        yield "secret.cli-arg", val


def _iter_path_matches(line: str) -> Iterator[Tuple[str, str]]:
    for m in WINDOWS_USER_PATH_RE.finditer(line):
        yield "path.personal", m.group(1).lower()
    for m in POSIX_USER_PATH_RE.finditer(line):
        yield "path.personal", m.group(1).lower()


def iter_line_matches(line: str) -> Iterator[Tuple[str, str]]:
    yield from iter_ip_matches(line)
    yield from _iter_url_matches(line)
    yield from _iter_quoted_fqdn_matches(line)
    yield from _iter_email_matches(line)
    yield from _iter_ssh_matches(line)
    for m in PRIVATE_KEY_RE.finditer(line):
        yield "secret.private-key", "private-key"
        break
    seen_tokens: Set[str] = set()
    for pattern in PROVIDER_TOKEN_PATTERNS:
        for m in pattern.finditer(line):
            token = m.group(0)
            if token in seen_tokens:
                continue
            seen_tokens.add(token)
            yield "secret.provider-token", token
    yield from _iter_auth_matches(line)
    yield from _iter_assignment_matches(line)
    for m in TSUBASA_LINK_RE.finditer(line):
        yield "link.tsubasa", m.group(0)
    yield from _iter_path_matches(line)


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def decode_text(raw: bytes) -> Optional[str]:
    if raw.startswith(b"\xef\xbb\xbf"):
        try:
            return raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            return None
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return raw.decode("utf-16")
        except UnicodeDecodeError:
            return None
    if b"\x00" in raw[:8192]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def classify_sensitive_path(rel: str) -> Optional[str]:
    p = rel.replace("\\", "/").lower()
    parts = [part for part in p.split("/") if part and part not in (".", "..")]
    if not parts:
        return None
    base = parts[-1]
    dirs = parts[:-1]
    if any(d in SENSITIVE_DIRS for d in dirs):
        return "credential or secrets directory"
    if base.endswith(".pub"):
        return None
    if base.endswith(".pem") and "public" in base:
        return None
    if base.startswith(".env"):
        if base == ".env":
            return "dotenv file"
        suffix = "." + base.rsplit(".", 1)[-1]
        if suffix in TEMPLATE_SUFFIXES:
            return None
        return "dotenv file"
    if ".local." in base or base.endswith(".local"):
        return "local override file"
    if base in SENSITIVE_BASENAMES or base in PRIVATE_KEY_BASENAMES:
        return "sensitive credential file name"
    for suffix in SECRET_FILE_SUFFIXES:
        if base.endswith(suffix):
            return "sensitive file type"
    if any(base.endswith(t) for t in TEMPLATE_SUFFIXES if t != ".example"):
        if "secret" in base or "credential" in base:
            return None
    if CREDENTIAL_FILE_RE.match(base) and not any(t in base for t in ("example", "sample", "template", "dist")):
        return "credential/secret data file"
    return None


def _report_path(ctx: ScanContext, rel: str) -> None:
    if not classify_sensitive_path(rel):
        return
    if is_allowlisted(ctx, "file.sensitive", rel, rel):
        ctx.allowlisted += 1
        return
    ctx.add("file.sensitive", rel, 0)


def scan_text(ctx: ScanContext, text: str, display_path: str, match_path: str) -> None:
    lines = text.splitlines()
    annots, invalid = parse_annotations(lines)
    for ln in invalid:
        ctx.add("annotation.invalid", display_path, ln)
    for line_no, line in enumerate(lines, 1):
        seen: Set[Tuple[str, str]] = set()
        for rule, value in iter_line_matches(line):
            key = (rule, value)
            if key in seen:
                continue
            seen.add(key)
            if annots.allows(rule, line_no):
                ctx.allowlisted += 1
                continue
            if is_allowlisted(ctx, rule, value, match_path):
                ctx.allowlisted += 1
                continue
            ctx.add(rule, display_path, line_no)


def scan_added_lines(
    ctx: ScanContext,
    added: List[Tuple[str, int, str]],
    blob_loader: Callable[[str], Optional[bytes]],
) -> None:
    groups: Dict[str, List[Tuple[int, str]]] = {}
    for path, line_no, text in added:
        groups.setdefault(path, []).append((line_no, text))
    for path, items in groups.items():
        blob = blob_loader(path)
        annots = Annotations()
        invalid_set: Set[int] = set()
        if blob is not None:
            text = decode_text(blob)
            if text is not None:
                annots, invalid = parse_annotations(text.splitlines())
                invalid_set = set(invalid)
        ctx.text_files += 1
        ctx.lines += len(items)
        for line_no, line_text in items:
            if line_no in invalid_set:
                ctx.add("annotation.invalid", path, line_no)
            seen: Set[Tuple[str, str]] = set()
            for rule, value in iter_line_matches(line_text):
                key = (rule, value)
                if key in seen:
                    continue
                seen.add(key)
                if annots.allows(rule, line_no):
                    ctx.allowlisted += 1
                    continue
                if is_allowlisted(ctx, rule, value, path):
                    ctx.allowlisted += 1
                    continue
                ctx.add(rule, path, line_no)


# ---------------------------------------------------------------------------
# Git plumbing
# ---------------------------------------------------------------------------

def _decode_git_paths(raw: bytes) -> List[str]:
    return [p for p in raw.decode("utf-8", "surrogateescape").split("\0") if p]


def _unquote_diff_path(rest: str) -> str:
    if rest.startswith('"'):
        inner = rest[1:-1] if rest.endswith('"') else rest[1:]
        try:
            return bytes(inner, "utf-8").decode("unicode_escape")
        except Exception:
            return inner
    if rest.endswith("\t"):
        rest = rest[:-1]
    if rest.startswith("b/"):
        rest = rest[2:]
    return rest


def parse_unified_added(text: str) -> List[Tuple[str, int, str]]:
    added: List[Tuple[str, int, str]] = []
    cur: Optional[str] = None
    old_left = 0
    new_left = 0
    new_line = 0
    for raw in text.splitlines():
        if old_left > 0 or new_left > 0:
            if raw.startswith("+"):
                if cur is not None:
                    added.append((cur, new_line, raw[1:]))
                new_line += 1
                new_left -= 1
            elif raw.startswith("-"):
                old_left -= 1
            elif raw.startswith(" "):
                old_left -= 1
                new_left -= 1
                new_line += 1
            elif raw.startswith("\\"):
                pass
            else:
                old_left = 0
                new_left = 0
            continue
        if raw.startswith("diff --git "):
            cur = None
        elif raw.startswith("+++ "):
            rest = raw[4:]
            if rest == "/dev/null":
                cur = None
            else:
                cur = _unquote_diff_path(rest)
        else:
            m = HUNK_RE.match(raw)
            if m:
                old_left = int(m.group(1)) if m.group(1) is not None else 1
                new_line = int(m.group(2))
                new_left = int(m.group(3)) if m.group(3) is not None else 1
    return added


class GitRepo:
    def __init__(self, root: Path) -> None:
        self.base = root
        proc = self._run(["rev-parse", "--show-toplevel"], cwd=root)
        if proc.returncode != 0:
            raise ScanError("not a git repository (or --root is not inside one)")
        top = proc.stdout.decode("utf-8", "surrogateescape").strip()
        if not top:
            raise ScanError("cannot determine git top-level directory")
        self.root = Path(top)

    def _run(self, args: Sequence[str], cwd: Optional[Path] = None, input_bytes: Optional[bytes] = None) -> subprocess.CompletedProcess:
        cmd = [
            "git", "-C", str(cwd or getattr(self, "root", self.base)),
            "-c", "core.quotePath=false",
            *args,
        ]
        try:
            return subprocess.run(cmd, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError:
            raise ScanError("cannot execute git")

    def git(self, args: Sequence[str], input_bytes: Optional[bytes] = None) -> bytes:
        proc = self._run(args, input_bytes=input_bytes)
        if proc.returncode != 0:
            first = proc.stderr.decode("utf-8", "replace").strip().splitlines()
            detail = first[0] if first else "unknown error"
            raise ScanError("git " + str(args[0]) + " failed: " + detail[:200])
        return proc.stdout

    def ls_files(self, extra: Sequence[str]) -> List[str]:
        return _decode_git_paths(self.git(["ls-files", "-z", *extra]))

    def rev_list(self, revspec: str) -> List[str]:
        out = self.git(["rev-list", revspec]).decode("utf-8", "replace")
        return [line.strip() for line in out.splitlines() if line.strip()]

    def merge_base(self, a: str, b: str) -> str:
        out = self.git(["merge-base", a, b]).decode("utf-8", "replace").strip()
        if not out:
            raise ScanError("no merge base for the requested diff range")
        return out

    def changed_paths(self, cached: bool, spec: Optional[str]) -> List[str]:
        args = ["diff", "--name-only", "-z", "--diff-filter=ACMRT", "--find-renames"]
        if cached:
            args.append("--cached")
        if spec:
            args.append(spec)
        args.append("--")
        return _decode_git_paths(self.git(args))

    def diff_added_lines(self, cached: bool, spec: Optional[str]) -> List[Tuple[str, int, str]]:
        args = [
            "diff", "--no-color", "--no-ext-diff", "--no-textconv", "--unified=0",
            "--find-renames", "--diff-filter=ACMRT", "--src-prefix=a/", "--dst-prefix=b/",
        ]
        if cached:
            args.append("--cached")
        if spec:
            args.append(spec)
        args.append("--")
        out = self.git(args).decode("utf-8", "replace")
        return parse_unified_added(out)

    def blob_optional(self, rev: str, path: str) -> Optional[bytes]:
        spec = (rev + ":" + path) if rev else (":" + path)
        proc = self._run(["cat-file", "-p", spec])
        if proc.returncode != 0:
            return None
        return proc.stdout


# ---------------------------------------------------------------------------
# Commit / tag metadata and history
# ---------------------------------------------------------------------------

def _scan_identity(ctx: ScanContext, identity_text: str, display_path: str) -> None:
    ctx.files += 1
    ctx.text_files += 1
    ctx.lines += max(1, len(identity_text.splitlines()))
    scan_text(ctx, identity_text, display_path, display_path)


def scan_commit_metadata(ctx: ScanContext, repo: GitRepo, revspec: str, commits: Optional[Set[str]] = None) -> None:
    raw = repo.git(["log", "-z", "--format=%H%x1f%an%x1f%ae%x1f%cn%x1f%ce%x1f%B", revspec])
    if commits is None:
        commits = set(repo.rev_list(revspec))
    for record in raw.decode("utf-8", "replace").split("\x00"):
        if not record.strip():
            continue
        fields = record.split("\x1f", 5)
        if len(fields) != 6:
            continue
        sha, an, ae, cn, ce, message = fields
        sha = sha.strip()
        if not re.fullmatch(r"[0-9a-f]{40,64}", sha):
            continue
        _scan_identity(ctx, an + " <" + ae + ">", "commit:" + sha + ":author")
        _scan_identity(ctx, cn + " <" + ce + ">", "commit:" + sha + ":committer")
        _scan_message(ctx, message, "commit:" + sha + ":message")
    _scan_annotated_tags(ctx, repo, commits or set())


def _scan_message(ctx: ScanContext, message: str, display_path: str) -> None:
    ctx.files += 1
    ctx.text_files += 1
    ctx.lines += len(message.splitlines())
    scan_text(ctx, message, display_path, display_path)


def _scan_annotated_tags(ctx: ScanContext, repo: GitRepo, commits: Set[str]) -> None:
    out = repo.git(["for-each-ref", "--format=%(objecttype)%00%(refname)%00%(*objectname)", "refs/tags"])
    for line in out.decode("utf-8", "replace").splitlines():
        parts = line.split("\x00")
        if len(parts) < 3 or parts[0] != "tag" or parts[2] not in commits:
            continue
        ref = parts[1]
        short = ref[len("refs/tags/"):] if ref.startswith("refs/tags/") else ref
        content = repo.git(["for-each-ref", "--format=%(taggername)%00%(taggeremail)%00%(contents)", ref]).decode("utf-8", "replace")
        fields = content.split("\x00", 2)
        if len(fields) == 3:
            tagger, tagger_email, message = fields
            _scan_identity(ctx, tagger + " " + tagger_email, "tag:" + short + ":tagger")
            _scan_message(ctx, message, "tag:" + short + ":message")
        ctx.files += 1
        ctx.text_files += 1
        ctx.lines += 1
        scan_text(ctx, short, "tag:" + short + ":name", "tag:" + short + ":name")


def scan_history(ctx: ScanContext, repo: GitRepo, revspec: str) -> None:
    commits = set(repo.rev_list(revspec))
    scan_commit_metadata(ctx, repo, revspec, commits)
    out = repo.git(["rev-list", "--objects", revspec]).decode("utf-8", "surrogateescape")
    pairs: Set[Tuple[str, str]] = set()
    for line in out.splitlines():
        if " " not in line:
            continue
        oid, path = line.split(" ", 1)
        if re.fullmatch(r"[0-9a-f]{40,64}", oid) and path:
            pairs.add((oid, path))
    if not pairs:
        return
    oids = sorted({oid for oid, _ in pairs})
    check = repo.git(["cat-file", "--batch-check"], input_bytes=("\n".join(oids) + "\n").encode("utf-8"))
    blob_oids: Set[str] = set()
    for line in check.decode("utf-8", "replace").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[1] == "blob":
            blob_oids.add(fields[0])
    blob_pairs = sorted(((oid, path) for oid, path in pairs if oid in blob_oids), key=lambda item: (item[1], item[0]))
    seen_paths: Set[str] = set()
    by_oid: Dict[str, List[str]] = {}
    for oid, path in blob_pairs:
        if path not in seen_paths:
            seen_paths.add(path)
            _report_path(ctx, path)
        by_oid.setdefault(oid, []).append(path)
    if not by_oid:
        return
    cmd = ["git", "-C", str(repo.root), "-c", "core.quotePath=false", "cat-file", "--batch"]
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError:
        raise ScanError("cannot execute git cat-file")
    try:
        assert proc.stdin is not None and proc.stdout is not None
        for oid in sorted(by_oid):
            proc.stdin.write((oid + "\n").encode("ascii"))
            proc.stdin.flush()
            header = proc.stdout.readline().decode("utf-8", "replace").split()
            if len(header) < 3:
                raise ScanError("git cat-file --batch returned an unexpected header")
            size = int(header[2])
            data = proc.stdout.read(size)
            proc.stdout.read(1)
            text = decode_text(data)
            for path in sorted(by_oid[oid]):
                ctx.files += 1
                display = path + "@" + oid[:10]
                if text is None:
                    continue
                ctx.text_files += 1
                ctx.lines += len(text.splitlines())
                scan_text(ctx, text, display, path)
    finally:
        if proc.stdin is not None:
            try:
                proc.stdin.close()
            except OSError:
                pass
        proc.wait()


# ---------------------------------------------------------------------------
# File collection and modes
# ---------------------------------------------------------------------------

def _read_file_bytes(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        raise ScanError("cannot read a file while scanning")


def _rel_display(path: Path, root: Path) -> str:
    rel = os.path.relpath(str(path), str(root))
    return rel.replace(os.sep, "/")


def _scan_worktree_file(ctx: ScanContext, root: Path, rel: str) -> None:
    fp = root / rel
    if not fp.is_file():
        return
    _report_path(ctx, rel)
    raw = _read_file_bytes(fp)
    ctx.files += 1
    text = decode_text(raw)
    if text is None:
        return
    ctx.text_files += 1
    ctx.lines += len(text.splitlines())
    scan_text(ctx, text, rel, rel)


def _scan_explicit_paths(ctx: ScanContext, root: Path, paths: Sequence[str]) -> None:
    files: List[Path] = []
    for arg in paths:
        p = Path(arg)
        if not p.is_absolute():
            p = root / arg
        if not p.exists():
            raise ScanError("path not found: " + arg)
        if p.is_dir():
            for dirpath, dirnames, filenames in os.walk(p, followlinks=False):
                dirnames[:] = sorted(d for d in dirnames if d != ".git")
                for name in sorted(filenames):
                    fp = Path(dirpath) / name
                    if fp.is_file() or fp.is_symlink():
                        files.append(fp)
        else:
            files.append(p)
    for fp in files:
        rel = _rel_display(fp, root)
        if rel == ".git" or rel.startswith(".git/") or "/.git/" in rel:
            continue
        _report_path(ctx, rel)
        raw = _read_file_bytes(fp)
        ctx.files += 1
        text = decode_text(raw)
        if text is None:
            continue
        ctx.text_files += 1
        ctx.lines += len(text.splitlines())
        scan_text(ctx, text, rel, rel)


def _parse_diff_spec(spec: str) -> Tuple[str, str, bool]:
    if "..." in spec:
        a, b = spec.split("...", 1)
        triple = True
    elif ".." in spec:
        a, b = spec.split("..", 1)
        triple = False
    else:
        raise ScanError("--diff expects BASE..HEAD or BASE...HEAD")
    if not a or not b:
        raise ScanError("--diff expects non-empty revisions on both sides")
    return a, b, triple


def run(args: argparse.Namespace) -> int:
    if args.list_rules:
        for rule in RULES:
            print(rule + "\t" + SEVERITY + "\t" + RULES[rule])
        return 0
    if args.list_builtins:
        print("# Built-in placeholder IPs (rule ip.public)")
        for ip in sorted(BUILTIN_ALLOWED_IPS):
            print(ip + "\t" + BUILTIN_ALLOWED_IPS[ip])
        print("# Built-in public hosts (rules domain.*)")
        for host in sorted(BUILTIN_ALLOWED_HOSTS):
            print(host + "\t" + BUILTIN_ALLOWED_HOSTS[host])
        print("# Built-in placeholder usernames: " + ", ".join(sorted(PLACEHOLDER_USERS)))
        print("# Built-in placeholder auth values: " + ", ".join(sorted(PLACEHOLDER_AUTH_VALUES)))
        print("# RFC 2606 example domains, loopback and RFC 5737 / RFC 3849 documentation ranges are always ignored.")
        return 0

    root = Path(args.root).expanduser().resolve()
    if not root.exists():
        raise ScanError("--root does not exist")

    explicit_allowlist = args.allowlist is not None
    if args.no_allowlist:
        allow_path = None
    elif args.allowlist is not None:
        allow_path = Path(args.allowlist).expanduser().resolve()
    else:
        allow_path = Path(__file__).resolve().with_name(DEFAULT_ALLOWLIST_NAME)
    entries = load_allowlist(allow_path, explicit_allowlist)

    modes = [name for name in ("tracked", "staged", "diff", "commits", "history") if getattr(args, name)]
    if len(modes) > 1:
        raise ScanError("choose only one mode")
    mode = modes[0] if modes else "paths"
    if mode != "paths" and args.paths:
        raise ScanError("positional paths cannot be combined with a git mode")

    ctx = ScanContext(entries)
    if mode == "paths" and args.paths:
        _scan_explicit_paths(ctx, root, args.paths)
    if mode == "paths" and not args.paths:
        repo = GitRepo(root)
        ctx = ScanContext(entries)
        for rel in sorted(set(repo.ls_files(["--cached", "--others", "--exclude-standard"]))):
            _scan_worktree_file(ctx, repo.root, rel)
        mode = "worktree"
    elif mode == "tracked":
        repo = GitRepo(root)
        for rel in sorted(set(repo.ls_files(["--cached"]))):
            _scan_worktree_file(ctx, repo.root, rel)
    elif mode == "staged":
        repo = GitRepo(root)
        changed = repo.changed_paths(True, None)
        for rel in sorted(set(changed)):
            _report_path(ctx, rel)
        added = repo.diff_added_lines(True, None)
        ctx.files = len(set(changed) | {p for p, _, _ in added})
        scan_added_lines(ctx, added, lambda path: repo.blob_optional("", path))
    elif mode == "diff":
        repo = GitRepo(root)
        a, b, triple = _parse_diff_spec(args.diff)
        first = repo.merge_base(a, b) if triple else a
        spec = first + ".." + b
        changed = repo.changed_paths(False, spec)
        for rel in sorted(set(changed)):
            _report_path(ctx, rel)
        added = repo.diff_added_lines(False, spec)
        ctx.files = len(set(changed) | {p for p, _, _ in added})
        scan_added_lines(ctx, added, lambda path: repo.blob_optional(b, path))
        if not args.no_commit_metadata:
            commits = set(repo.rev_list(spec))
            scan_commit_metadata(ctx, repo, spec, commits)
    elif mode == "commits":
        repo = GitRepo(root)
        commits = set(repo.rev_list(args.commits))
        scan_commit_metadata(ctx, repo, args.commits, commits)
    elif mode == "history":
        repo = GitRepo(root)
        scan_history(ctx, repo, args.history)

    findings = sorted(ctx.findings, key=lambda f: (f.path, f.line, f.rule))
    summary = {
        "files": ctx.files,
        "textFiles": ctx.text_files,
        "lines": ctx.lines,
        "findings": len(findings),
        "allowlisted": ctx.allowlisted,
    }
    if args.json:
        payload = {
            "tool": TOOL,
            "version": VERSION,
            "mode": mode,
            "summary": summary,
            "findings": [
                {"rule": f.rule, "severity": SEVERITY, "path": f.path, "line": f.line}
                for f in findings
            ],
        }
        print(json.dumps(payload, ensure_ascii=False))
    else:
        print(
            TOOL + ": mode=" + mode + " files=" + str(ctx.files) + " textFiles=" + str(ctx.text_files) +
            " lines=" + str(ctx.lines) + " findings=" + str(len(findings)) + " allowlisted=" + str(ctx.allowlisted)
        )
        limit = len(findings) if args.max_findings == 0 else min(len(findings), args.max_findings)
        for f in findings[:limit]:
            print(f.path + ":" + str(f.line) + ": [" + SEVERITY + "] " + f.rule)
        if limit < len(findings):
            print("... " + str(len(findings) - limit) + " more finding(s) omitted; use --json for the full list")
    return 1 if findings else 0


def build_parser() -> argparse.ArgumentParser:
    epilog = (
        "Inline directive examples, written inside a comment:\n"
        "  " + ANNOTATION_MARKER + " allow ip.private reason=\"synthetic lab range in a unit test\"\n"
        "  " + ANNOTATION_MARKER + " allow-next-line secret.auth reason=\"reviewed synthetic fixture value\"\n"
        "  " + ANNOTATION_MARKER + " allow-file ip.private reason=\"generated fixture for a network test\"\n"
        "Rules are comma-separated, may not use wildcards, and need a reason of at least 8 characters.\n"
        "Matched values are never printed; only rule ids, paths and line numbers are reported."
    )
    parser = argparse.ArgumentParser(
        prog=TOOL,
        description="Offline privacy and credential gate for Tsubasa-Sharp v1.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=TOOL + " " + VERSION)
    parser.add_argument("--root", default=".", help="repository root or directory to scan (default: current directory)")
    parser.add_argument("--allowlist", default=None, help="allowlist JSON (default: privacy-allowlist.json next to this script)")
    parser.add_argument("--no-allowlist", action="store_true", help="ignore the repository allowlist file (built-in placeholders still apply)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable findings without matched values")
    parser.add_argument("--max-findings", type=int, default=500, help="maximum findings printed in text mode; 0 means all (JSON always has all)")
    parser.add_argument("--list-rules", action="store_true", help="print rule ids and exit")
    parser.add_argument("--list-builtins", action="store_true", help="print built-in placeholder lists and exit")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--tracked", action="store_true", help="scan tracked files from the working tree only")
    group.add_argument("--staged", action="store_true", help="scan added lines and new paths in the git index")
    group.add_argument("--diff", metavar="BASE..HEAD", help="scan added lines in BASE..HEAD or BASE...HEAD, plus range commit metadata")
    group.add_argument("--commits", metavar="REVSPEC", help="scan commit/tag metadata for REVSPEC only")
    group.add_argument("--history", metavar="REVSPEC", help="scan every reachable blob and all metadata in REVSPEC history")
    parser.add_argument("--no-commit-metadata", action="store_true", help="with --diff, skip commit and tag metadata for the range")
    parser.add_argument("paths", nargs="*", help="explicit files or directories to scan instead of the worktree listing")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except ScanError as exc:
        print(TOOL + ": error: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
