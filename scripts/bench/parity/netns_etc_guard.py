#!/usr/bin/env python3
"""Run a command with a private, writable /etc inside a private mount namespace.

The parity netem runner starts each adapter inside `ip netns exec`. That
isolates the network namespace only: /etc is still the host's. A raw-IP TUN
client using the real `resolvconf` DNS backend would atomically replace the
host's /etc/resolv.conf (or fail EBUSY when iproute2 bind-mounted one), and
`resolvectl` inside a netns talks to the host's resolved about an interface it
cannot see. This wrapper is used by the our-tun adapter for the client process:
after `ip netns exec` has selected the client network namespace it unshares a
mount namespace, makes mounts slave, mounts a tmpfs on /etc, mirrors the
original entries into it (bind mounts for directories/files, symlinks
recreated) and copies the original resolv.conf in as a regular file. The tun
process then runs its normal `--linux-dns-backend resolvconf` code; every DNS
write stays in the tmpfs and vanishes with the namespace. The host's /etc is
never modified.

Requires Linux and root/CAP_SYS_ADMIN (mount and unshare). Fails loudly before
exec on any error. Usage: netns_etc_guard.py -- COMMAND [ARG...]
"""

from __future__ import annotations

import ctypes
import os
import sys

CLONE_NEWNS = 0x00020000
MS_BIND = 4096
MS_REC = 16384
MS_SLAVE = 1 << 19


def parse_command(argv: list[str]) -> list[str]:
    if not argv or argv[0] != "--" or len(argv) < 2:
        raise ValueError("usage: netns_etc_guard.py -- COMMAND [ARG...]")
    return argv[1:]


def _mount(libc, source: str | None, target: str, fstype: str | None, flags: int, data: str | None = None) -> None:
    rc = libc.mount(
        source.encode() if source is not None else None,
        target.encode(),
        fstype.encode() if fstype is not None else None,
        ctypes.c_ulong(flags),
        data.encode() if data is not None else None,
    )
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount({source!r} -> {target!r}) failed: {os.strerror(err)}")


def run_guarded(command: list[str]) -> None:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("netns_etc_guard.py requires Linux (mount namespaces and /proc); this host is " + sys.platform)
    if os.geteuid() != 0:
        raise RuntimeError("netns_etc_guard.py requires root/CAP_SYS_ADMIN to unshare mount namespaces and mount tmpfs")

    libc = ctypes.CDLL(None, use_errno=True)
    libc.unshare.argtypes = [ctypes.c_int]
    libc.unshare.restype = ctypes.c_int
    libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
    libc.mount.restype = ctypes.c_int

    if libc.unshare(CLONE_NEWNS) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"unshare(CLONE_NEWNS) failed: {os.strerror(err)}")
    # Do not propagate mounts from this private namespace to the parent.
    _mount(libc, None, "/", None, MS_REC | MS_SLAVE)

    etc_fd = os.open("/etc", os.O_RDONLY | os.O_DIRECTORY)
    entries: list[tuple[str, str, str | None]] = []
    try:
        with os.scandir(f"/proc/self/fd/{etc_fd}") as iterator:
            for entry in iterator:
                if entry.name == "resolv.conf":
                    continue
                if entry.is_symlink():
                    entries.append((entry.name, "symlink", os.readlink(entry.path)))
                elif entry.is_dir(follow_symlinks=False):
                    entries.append((entry.name, "dir", None))
                elif entry.is_file(follow_symlinks=False):
                    entries.append((entry.name, "file", None))
        try:
            with open(f"/proc/self/fd/{etc_fd}/resolv.conf", "rb") as handle:
                original_resolv = handle.read()
        except FileNotFoundError:
            original_resolv = None

        _mount(libc, "tmpfs", "/etc", "tmpfs", 0, "size=16m,mode=0755")
        for name, kind, target in entries:
            source = f"/proc/self/fd/{etc_fd}/{name}"
            destination = "/etc/" + name
            if kind == "symlink":
                os.symlink(target, destination)
            elif kind == "dir":
                os.mkdir(destination, 0o755)
                _mount(libc, source, destination, None, MS_BIND | MS_REC)
            else:
                fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(fd)
                _mount(libc, source, destination, None, MS_BIND)
        if original_resolv is not None:
            fd = os.open("/etc/resolv.conf", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            try:
                os.write(fd, original_resolv)
            finally:
                os.close(fd)
    finally:
        os.close(etc_fd)

    # Same PID: the runner's CPU sampling and process-group stop still apply.
    os.execvp(command[0], command)


def main(argv: list[str]) -> int:
    try:
        command = parse_command(argv)
        run_guarded(command)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"netns_etc_guard: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
