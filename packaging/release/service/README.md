# ServerHost service management

The portable archive contains this directory with this README only. Optional operating-system service management
is implemented in C# in `ServerHost` as the `service install`, `service uninstall` and `service status`
commands; no shell or PowerShell helper is bundled. The archive is referenced in place: keep the extracted
directory at the same absolute path while the service is installed. No command copies the archive, creates users
or groups, writes server configuration, certificates or tokens, or adds a firewall rule. `smoke.py` validates this
README and the ServerHost service command help only; it does not install, load, start, stop or uninstall a service.
Uninstall is fail-closed on every platform: if stop or unload fails or readback shows the service still running, the
unit, plist or Windows service definition is kept and the command returns nonzero.

## Linux (systemd)

```sh
# Preview the rendered unit without changing the host or requiring root:
./server/TsubasaSharp.ServerHost service install --config /etc/tsubasa-sharp/server.json --name tsubasa-sharp-server --dry-run

# Install, enable and start (root):
sudo ./server/TsubasaSharp.ServerHost service install --config /etc/tsubasa-sharp/server.json --name tsubasa-sharp-server

# Optional dedicated account (create it and grant access to config, PKI and token store first):
sudo ./server/TsubasaSharp.ServerHost service install --config /etc/tsubasa-sharp/server.json --user tsubasa --group tsubasa

sudo ./server/TsubasaSharp.ServerHost service status --name tsubasa-sharp-server
sudo ./server/TsubasaSharp.ServerHost service uninstall --name tsubasa-sharp-server
```

Defaults: unit `/etc/systemd/system/<name>.service`, name `tsubasa-sharp-server`, user/group `root`/`root`.
Install writes the unit atomically with mode 0644, reads it back, runs `systemctl daemon-reload`, then either:

- restarts an already-active unit (`systemctl restart`) so the new definition takes effect, or
- enables and starts an inactive unit (`systemctl enable --now`),

followed by a `systemctl is-active` readback (active/reloading counts as active; inactive/failed/unknown counts as inactive; command errors or unrecognized output fail closed). Failures return nonzero with an explicit message; a failed
restart leaves the updated unit in place for inspection. The unit passes `--allow-external-certificate-files`,
restarts on failure after 5 seconds, and sends `SIGINT` for graceful shutdown; output goes to the systemd journal
(`journalctl -u <name>.service`). Uninstall reports a missing unit without changing the host; otherwise it runs
`systemctl disable --now`, verifies the unit is no longer active, removes the unit file and runs
`systemctl daemon-reload`. If disabling, stopping or readback fails, the unit file is kept and uninstall returns
nonzero. Moving the archive requires rerunning install; an active unit is restarted so the updated path applies.

## macOS (launchd)

```sh
./server/TsubasaSharp.ServerHost service install --config /etc/tsubasa-sharp/server.json --name tsubasa-sharp-server --dry-run
sudo ./server/TsubasaSharp.ServerHost service install --config /etc/tsubasa-sharp/server.json --name tsubasa-sharp-server
sudo ./server/TsubasaSharp.ServerHost service status --name tsubasa-sharp-server
sudo ./server/TsubasaSharp.ServerHost service uninstall --name tsubasa-sharp-server
```

Defaults: plist `/Library/LaunchDaemons/<label>.plist`, label `tsubasa-sharp-server`, user `root`, no explicit
`GroupName` unless `--group` is supplied. Install writes the plist atomically (0644), verifies it reads back
intact, runs `chown root:wheel`, validates with `plutil -lint`, then:

- if the job is already loaded, runs `launchctl bootout system/<label>` and verifies it is unloaded before
  replacing the plist;
- runs `launchctl bootstrap system <plist>`, `launchctl enable system/<label>`, and verifies loaded state with
  `launchctl print system/<label>`.

If unload or readback fails before the rewrite, the existing plist is left unchanged and install returns nonzero.
The daemon starts at load, is kept alive on unsuccessful exit, passes `--allow-external-certificate-files`, and
writes output/errors to `/var/log/<label>.out.log` and `/var/log/<label>.err.log`. Uninstall reports a missing
plist without changing the host; if the job is loaded it boots out and verifies unloaded state first, then removes
the plist. A failed unload or readback keeps the plist and returns nonzero. Moving the archive requires rerunning
install; a loaded job is unloaded, rewritten and reloaded.

## Windows (Service Control Manager)

```text
# Preview the registration and start actions without changing the machine:
.\server\TsubasaSharp.ServerHost.exe service install --config C:\ProgramData\TsubasaSharp\server.json --name tsubasa-sharp-server --dry-run

# Elevated installation and start:
.\server\TsubasaSharp.ServerHost.exe service install --config C:\ProgramData\TsubasaSharp\server.json --name tsubasa-sharp-server

# Register without starting (omit --no-start to install and start):
.\server\TsubasaSharp.ServerHost.exe service install --config C:\ProgramData\TsubasaSharp\server.json --name tsubasa-sharp-server --no-start

# Remove the installed service or query its state:
.\server\TsubasaSharp.ServerHost.exe service uninstall --name tsubasa-sharp-server
.\server\TsubasaSharp.ServerHost.exe service status --name tsubasa-sharp-server
```

The C# SCM launcher mode of the same executable accepts `--windows-service <name>` and
`--windows-service-log <absolute file>` before `serve`. It reports `START_PENDING`/`RUNNING`/`STOP_PENDING`/`STOPPED`
to the Service Control Manager, maps stop/shutdown controls to the host cancellation token, and fails closed with
`windows_service_unavailable` (Win32 error 1063) when started outside the SCM.

The `service` command uses `sc.exe` with managed process arguments (no shell). Defaults: service name
`tsubasa-sharp-server`, log file `%ProgramData%\TsubasaSharp\logs\server-service.log`, display name
`Tsubasa-Sharp ServerHost (<name>)`, automatic startup, LocalSystem, failure recovery restarting after 5, 10 and 30
seconds. `--log <absolute file>` changes the log file and install creates its parent directory. Install refuses an
existing service, runs `sc.exe create`, `sc.exe failure`, then (unless `--no-start`) `sc.exe start`, and verifies
`sc.exe query` reports `RUNNING` (polling through `START_PENDING`) or confirms existence for `--no-start`. Uninstall
queries service state, runs `sc.exe stop` when not already stopped, verifies `STOPPED`, deletes with
`sc.exe delete`, and verifies `sc.exe query` reports error 1060 (service does not exist). A stop, unload, delete or
readback failure keeps the service definition and returns nonzero. Install and uninstall require administrator
rights; `--dry-run` validates and prints the exact command line and `sc.exe` arguments without changing the host.
`--user`/`--group` are Linux/macOS-only; `--log`/`--no-start` are Windows-only.

## Sharing `service` on macOS

On macOS the same `service` command also exposes the separate L3 LaunchDaemon helper (`service render`, `--label`, `--secret-file-root`, `--server-executable`, and bare `service install|status|uninstall` without generic options). Pass `--name <name>` (or another generic option such as `--user`, `--group`, `--dry-run`, `--log`, `--no-start`) to select the generic systemd/launchd/SCM service management documented above; the examples in this README include `--name tsubasa-sharp-server` for that reason. Keep `--name` when omitting `--dry-run` so preview and install select the same service manager.

## Limits

- Real service-manager installation, privilege elevation and runtime were not executed or qualified on a Linux
  systemd host, a macOS launchd host or an elevated Windows host. The C# unit tests use a fake process runner and
  filesystem, and archive smoke checks help text and static README content only. No real systemd/launchd/SCM
  installation or production qualification is claimed.
- Service management is not signed or packaged as MSI/DEB/RPM/PKG and is not enrolled in auto-update.
- Keep the extracted archive directory and the configured certificate, token-store and secret files readable by the
  configured service account. Moving the archive requires reinstalling.
- Firewall rules, OS proxy changes, DNS changes and TUN/L3 host prerequisites are separate operator actions and are
  not created by these commands.
