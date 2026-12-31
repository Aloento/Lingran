# ServerHost service helpers

These files are bundled in the portable archive's `service/` directory. They write a native
service definition for the extracted `server/TsubasaSharp.ServerHost` executable so an operator
can run the server as an operating-system service. They are unsigned helpers, not a signed
installer. The archive is referenced in place: keep the extracted directory at the same absolute
path while the service is installed. No helper copies the archive, creates users or groups, or
writes a server configuration, certificate, token or firewall rule. `smoke.py` validates that
the expected helper files are present and covered by the manifest and `SHA256SUMS`; it does not
install or start a service.

## Linux (systemd)

```sh
# Preview the rendered unit without changing the host:
./service/tsubasa-server-service.sh install --platform linux --config /etc/tsubasa-sharp/server.json --dry-run

# Install, enable and start (root):
sudo ./service/tsubasa-server-service.sh install --config /etc/tsubasa-sharp/server.json

# Optional dedicated account (create it and grant access to config, PKI and token store first):
sudo ./service/tsubasa-server-service.sh install --config /etc/tsubasa-sharp/server.json --user tsubasa --group tsubasa

sudo ./service/tsubasa-server-service.sh status
sudo ./service/tsubasa-server-service.sh uninstall
```

The helper writes `/etc/systemd/system/<name>.service` (default name `tsubasa-sharp-server`),
requires a host where systemd is the active service manager, and runs `systemctl daemon-reload`
and `systemctl enable --now`. The unit runs as `root` by default, passes
`--allow-external-certificate-files`, restarts on failure after 5 seconds, and sends `SIGINT` for
graceful shutdown. Server output goes to the systemd journal (`journalctl -u <name>.service`).

## macOS (launchd)

```sh
./service/tsubasa-server-service.sh install --platform macos --config /etc/tsubasa-sharp/server.json --dry-run
sudo ./service/tsubasa-server-service.sh install --config /etc/tsubasa-sharp/server.json
sudo ./service/tsubasa-server-service.sh status
sudo ./service/tsubasa-server-service.sh uninstall
```

The helper writes `/Library/LaunchDaemons/<label>.plist` (default label
`to.aloen.tsubasasharp.server`), owned by `root:wheel` with mode 0644, then runs
`launchctl bootstrap system <plist>` and `launchctl enable system/<label>`. The daemon runs as
`root` by default (`--user <user>` sets `UserName`), passes `--allow-external-certificate-files`,
starts at load, is kept alive on unsuccessful exit, and appends output/errors to
`/var/log/<label>.out.log` and `/var/log/<label>.err.log`. `--group` is systemd-only.

## Windows (Service Control Manager)

`TsubasaSharp.ServerHost.exe` accepts the launcher options `--windows-service <name>` and
`--windows-service-log <absolute file>` before `serve`. The launcher reports
`START_PENDING`/`RUNNING`/`STOP_PENDING`/`STOPPED` to the Service Control Manager, maps
stop/shutdown controls to the host cancellation token, and fails closed with
`windows_service_unavailable` (Win32 error 1063) when started outside the SCM.

```powershell
# Preview the registration and start actions without changing the machine:
pwsh -NoProfile -File .\service\install-server-service.ps1 -ConfigPath C:\ProgramData\TsubasaSharp\server.json -WhatIf

# Elevated installation and start:
pwsh -NoProfile -File .\service\install-server-service.ps1 -ConfigPath C:\ProgramData\TsubasaSharp\server.json -AllowExternalCertificateFiles

# Preview and remove:
pwsh -NoProfile -File .\service\uninstall-server-service.ps1 -WhatIf
pwsh -NoProfile -File .\service\uninstall-server-service.ps1
```

The installer validates the service name, bundle executable and configuration path, registers
the service as `LocalSystem` with automatic startup and failure recovery (restart after 5, 10
and 30 seconds), creates the log directory, and starts the service. Defaults: service name
`tsubasa-sharp-server`, log file `%ProgramData%\TsubasaSharp\logs\server-service.log`.
`-ServiceName`, `-LogPath` and `-NoStart` are available; `-WhatIf` performs validation and prints
the exact service command line without registering or starting anything. The helper refuses to
run without administrator rights unless `-WhatIf` is used. Use `uninstall-server-service.ps1`
to stop and delete the service.

## Limits

- Archive smoke and the packaging pipeline validate the presence of these files and their static
  syntax only. They do not install, load, start, stop or uninstall a real service under systemd,
  launchd or the Windows SCM, and no privilege-elevation or production qualification is claimed.
- Service definitions are not signed, packaged as MSI/DEB/RPM/PKG, or enrolled in auto-update.
- Keep the extracted archive directory and the configured certificate, token-store and secret
  files readable by the configured service account. Moving the archive requires reinstalling.
- Firewall rules, OS proxy changes, DNS changes and TUN/L3 host prerequisites are separate
  operator actions and are not created by these helpers.
