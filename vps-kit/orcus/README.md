# Orcus C2 - Linux kit

Minimal deployment of the Orcus RAT v1.3.1 server, ported to .NET 8 and
running headless on Linux. Only what the server needs: the published binary,
its config, a certificate, the database and a systemd unit.

    server/     Orcus.Server.CommandLine (linux-x64, self-contained)
    config/     settings.json, config.ini, certificate.pfx, cert2.pfx,
                database.sqlite, orcus.env
    systemd/    orcus-c2.service
    setup.sh    install to /opt/orcus-c2 and start the unit
    README.md

## Install

    unzip orcus-linux-kit.zip -d /opt/orcus-kit
    cd /opt/orcus-kit && sudo ./setup.sh

## Connect

The Windows administration client connects over TCP to
`<host>:9998` (see config/orcus.env), password from ORCUS_PASS.

## Runtime notes

- The binary is self-contained: the .NET 8 runtime is inside server/.
- `libicu` is not required because the unit sets
  DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 (install libicu if you prefer
  full globalization).
- config/settings.json is the admin's original config. The unit passes the
  endpoint and certificate explicitly because the legacy AES-encrypted
  certificate password in settings.json is not yet readable by the port.
- Logs: journalctl -u orcus-c2 -f
