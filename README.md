# Happ Control

Linux host-local administration UI for [happ-cli](https://github.com/GenkaOk/happ-cli).

**Development source preview (web v0.2.5).** The UI, owner authentication, version discovery and archive download/quarantine are implemented. The production system operator and installer are not part of this public source preview. Do not use this snapshot as a complete VPN installation or update it over an existing deployment. No privileged services or upstream binaries are distributed.

The intended first supported platform is Debian/Ubuntu amd64 with systemd and a separate unprivileged web account. The independent web entrypoint expects an explicitly configured private instance; without a matching reviewed operator, system actions are unavailable. No automatic activation, service replacement, or network changes are supported by this snapshot.

Project code: MIT. Third-party dependency licenses: `third-party/`; flag font attribution: `vendor/twemoji-flags/NOTICE.txt`.
