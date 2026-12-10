# Happ Control

Linux host-local administration UI for [happ-cli](https://github.com/GenkaOk/happ-cli).

**Development source preview (web v0.2.12).** This snapshot includes the consolidated owner UI, connection-mode settings, component version discovery and the web side of maintenance/update selection. The managed service, independent maintenance worker and installer are not part of this public source preview. Do not use this snapshot as a complete VPN installation or update it over an existing deployment. No privileged services or upstream binaries are distributed.

The first public preview includes two review corrections: the web controller respects the broker's membership-availability flag, and proxy measurements are cleared from the UI when the owner session ends. This is a source preview revision, not an interchangeable private installation artifact.

The intended first supported platform is Debian/Ubuntu amd64 with systemd and a separate unprivileged web account. The independent web entrypoint expects an explicitly configured private instance; without a matching reviewed operator, system actions and automatic activation are unavailable. This preview is not a stable installer or a boot-recovery guarantee.

Project code: MIT. Third-party dependency licenses: `third-party/`; flag font attribution: `vendor/twemoji-flags/NOTICE.txt`.
