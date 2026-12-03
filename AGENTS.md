# Cloudy repository rules

- Write repository documentation, comments, user-facing strings and commit messages in English.
- Read `docs/install.md` for tested behavior and outstanding device work. Run local checks with `python tools/check.py --supply-chain`. Use pinned tools, SHA-256 and dependency locks, the required cooldown and a protected VirusTotal check before use. Keep licenses and corresponding-source materials with the release.
- Before GitHub writes, verify the authenticated account and immutable repository ID against the owner's local records. Preserve history, use ordinary pushes and keep the existing Free resources. The owner decides when to change repository visibility.
- Keep Cloudy isolated from other projects. Preserve unrelated worktrees, credentials, services and provider resources. The project-approved VirusTotal credential is read only by its scanner process.
- Keep secrets out of source, arguments, environment, logs and screenshots. Read credentials only through protected tooling. Never read the release signing private key into the session.
- Use one ADB operator in a coordinated owner window. No Android root, reboot, network/VPN/route modifications, ADB server restart, or shared-VM shutdown. Stop the native deployment before starting the Podroid deployment for the same tunnel, and vice versa.
- At most three active child agents. One integrator owns shared contracts and lockfiles. Use NOT_STARTED, READY, WAITING_OWNER, BLOCKED, PASSED and DEFERRED for qualification. Claim device and provider results only when observed.
- Keep management local, with the documented opt-in HTTPS panel for Podroid. Networking and cryptography use established engines. No arbitrary shell, container socket, arbitrary engine configuration, billing or extra backend services.
- At 95% of the five-hour usage window, stop new operations, commit and push consistent work, write a sanitized checkpoint under the ignored `.cache/` directory and leave a handoff prompt with the remaining steps and the same limit rule.
