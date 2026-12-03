# Cloudy operator runbook

See [installation and compatibility](install.md) for prerequisites and verified connection paths. Termux and the Podroid guest have independent installations and private state. Start only one Cloudy deployment when both use the same Cloudflare tunnels.

## Native Termux

Run these commands inside the Termux app:

```sh
cloudy mode native
cloudy start
cloudy status
cloudy doctor
cloudy stop
cloudy update --restart BUNDLE.tar.gz
```

The command is installed in the Termux prefix. The default root is `~/.local/share/cloudy`, with signed `releases/`, `CURRENT`, `PREVIOUS`, and private `state/`. The local panel is at `http://127.0.0.1:18888`. The owner signs in again after a page reload because each page keeps its session proof in memory.

For rollback, stop Cloudy, run `cloudy rollback`, then start it. Rollback swaps releases and retains configuration and client revocations. Autostart is optional through `cloudy enable-boot` and reversible through `cloudy disable-boot`.

## Podroid UML

Use the existing running UML VM. In the Podroid terminal, fetch the release installer through an authorized source. The standalone installer verifies the signed Linux ARM64 bundle, compares the OCI config digest, and retains existing state on upgrade. When testing private release assets over USB, serve the installer, verifier, public key and Podroid bundle on Windows loopback, use a dedicated ADB reverse mapping, then pass the guest URL as `--base-url`. Verify the downloaded script against the release checksum before running it.

Stop native Cloudy and verify its Cloudy-owned workers have exited **before** invoking the Podroid installer. The installer starts the new container, and it can also start the previous image during rollback. Check `cloudy-podroid status` and compare the running image with the signed release. If the ownership gate refuses startup, stop the container and use `cloudy-podroid recover` to inspect and clear only stale Cloudy-owned ownership files. Stop the container before starting native again.

The standalone panel is off by default. For existing opt-in HTTPS configurations, compare the certificate fingerprint before login. Podroid user forwards listen on all phone interfaces. The optional Termux hostbridge is a separate mTLS path that uses Android loopback. See [install.md](install.md) for both options.

## Transports and removal

Services are configured once. The `private`, `public-wss`, and `direct` transports can be enabled together. Private and public-wss require different Cloudflare tunnels. Use `cloudy configure`, `cloudy direct snippet`, and `cloudy client export NAME --out FILE --transport TRANSPORT` where applicable. Direct LAN requires a specific native listen address and is unavailable in Podroid. A real VPS relay, native Cloudflare browser login, unrooted hardware and lifecycle/soak remain deferred. See [compatibility](install.md#compatibility) for the measured Podroid UML UDP limitations.

For complete removal, stop each installation and use `cloudy uninstall --purge-state` in Termux and `cloudy-podroid uninstall --purge` in the guest. The purge prompt confirms permanent removal of local configuration, client credentials, tokens and certificates. Check for any Cloudy-only boot hooks, previous OCI images, dedicated forwards and locally copied bundles. Leave shared images, the VM, other services and Cloudflare resources in place. Remove any temporary ADB reverse used for release assets.
