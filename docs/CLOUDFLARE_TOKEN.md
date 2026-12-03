# Cloudflare credentials

Cloudy uses an existing Cloudflare connector token for each tunnel. Enter a connector token in the hidden setup prompt or use a private file with mode 0600. The phone receives only its own connector token.

## Windows maintainer tools

The existing provider credential is the Windows Generic Credential §Cloudflare/PhoneDeployment§ with username §api-token§. The Python adapter reads it in process from Windows Credential Manager. It is used only against the pinned account and zone. Connector artifacts are stored with DPAPI CurrentUser under restricted permissions in §.local/cloudflare/§.

The [Cloudflare tools guide](../tools/cloudflare/README.md) lists the pinned resources and the read-only inventory command. Confirm the account, zone and ownership before applying a change. Keep existing resources, default policies and the Free plan.

## Provider permissions

A dedicated API token, when authorized by the owner, should be scoped to the pinned Cloudflare account and zone. The tools need Account Settings read to identify the target, Tunnel and Zero Trust permissions for owned routes and profile operations, and Zone read and DNS edit for the public hostname. Enrollment, billing, token administration and unrelated resources are outside those operations.

Keep API tokens and connector artifacts out of Git, command arguments, environment variables and logs. Never share DPAPI blobs between Windows users.
