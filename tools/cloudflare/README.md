# Cloudflare tools

These Python tools maintain the owner's existing Cloudflare setup on Windows. Start with a read-only check from the repository root:

```powershell
python tools/cloudflare/inventory.py
```

The tools use the Windows Generic Credential `Cloudflare/PhoneDeployment` (username `api-token`). The credential is read in process. Connector tokens are stored with DPAPI and restricted NTFS permissions in `.local/cloudflare/`. See [credential setup](../../docs/CLOUDFLARE_TOKEN.md).

## Existing resources

| Resource | Pinned value |
| --- | --- |
| Account | `d279042021ed17656b496b0e6fa49ce5` |
| Zone | `aventus2.pl` (`c07698f22d02daa9bf8083bba1946c37`) |
| Public tunnel | `cloudy-public` (`cf4797e4-b008-456c-8997-dc3e4cb2bf73`), DNS `cloudy.aventus2.pl` (`5422f6132a8062eb543fe96f24da0cf8`), local origin `127.0.0.1:48081` |
| Private tunnel | `cloudy-private` (`ec79223f-3377-4a5b-b45b-d5964e2f46dd`), route `172.30.255.254/32` (`96d7da0f-9cb3-42c6-add6-b1f80d003ff9`) |
| Owner WARP profile | `cloudy owner Windows` (`c6142b8a-5b8d-416e-bad5-b87fe1a79341`), precedence 9 |
| Organization and default virtual network | `test2115.cloudflareaccess.com`, `71d07a4f-b0e7-4c42-b00a-1045bb5f5b25` |

[Bootstrap](bootstrap.py) checks the account, zone and local ownership manifest before reconciling only Cloudy resources. [Profile](profile.py) copies settings from the existing owner profile and adds the private route to Cloudy's own profile. Apply a change only within an authorized owner window. Check the live state after an ambiguous response before retrying.

Preserve the foreign tunnel `72260fda-e712-4035-b58b-d23269e915df`, route `10.203.247.13/32`, host `morgan.aventus2.pl` and source profile `5b9f0c7e-3cbb-4a8a-b3b1-576cf1754f32`. The published route still requires an enrolled WARP client with the effective route policy. See the [compatibility guide](../../docs/install.md#compatibility) for the recorded device results.
