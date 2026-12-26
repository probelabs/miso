# Tailscale identity and workstation ownership

[Install and connect](../README.md#install-on-macos) · [Troubleshooting](#developer-experience) · [Controller trust](#controller-trust) · [Access checks](#how-access-works)

## Developer experience

Connect your Mac to the company tailnet. Run `miso machine create` once, then `miso ssh` whenever you want to connect. [SSH can resume your machine](workstation.md#ssh-and-automatic-wake) by default, including on editor reconnects. The optional `ssh miso` shortcut uses the same setting. The guest service is included in the VM image. The VM stays off the tailnet. A new VM boots during provisioning. Checking an existing assignment leaves its power state alone. A new device cannot automatically take over an existing VM.

| What you see | What to do |
|---|---|
| No assignment in a script or editor | Run `miso machine create` once in a terminal or use [explicit enrollment](organization.md#automatic-approval-for-agents). |
| Waiting for assignment | Leave the CLI running. After an interruption or 15 minutes without progress, rerun the same command on the same Mac. |
| No controller or multiple candidates | Confirm the company tailnet and run `miso machine discover`. Ask your operator to check controller visibility, tags and grants. |
| Controller or certificate changed | Stop and confirm the deployment with your operator. Keep your existing keys and assignment. |
| Unattended enrollment denied | Check the approved stable tailnet ID and controller tag. Never copy a discovered ID into an automatic trust policy without independent verification. |
| Self-service unavailable | Follow your operator’s [managed setup](managed-install.md) or [manual enrollment](workstation.md#manual-enrollment) instructions. |
| Assignment conflict | Keep your existing keys. Verify a device change or replacement with the operator. |
| Capacity reached | No new machine was allocated. Ask the operator about capacity before retrying. |
| Access denied | Verify the corporate Tailscale account, device validity and access grant. |
| `ssh miso` cannot resolve the name | Use `miso ssh` directly. See the [optional shortcut](workstation.md#ssh-and-automatic-wake). |
| A launcher reports conflicting SSH settings | Verify the assigned host using [editor setup](workstation.md#editor-setup). |
| A sleeping machine resumes unexpectedly | Check editor reconnects. To require an explicit open, run `miso config set ssh.auto_wake never`. |
| Device certificate nearing expiry | Follow [renewal](rotation.md). |

## Controller trust

`miso machine discover` inspects the active tailnet and prints JSON without saving trust or requesting a VM. Discovery uses the existing enrollment listener on TCP 8443. There is no extra service to deploy.

For a new assignment, a bundled controller identity or a managed enrollment file takes precedence. Fix invalid managed configuration at its source. Otherwise interactive `miso open` and `miso open --ssh` ask you to verify the controller before enrolling. Use `miso machine create` to enroll separately, including before scripted opens or editor launches. Compare the certificate fingerprint against the value supplied by your operator over a trusted channel. A hostname alone cannot establish identity.

Existing assignments retain their pinned controller. Discovery never silently replaces a changed certificate. If your organization runs unattended agents, see [automatic approval](organization.md#automatic-approval-for-agents).

## How access works

The [controller](../internal/controller/runtime_linux.go) checks its stable tailnet ID and uses [Tailscale WhoIs](https://tailscale.com/docs/features/tsnet/how-to/create-basic-tsnet-app) on the actual incoming connection. [Peer checks](../internal/controller/identity.go) bind the user ID, login, stable node ID and source address. Shared, tagged and expired developer devices are denied. The discovery tag belongs on the controller only. An email address alone cannot establish ownership.

1. The Mac creates its own device and SSH keys. Each enrollment poll opens a fresh TLS 1.3 connection to port 8443. The TLS transcript proves possession of the device key. Session resumption and keepalive are disabled there. The only request fields are the device certificate and public SSH key.
2. The controller checks the application grant, reserves one operator-defined slot for that identity and refreshes authorization on each authenticated poll. Concurrent retries return the same reservation. A different device, duplicate key or existing assignment cannot be silently substituted.
3. A [separate worker](../tools/team_worker.py) checks the cost limit, inventory and authorization heartbeat, launches an approved guest, closes bootstrap access and publishes the verified public assignment. A poll older than 90 seconds cannot authorize a new launch. Recovery of an existing launch continues so bootstrap access can be closed.
4. The controller checks the receipt, guest certificate and EC2 identity before admission. The client checks the controller pin and verifies its assignment through the normal authenticated status route on port 443 before saving it.
5. Ordinary access requires a registered device certificate and current Tailscale identity. Dynamic assignments also require the app grant on every request and at active SSH rechecks. SSH verifies both the host and developer key. The developer cannot supply a destination VM, IP, disk or instance ID.

<a name="shipping-the-public-pin-with-a-private-cli"></a>

## Deployment

For a new AWS team, use the [organization setup guide](organization.md). The team launcher generates the pool and uses S3 for the exchange. For a preconfigured client see [managed installation](managed-install.md). For team telemetry see [optional telemetry](team-operations.md#optional-telemetry).

### Existing controllers with a shared filesystem

The following instructions apply only to a manually managed controller with a POSIX exchange.

Self-service is off when the controller's `Enrollment` field is absent. Keep the existing fixed assignments. Use the same deployment-specific domain, network, account and pool across the controller and provisioning worker. The values below are examples.

* Install the worker and the controller's exchange mounts using the [runbook](provisioner.md). Add `"Enrollment":{"Pool":[{"Slot":"pilot02","Generation":"g1","IP":"10.90.40.133"}]}` to the controller configuration. Use a new address and generation, never an existing VM.
* Use [Tailscale grants](https://tailscale.com/docs/reference/syntax/grants) to allow the eligible employee group TCP 443 and 8443 to this controller only. Grant the same group the controller-specific application capability `"app":{"example.org/miso":[{}]}` at the same destination. Match the capability compiled into the deployment. Check the effective policy including existing grants.
* For managed enrollment, distribute `/etc/miso/enrollment.json` through authenticated device management. Its only fields are `address` (the controller's Tailscale IPv4 address with port 443) and `server_ca_pem` (the exact public server leaf PEM used by this controller). Verify these out of band. Use a root-owned directory with mode 0755 and root-owned file with mode 0644. Never distribute a server private key.
* Configure the existing root-owned OTLP file via `MISO_OTLP_CONFIG_FILE`. Include the actual root volume throughput for each slot in `root_throughput_mib_s`. Set `storage_gib` by slot, for example `{"miso02":300,"miso03":500}`. Include every slot. Older configurations that omit this map assume 300 GiB. In Bronto, count distinct `event_id` on `workstation.enrollment` by `outcome` for reservations and admissions. A restart can re-emit an admission. Use `workstation.sample` for running time and estimated spend. No login or key material is included in enrollment events.

To pause new requests, block enrollment on port 8443 and stop the worker as described in the runbook. Keep port 443 and the app grant for active users. Preserve the pool and exchange records across restarts. Removing an app grant revokes dynamic access. It does not destroy the disk or free the slot.

## Replacing a workstation

A new device key or a deleted EC2 instance cannot release an assignment. If the same user needs a fresh workstation, retire the old slot before asking them to enroll again.

The team controller accepts an optional `Retired` list inside `Enrollment`. For example, adding `"Retired": ["miso02"]` alongside the existing `Pool` excludes that slot from recovery and new allocations. Keep the full ordered pool. Retired slots reduce usable capacity. Unknown or duplicate names and retiring the entire pool fail validation.

This setting affects the controller only. During maintenance, pause enrollment and reconcile the old identity, worker receipts, stale leases, instance inventory and storage retention together. Preserve an offline rollback copy. Verify the worker can no longer import or act on the old assignment before opening enrollment. Never recycle a slot, generation, or exchange record. Older controllers ignore `Retired`, so restore compatible binary and state together. Once new assignments exist, reconcile them before any rollback.

## Validation

Run the Python suites and the Go race tests. On a disposable macOS test account with the worker dependencies installed, use the following opt-in test. It exercises real Keychain entries and TLS with simulated Tailscale and AWS. It removes its test entries afterward.

```sh
MISO_TEST_KEYCHAIN=1 MISO_TEST_WORKER_PYTHON="$(command -v python3)" \
  go test -race -tags integration ./internal/client -run '^TestTwoCommandEnrollment$' -count=1 -v
```

Before broad rollout, verify two real users and devices, grant loss on an open tunnel, renewal, individual offboarding, isolation, budget enforcement and recovery on the reviewed deployment.
