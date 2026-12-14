# Patch self-report (clearing PVRE OS_PATCHING RESOURCE_NOT_REPORTING)

Status: **path A implemented** (approved 2026-12-14): haiku-mgmt-agent writes
the `AWS:Application` file, the official amazon-ssm-agent (Haiku port with
`"Haiku"` added to `inventoryApplicationFileSupportedPlatforms`, changed in
Haiku-Graviton separately) uploads it. Nothing in this feature installs or
updates a package: it only reads pkgman state.

## Problem

On a Haiku EC2 host the official `amazon-ssm-agent` (Haiku port) reports
`AWS:Application` = 0 entries. Its application gatherer only knows dpkg/rpm/snap
(`agent/plugins/inventory/gatherers/application/dataProvider_unix.go:134-181`
upstream), finds none, logs "Unable to detect package manager" and returns
nothing. PVRE therefore sees a NAWS host that sends no package list and raises
`OS_PATCHING.RESOURCE_NOT_REPORTING`.

## STEP 0 answer: which inventory type PVRE reads

**PVRE reads `AWS:Application` only** (plus `AWS:WindowsUpdate` on Windows). Not
`AWS:PatchSummary`, not `AWS:PatchCompliance`, not `Custom:*`.

Evidence (full write-up from the STEP 0 research, 2026-12-14):

- SSM Inventory on-call runbook (PVRE tickets): "the PVRE team looks at the
  Inventory type **Application** only and does not actually use the
  ComplianceItem or ComplianceSummary inventory items." PVRE collects it through
  the PVRE association + resource data sync.
- PVRE Missing Findings FAQ: a NAWS host is "missing" when the reporting agent
  does not send its installed OS package list. The Non-Amazon-Linux wiki: a
  reporting host on an OS PVRE does not support is bucketed "unsupported", which
  does not count as missing.
- Empirical, same account/region: a healthy AL2023 host under the same PVRE
  association populated `AWS:Application` (494 entries) and had **zero**
  `AWS:PatchSummary` / `AWS:PatchCompliance`. So patch-summary data is not what
  makes a host "reporting".

Consequences for this feature:

- The `Custom:*` file drop the PVRE association already uploads from Haiku
  (`/var/lib/amazon/ssm/<instance-id>/inventory/custom/*.json`, proven by
  `Custom:SystemInfo` on the monitor box) **cannot** carry the data: the custom
  gatherer rejects any TypeName not starting with `Custom:`
  (`gatherers/custom/customGatherer.go:41,231-233`), and PVRE ignores Custom types.
- `PutInventory` *does* accept `AWS:Application` from the instance role, but
  haiku-mgmt-agent calling it would be the second uploader the spec forbids, and
  the official agent's own (empty) `AWS:Application` upload on each association
  run would overwrite it.
- `AWS:PatchSummary` (the existing F5 path) does not help clear the finding.

## Paths that reach `AWS:Application`

| | Path | Clears finding | Change needed |
|---|---|---|---|
| **A** | haiku-mgmt-agent writes `/var/lib/haiku/inventory/application.json` (`{"Content":[ApplicationData...]}`); the Haiku port adds `"Haiku"` to `inventoryApplicationFileSupportedPlatforms` (`dataProvider_unix.go:69`, today `{"Bottlerocket"}`), so the official gatherer reads that file (`:114-131`, path built at `:117`) and ships it as `AWS:Application` | expected yes | this repo (writer) **and** a one-line change to `graviton/go-arm64/ssm-agent/amazon-ssm-agent-haiku-arm64.patch` in Haiku-Graviton + rebuilt `amazon_ssm_agent` on the box |
| B | native pkgman/hpkg gatherer inside the Go port | yes | Haiku-Graviton port only (more Go; `os/exec` on haiku/arm64 is the port's known-unstable path) |
| C | `Custom:HaikuPackages` file drop | **no** | this repo only (visible in SSM, ignored by PVRE) |
| D | haiku-mgmt-agent `PutInventory AWS:Application` | briefly, then overwritten | this repo only; **forbidden** (second uploader) |

On Haiku the port reports `PlatformName = "Haiku"` (port patch, `platform_haiku_details.go`),
so path A's file is `/var/lib/haiku/inventory/application.json`.

## Decision: path A

The spec's two preferred output paths (PutInventory of `AWS:Application`, or a
`Custom:*` file drop) cannot reach the type PVRE reads without a second
uploader. Path A keeps "the feature generates, the official agent ships".

### Output file

Default `/var/lib/haiku/inventory/application.json`, overridable with
`--application-file PATH` (daemon and `self-scan`), in case `/var/lib` resolves
elsewhere on DeBeOS. Format is what `getInventoryApplicationFileData`
unmarshals: `{"Content":[ApplicationData...]}`. Every entry carries all eleven
`model.ApplicationData` fields as strings:

| Field | Source |
|---|---|
| Name | hpkg name |
| Version | hpkg version without the revision (`3.0.16-1` -> `3.0.16`) |
| Release | hpkg revision (`1`), `""` if none |
| Epoch | `"0"` (hpkg has no epoch; rpm reports `0` for none) |
| Publisher | hpkg `vendor`, else `packager`, else `""` |
| Architecture | hpkg architecture (`arm64`, `any`, ...) |
| ApplicationType | `"Unspecified"` (as rpm reports an empty group) |
| InstalledTime | RFC 3339 UTC mtime of the activated `.hpkg`, `""` if unknown |
| URL, Summary | first hpkg `URL`, `summary` |
| PackageId | the `.hpkg` file name (synthesized `name-version-revision-arch.hpkg` if unknown) |

Vendor/packager/summary/URL come from one `package list -i <file>` per
activated `.hpkg` (PackageInfoPrinter output), joined to the pkgman list by
install location (system/home, from the `.hpkg` path), name and exact version,
so a package installed in both locations at different versions gets the right
metadata for each; a failure there only leaves those fields empty.
An empty enumeration still writes `{"Content":[]}`.

The write is atomic: parent created `0755` if missing, `.<name>.tmp.<pid>` in
the same directory, `fchmod 0644`, `fsync`, `rename`, `fsync` of the directory.
The whole cycle (enumerate + write) runs under `patch::state_mutex()`; a cycle
that finds it held by a pushed patch document skips and retries in 5 minutes,
and a pushed document that finds a scan running logs that it is waiting, then
runs when the scan ends. The mutex is **in-process only**: it orders the
daemon's own scan thread against patch documents that daemon receives. It does
not exclude a separate `haiku-mgmt-agent patch ...` / `self-scan` CLI process
or the official agent. That is acceptable because the scan path only reads
package state.

**The file only matters with the official amazon-ssm-agent alongside.** Nothing
in haiku-mgmt-agent uploads it. When haiku-mgmt-agent is itself the registered
agent (normal daemon mode, no official agent), the file is written but nobody
ships it; disable the scan there with `--patch-scan-interval off` if that work
is unwanted.

On-box one-shot: `haiku-mgmt-agent self-scan [--application-file PATH]` (no
AWS call). The official agent picks the file up on its next PVRE association
run (hourly).

## What is built

- `src/pkginv.{h,cpp}`: `pkginv::Source` interface; `HaikuSource` runs
  `pkgman search --installed-only --all --details` (TextTable with
  Repository/Name/Version/Arch, `src/bin/pkgman/command_search.cpp:345`) and falls
  back to `.hpkg` file names in `/boot/system/packages` and
  `/boot/home/config/packages`. Pure parsers are host-tested.
- `src/selfscan.{h,cpp}`: `--patch-scan-interval` parsing (`daily` default,
  `hourly`, `off`, seconds or `Nm`/`Nh`/`Nd`, minimum 300 s); `run_cycle`
  try-locks `patch::state_mutex()` and skips (retrying in 5 min) while a pushed
  `AWS-RunPatchBaseline` holds it, and holds it through the file write; one
  structured `key=value` log line per cycle (execution id `self-scan-<unix_ts>`,
  result, source, packages, bytes, next run, detail).
- `patch::state_mutex()`: `run_baseline` now holds it for the whole operation.
- `src/main.cpp`: a self-scan thread beside `health_ping`; the startup scan waits
  for the first successful `UpdateInstanceInformation`.

## Running beside the official amazon-ssm-agent

On the monitor box the official agent is the registered SSM agent. Running the
haiku-mgmt-agent daemon normally there would double-register the node
(`UpdateInstanceInformation` from two agents) and compete for MDS messages. So
the flag `--scan-only` runs **only** the self-scan loop: no
`UpdateInstanceInformation`, no MDS polling, no MGS control channel, and no
AWS API call at all with path A (the official agent ships the file). In that
mode the startup scan runs immediately instead of waiting for a health ping.
It also skips the IMDS identity retry loop and the clock correction (the
clock is the official agent's business there): it makes one quick IMDS read
for the instance id in its log line and carries on if IMDS is unreachable.

### Service file (survives reboots)

`packaging/launch/haiku-mgmt-agent-scan-only` is a launch_daemon `service`
(signature `x-vnd.haiku-mgmt-agent-scan-only`) that runs
`/boot/system/non-packaged/bin/haiku-mgmt-agent --scan-only` on every boot and
restarts it if it dies. Do not install it together with the full
`haiku-mgmt-agent` job on one host.

Install:

```sh
mkdir -p /boot/system/non-packaged/bin
cp haiku-mgmt-agent /boot/system/non-packaged/bin/ && chmod +x /boot/system/non-packaged/bin/haiku-mgmt-agent
cp packaging/launch/haiku-mgmt-agent-scan-only /boot/system/settings/launch/haiku-mgmt-agent-scan-only
sync
launch_roster start x-vnd.haiku-mgmt-agent-scan-only   # or reboot
```

Remove:

```sh
launch_roster stop x-vnd.haiku-mgmt-agent-scan-only
rm /boot/system/settings/launch/haiku-mgmt-agent-scan-only
rm -f /var/lib/haiku/inventory/application.json   # optional: stop reporting packages
sync
```

## IAM

None new. With path A the official agent uploads with its existing
`AmazonSSMManagedInstanceCore` permissions (`ssm:PutInventory`).
