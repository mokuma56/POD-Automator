# Plan: repair failed switches without holding up other PODs

Status 2027-01-01: BUILT, image rebuilt, dashboard running it. Committed on branch switch-repair. Live repairs on POD-2 passed 2027-01-01 (results at the end).
Tested: 567 automated tests; real Docker layer (check, routes, connectivity, a console turn without GO) on PODs 1-3; new check clean on all 9 switches of PODs 1-3; console identity on all 9 by MAC alone, serials
match SSH, so C9300-1/-2/-3 = Leaf 1/Leaf 2/Border Spine on all three PODs.
Changed while building: repairs start after route_verification (a reloading leaf could make that step reload the HQ router);
all three switches unreachable = outage, nothing touched unless Repair now; a failed repair keeps the POD from READY until
Re-check passes. A setup dialog is answered "no". Untested live: ROMMON, setup dialog, console wipe, two dead switches.
Decided by the owner: any switch that fails its pipeline checks is reset to base config, then the switch checks re-run.

## Evidence
- POD-2 Leaf 1 had no startup-config and a temporary address (198.18.128.30) that a lab VM also uses. Console bootstrap
  (not saved), then the unmodified `reset_switches.reset_switch("leaf1")` (323 s). All switch checks and connectivity pass.
- Border Spine had failed only because Leaf 1 was missing (1 of 2 OSPF neighbors).
- **The console gateway can cross PODs.** With PODs 1-3 opening consoles at the same moment, POD-3's session (its own
  ID 4625) landed on FCW2124L0GY = POD-2 Leaf 1. POD-3's real Leaf 1 is FCW2208G0RX. PODs 1 and 2 got timeouts.
  Hostnames are the same in every POD, so a hostname check does not catch this. Only `show` commands were sent.
- Not known: whether sessions opened one after another can safely overlap. The design assumes they cannot.
- session.xml over WinRM stalls for 20-40 s or more at times; 10 quick tries failed on two PODs at once.
- POD-2 finished its whole pipeline, DUO-SCC and ISE with Leaf 1 dead, and found 13/13 routes: a dead leaf blocks nothing else.

## Design
1. **Repair runs beside the pipeline, not in it.** A failed check still soft-fails and the pipeline carries on. The
   dashboard starts one repair job per POD in its own container (as Recheck does). Other PODs never wait.
2. **Only console work is queued.** One lock in the dashboard covers ALL PODs: about 30-60 s per switch (limit 170 s, plus 75 s for an erase), and only for
   switches SSH cannot reach. The ~5.5 min reset runs over SSH, in parallel across PODs and across both leaves.
   Read session.xml BEFORE taking the lock, so a slow jump host never holds the queue. Hard limit 170 s per turn (an erase gets 75 s more);
   on a timeout or drop, release the lock and go to the back (max 3 turns).
3. **Order inside a POD:** leaves (in parallel) -> re-check Border Spine -> reset it only if it still fails.
4. **Spine reset waits until the POD's main pipeline is finished.** route_verification reloads the HQ router when site 105
   routes are missing, and a spine reset can remove them.
5. **Re-run** the three switch checks, then connectivity, then route_verification (also only after the main pipeline).
6. **One repair per switch per run.** Still failing = stays failed, with the log, for the proctor.
7. **POD status:** show "Repairing Leaf 1" and hold POD READY until the switch checks pass. Duo and ISE continue.

## Identity: required before every write and after every reconnect
Another proctor's Mac can use the same gateway, so our lock alone is not enough.
- Serial must match the one recorded for that device ID (recorded over SSH whenever the switch is healthy).
- No record yet: the MAC seen on the dead switch's uplink must be this POD's own neighbor port, read over SSH. (To be tested.)
- Serial known to belong to another POD, or no proof either way: disconnect and write nothing.
- Send the password only at a `Password:` prompt.

## Leftover config on a switch (added 2027-01-01, owner request)
Any config that is not base config = failed check = `write erase` + reset. `reset_switch()` already does the erase, loads the
base config, deletes leftover flash files and reloads, so the work is in detection and in the unreachable case.

Detection today: `run_switch_checks` sees only extra VRFs, VLANs and AAA lines. It misses a wrong hostname, NVE, dot1x, BGP,
port config and extra routes. Three layers:
1. Existing `run_switch_checks`.
2. Add the `phase_baseconfig_verify` checks (hostname, Loopback0, NVE, fabric VRFs, dot1x). Both pass on all 9 switches of
   PODs 1-3 (run 2027-01-01), so clean switches are not flagged.
3. Full compare of `show running-config` with a saved clean copy (secrets masked). Measured on PODs 1-3: Border Spine and
   Leaf 2 identical line for line; Leaf 1 differs only in self-signed certificate, `ip domain name`, `boot system`, Vlan1
   shutdown and model lines -> ignore list. Report-only for the first multi-POD run, then it triggers resets too.
The result names what was found, e.g. "Leftover config: router bgp 65001, interface nve1".

| Leftover config and... | Action |
|---|---|
| SSH works | normal SSH reset, no console queue |
| SSH fails, console login works | console: set access (not saved), then SSH reset |
| Console login works, but the old config still blocks SSH | only after the gateway answers but SSH is still refused (or the port has link and reaches nothing for 60 s): console `write erase` + flash cleanup + reload; RELEASE the lock during the boot; back in the queue as an empty switch (+ about 6 min) |
| Console does not take the lab login | stop and report; needs password recovery by hand |
Tested live: all but the last row (the erase row in two halves, see the end). A switch left cloud-managed by the Cloud Fabric lab probably lands in the last row.

## What the proctor sees
Today: pass/fail per switch, and progress for a MANUAL base config reset only. New:
- POD card badge: "Repairing Leaf 1", "Repair queued", "Repair failed"; not POD READY while open.
- Switches tab, per switch: reason (unreachable / leftover config + the lines / failed check), current stage and running time.
  Stages: Queued for console (place in queue) -> Console access -> Erasing and loading base config -> Reloading ->
  Re-checking -> Repaired / Failed (reason).
- One list over all PODs: active repairs, who holds the console, who waits.
- Every stage in the POD log as `[switch-repair/leaf1] ...`; finished repairs stay listed (when, why, result) to spot a
  switch that keeps failing. State is in the DB, so a dashboard restart or page refresh does not lose it.
- Buttons: Repair now, Cancel (only while queued; never in the middle of an erase or reload).

## Exceptions
- Version is the only failure: report it, do not reset. The reset cannot change the image. (Recommended; owner to confirm.)
- ROMMON / no output: stop and report.
- POD-45: never. PODs already marked ready: button only.

## Expected time
| Case | Result |
|---|---|
| 1 or 2 bad leaves | 10-12 min from request to READY (measured) |
| Old config blocks SSH (two reboots) | about 17 min (estimate) |
| 1 dead leaf in each of 12 PODs | console queue 6-12 min, up to 35 if every turn runs to its limit; last POD about 25 min (estimate); pipelines not delayed |
| Switch reachable by SSH but failing checks | no queue, about 10-12 min with the final checks |

## Build
| File | Change |
|---|---|
| `switch_console.py` (new) | session.xml read, console login, identity, bootstrap |
| `onboard_router.py` | leftover-config checks in `run_switch_checks`, clean copies + ignore list |
| `dashboard.py` | repair job, console lock, badge, per-switch stages, all-POD list, history, buttons; after a dashboard restart, re-check interrupted repairs |
| `db_ops.py` + test | switch serial record, repair state |
| `onboard.py` | do not mark POD READY while a repair is open |
| `docker/Dockerfile` | copy the new module, rebuild the image |

Reset through `onboard_router.phase_baseconfig_reset` (also removes the switch from Catalyst Center; untested in this flow).
No LOCKED function changes. Tests: leftover config found / clean switch not flagged, lock order, wrong serial, drop and resume, spine-after-leaves; then one live run on a spare POD.

## Live tests on POD-2, 2027-01-01
| Test | Result |
|---|---|
| Pipeline with Leaf 1 management port and uplink shut, Leaf 2 with VLAN 999 + nve1 | One request filed. Leaves reset in parallel, spine passed on re-check without a reset, POD held, then READY. Request to READY: 12 min |
| Leaf 2 SSH blocked by an access list, Repair now | Erase passed (serial checked, reloading after one 40 s turn), but this job then FAILED at the first-boot setup dialog, not handled yet. Fixed; the next row is the second half. Erase to repaired has not run as ONE job on the final code |
| Leaf 2 blank, waiting at the first-boot setup dialog, Repair now | Left the dialog and restored SSH in one 55 s console turn, reset, all checks pass. 10 min in all |
| Pre-check tag: Leaf 1 cut off, VPN reconnected, run started after 5 min | The check started by itself and tagged Leaf 1 one minute after the VPN. Repair requested 5 s into the run; the run's own leaf and spine checks failed meanwhile, the spine was filed during the leaf repair and passed without a reset; HQ router not reloaded. Run to READY: 11 min. The router steps were skipped (already in SD-WAN), so a leaf repair beside real router onboarding has not been seen yet |

Found and fixed by these tests:
1. **The gateway closes the session the second time it is sent a line containing a lowercase `x`.** Not random drops.
   Proven with comment lines: once is fine, `X` is fine, order and word do not matter. So nothing typed on the console
   contains one (`EXEC`, `flash:ios*_config.t*`, no `exit-address-family`). A test enforces this.
2. **A slow port looked like a blocked login.** Leaf 1's port was still coming up and the turn went on to the erase.
   Now the erase needs proof (see the table above); no link, or the POD's VPN down, never erases.
3. **17.12 does not let go of the first-boot dialog with Ctrl-C.** It wants an enable secret. A derived temporary one is
   typed, then `[0]` leaves without saving. Enter at that menu would save it, so the screen is read before anything is typed.

Still not tested live: ROMMON, a console that refuses the lab login, a Border Spine repair, several PODs queueing at once.
