# POD Automator

Cisco lab POD provisioning automation: SD-WAN router onboarding, switch fabric
(SDA/EVPN), ISE/SCC/Duo integrations, and a Flask dashboard that orchestrates it
all across multiple PODs via per-POD Docker VPN namespaces.

## Commands

```bash
# Dashboard (http://localhost:5050)
cd ~/sw_projects/pod_automator && uv run python3 dashboard.py

# Single-POD onboard pipeline
uv run python3 onboard.py
uv run python3 onboard_router.py [SERIAL]        # --stop-after-copy to pause before controller-mode

# Multi-POD Docker (per-POD VPN namespaces)
docker compose -f docker-compose.yml build       # once
uv run python3 docker/generate.py --db --up      # launch all PODs from DB
uv run python3 docker/generate.py --db --status
uv run python3 docker/generate.py --db --down

# SCC session refresh (needed if sessions >12h old)
uv run python3 refresh_scc_sessions.py data/pod_state.db
```

## Credentials

Lab credentials live in `.env` (gitignored) — see `.env.example`. Do **not** hardcode
new credentials in `.py` files. A shared lab password is currently hardcoded across
several modules (`dashboard.py`, `duo_automation.py`, `pod_automator.py`,
`reset_switches.py`, `evpn_fabric.py`, `generate_lab_cards.py`, and the `base_configs/`
templates); when you touch one of those call sites, read it from `os.environ` rather
than copying the literal forward.

Never write a credential into this file, a commit message, or a log line.

## Architecture

- `dashboard.py` — Flask app, 106 routes, plus a ~5,000-line embedded HTML/CSS/JS
  template string (`DASHBOARD_HTML`, from line ~6872). All UI lives there.
- `proctor_board.py` — 🎫 Tickets view: proxies the shared Proctor Board on the One Lab proctor console
  (`/board`, `/api/board*` → seats.usc-engineering.com `/proctor/board`). No local data; needs this
  proctor's console key as `PROCTOR_BOARD_KEY` in `.env`. Start Patch clears it (owner key only).
- `onboard.py` — 21-step pipeline driver; `SOFT_FAIL_STEPS` marks non-blocking steps
- `onboard_router.py` — SD-WAN router phases (steps 2–13) + switch/router upgrade logic
- `ise_integrations.py` — 5 ISE steps (pxGrid, SCC, deactivate/reactivate, cdFMC, SGT verify)
- `duo_automation.py` — Duo card steps, authproxy push via WinRM, SCIM
- `duo_scc.py` — 🔐 DUO-SCC tab: the persistent Duo enabled inside a PseudoCo SCC org (One Lab), bound per
  session to one POD's AD. Keys only in `~/.one_lab_automator/duo/<org>.json` (600), never `org_credentials`;
  the automator opens Duo through Cloud Control → Security → SCC → Launch Duo Admin Panel (form minted by
  `automator_sso.py`). Plan + results: `one_lab_proctor/PLAN_DUO_SCC.md`; all cards via the automator (steps 1, 2, 3a, 3b done; first live e2e on POD-1/517 2026-12-21; Cloud Fabric blocked):
  `one_lab_proctor/PLAN_AUTOMATOR_ALL_CARDS.md`
- `duo_scc_base.py` — DUO-SCC base setup, once per org (`uv run --with playwright python3 duo_scc_base.py 540 [541 …]`):
  automator → SCC → Launch Duo Admin Panel → creates the Admin API app → writes `duo/<org>.json` (600; org, admin_api,
  admin_host, app_url, created, enterprise_id; never bound_*). Refuses an existing file, a page that is not PseudoCo-<org>,
  ≠1 enterprise id, a Duo host another org file has, or an existing Admin API app.
- `automator_sso.py` — automator sign-in (IdP-initiated SAML) for orgs under our IdP (all 55: 500–551, 5001–5003). Generic code
  only: the key, cert, `envs.json` and `automator.json` (email, IdP entity, Webex org) live in
  `~/.one_lab_automator/` (700/600). This repo is **public**: never put those identifiers or keys in it.
- `automator_mode.py` — the per-POD gate for every card: `for_pod(pod_id, db)` → `Mode` (org, env, enterprise_id,
  has_duo) when `pods.scc_org` is a PseudoCo org in `envs.json` and the key is on this Mac, else None = iDAC as before.
  Never requires the Duo file (only Duo steps do). POD-45 never. Host only: in a container it answers None without
  opening the DB.
- `dashboard._host_scc_open` (the host SCC opener behind the ISE SCC/cdFMC/SGT steps and the SCC reset) tries
  `_host_scc_open_automator` first for automator-mode PODs and falls back to iDAC on any failure (2026-12-21, user OK).
  The manual ISE Teardown does its SCC delete on the host for those PODs (`_host_scc_delete_ise`, session handed to
  async Playwright as storage_state; container gets ISE_TEARDOWN_SCC_ON_HOST=1). Cloud Fabric stays on iDAC: the
  automator has no Meraki entry in Cloud Control (its Cloud Control email differs from its Meraki admin email).
- `automator_sessions.py` — ends the automator's own Cloud Control sessions older than 60 min (at most every 30 min, from
  `duo_scc.enter_scc`), and older than 15 min when Cisco answers `tokenlimit_reached` (650 open sessions per user:
  Cloud Control just shows /login again). SCC survives its CC session ending. Test scripts that sign in many times
  must go through `enter_scc` or clean up: 220 test sign-ins helped lock the automator out on 2026-12-31.
- `duo_scc._open_security` retries a dead Security click once; screenshot `$TMPDIR/duo_scc_<org>_nosecurity.png`.
- `automator_bundle.py` — option B: `export` on the owner's Mac (passphrase typed in the terminal) → encrypted
  `.olab`; proctors import it in the home page **Automator Keys** panel under Org Credentials (localhost only, `/api/automator/import`) or with `import`. The DUO-SCC card only links there.
- `sda_fabric.py` / `evpn_fabric.py` — fabric deploy pipelines
- `cloud_fabric.py` — Cloud Fabric tab (Meraki-managed EVPN): public Meraki API for prep/underlay;
  Dashboard session (iDAC Meraki tile) for Organization → Fabric and ISE admin-UI API for the
  TrustSec↔Meraki sync — neither has a public API. Request shapes: `docs/cloud_fabric_api_capture.md`
- `switch_repair.py` (host) + `switch_console.py` (container) + `switch_rules.py` — automatic switch repair, see below
- `reset_switches.py` — raw `telnetlib` base-config push (Netmiko fails on blank C9300)
- `generate_lab_cards.py` — reportlab PDF lab detail cards
- `data/pod_state.db` — SQLite: `pods`, `pipeline_steps`, `pipeline_logs`, `upgrade_config`,
  `org_credentials`
- Org Credentials card + Org file (CSV) = `ORG_CARD_FIELDS` in `dashboard.py` (8 fields; JS `ORG_FIELDS` must match, tested).
  Blank never overwrites, one bad row imports nothing. Other `org_credentials` columns are run-built or inventory: do not
  add them to the card or the Org file.

Pipeline order: onboard (quickConnect) → license → associate → set variables → deploy →
generate bootstrap → TFTP copy → controller-mode enable → verify tunnels → switch checks.

## LOCKED — do not modify without explicit user approval

Ask before touching any of these. They are hard-won working code, each tagged in git.

| File / function | Tag |
|---|---|
| `sda_fabric.py` (whole file) | `sda-evpn-working` @ `cdd5754` |
| `evpn_fabric.py` (whole file) | `evpn-aaa-clean` @ `47f0e18` |
| `dashboard.py` → `_scc_auto_reset_manual()` (13 reset items) | `scc-reset-locked` @ `d5a9ef1` |
| `ise_integrations.py` → all 5 ISE step functions + `dashboard.py` host-side halves | `ise-all-steps-working` @ `2a89ba7` |
| `onboard_router.py` → `phase_reset/quick_connect/associate/assign_license/set_variables/deploy/generate_bootstrap/copy_bootstrap/controller_mode/redeploy_config_group`, verify_router, verify_online | various |
| `onboard_router.py` → `phase_catc_discover()` Step 7 provision loop | `62db180` |
| `onboard.py` → `SDWAN_STEPS` list and SD-WAN skip-guard logic | — |

If a fix requires touching one, STOP and ask first.

## Hard-won gotchas

### pod_state.db — host-writes-only
Only the dashboard process opens `data/pod_state.db`. Code running in a container
(pipeline, ISE card, fabric cards) calls `hostdb.call("<op>", ...)`, which POSTs to
`/api/hostdb/<op>`; the dashboard runs the named op from `db_ops.OPS` on its own
connection. WAL across the Docker Desktop bind mount otherwise wedges the dashboard
("disk I/O error" on every request while a CLI `integrity_check` says `ok`).
- A new access pattern = a new op in `db_ops.py` (parameterised; no SQL over HTTP),
  plus a test in `tests/test_hostdb.py`.
- Importing `hostdb` inside a container arms a tripwire: `sqlite3.connect` refuses
  `pod_state.db`. A failure naming `hostdb.call` means a direct open slipped in.
- `hostdb.call` on the host runs the op directly, so the same call works in both
  contexts. Container modules must not import `sqlite3` at all (pinned by a test).

### Licensing
- Correct API: `POST /dataservice/v1/licensing/assign-licenses` with `C8K_MEDIUM_WAN_A`
  (WAN Advantage). The old `msla/assignLicenses` + `C8K_SMALL_WAN_A` returns HTTP 200
  but never enables SD-WAN controller mode.
- Onboard (quickConnect) must run **before** license — the device needs a system-ip to
  appear in licensing.

### Config register 0x2142 — silent bootstrap killer
Router boots into controller mode with no config even though `ciscosdwan.cfg` is correct.
`0x2142` = ignore NVRAM on boot. The tell is this warning in `controller_mode_enable` output:
`WARNING: Boot variable either does not exist or buffer is too small`. Check `show bootvar`
immediately; fix with `config-register 0x2102` → `write mem` → `reload`.

### File transfer
TFTP via the jump host is the only reliable path to router bootflash. SCP fails —
macOS OpenSSH ≥9.0 defaults to SFTP, which IOS XE's SCP server doesn't speak. File must
be named `ciscosdwan.cfg` in `bootflash:` root.

### Switch repair (`switch_rules.py`, `switch_console.py`, `switch_repair.py`)

A failed switch check soft-fails; `onboard.py` files ONE request after `route_verification` and carries on. The host
coordinator (thread in `dashboard.py`, one job per POD) re-checks, then resets: leaves first, Border Spine only if it still
fails. Design and evidence: `docs/plans/PLAN_SWITCH_CONSOLE_REMEDIATION.md`.

- **One console session at a time over ALL PODs** (`FifoLock`). The gateway has put one POD's session on another POD's
  switch. Nothing is typed into config until the serial matches `switch_serials` (by dCloud device ID), or, with no record,
  the switch sees this POD's own switches by MAC. Hostnames are the same in every POD and prove nothing.
- **Pre-check tags.** `auto_precheck.py` runs the lab pre-check when a POD's VPN turns healthy and repeats it every 2 min
  (25 min at most) while anything is down. Dead switches are stored with "down since" in `preflight_results.switches_down`.
  At the start of a run `db_ops.switch_repair_from_precheck` files repairs for leaves down 5 min or more, beside the router
  steps. Not for a Border Spine (its reset would make `route_verification` reload the HQ router), READY PODs, POD-45 or
  when no switch answers. Use `_precheck()` to run the gate; it also stores the result.
- **Never type a lowercase `x` on the dCloud console.** The gateway closes the session at the second line that has one
  (any word). Use `EXEC`, wildcards, `end`. Looks like a random drop; it is not.
- First boot on 17.12 insists on an enable secret: `leave_setup` types `SETUP_SECRET`, then `0` (leave without saving).
  Never send a bare Enter at "Enter your selection [2]:", it saves.
- The console erase runs only when `ssh_blocked` proves it is needed. A port that just came up is not a blocked login.
- Never repaired automatically: POD-45 (`PROTECTED_PODS`, enforced in the DB op and the coordinator), PODs already READY
  when the run started (`offered`, button only), version-only failures, every switch unreachable (= outage).
- READY is decided only in `db_ops._repair_settle`, called by both the pipeline end and the repair end. Do not write
  `status='ready'` in onboard.py again.
- Never kill a `switch-reset-*` container: it may have erased the startup-config already. Delete POD and Full Reset refuse.
- The full config compare is report-only: `switch_rules.ENFORCE_FULL_COMPARE`. Turn it on after a clean multi-POD event.
  Base config changed? Re-capture `switch_clean_configs/<role>.txt` from a freshly reset switch.
- `run_switch_checks` parts map to `SWITCH_CHECKS` labels by position: add new checks at the end of both.

### Switch base-config reset (`reset_switches.py`)
- Management mask must be `/18` (255.255.192.0), not `/24` — `/24` isolates switches
  from the VPN tunnel.
- `no boot manual` must be the first boot line. C9300 NVRAM can hold `boot manual` in
  encrypted `private-config` (invisible in `show startup-config`), dropping it to ROMMON
  on every reload.
- Use `flash:packages.conf`, not `bootflash:` — C9300 install-mode only knows `flash:`.
- No `Exit` (capital E) in base configs — `no vlan ...` drops into VLAN database mode and
  `Exit` leaves config mode entirely, so `write memory` silently fails.
- No inline `crypto key generate rsa` — done in `_post_reload()` over SSH after reboot.
- `write memory` must poll for `[OK]`, not `#` — DNS errors appear mid-output and cause
  `read_until(b"#")` to return early, leaving NVRAM unsaved.
- Inject `no ip domain lookup` first to keep DNS noise out of the telnet stream.

### ISE / SCC
- One SCC login covers all PODs and all 4 SCC-dependent operations. Log in as the **POD
  org account**, not the lab manager.
- ISE step 3 (SCC deactivate + reactivate) must **always** run — SCC never reaches Active
  after step 2 without the cycle. No idempotency guard. cdFMC (step 4) does not need this.
- ISE step 4 idempotency: if Deactivate is visible, deactivate first, then New instance +
  Activate — otherwise ISE reissues an OTP tied to the old cdFMC instance name.
- Always use "New instance", never "Existing instances".
- React synthetic events ignore JS `.click()` on SCC pages. Use a JS coordinate lookup then
  `page.mouse.click()` for three-dot menus, Edit, toggles, and Save.
- Okta ignores Playwright `fill()` — use `press_sequentially()`.
- **SCC login goes through Cisco Cloud Control** (since 2026-10-26). The iDAC card's
  Security Cloud Control "Login" reaches `/dashboard`, then the SPA redirects to a Webex
  idbroker "Enter your password" page — sometimes in 5s, sometimes minutes later mid-step.
  The card's "Cisco Cloud Control" Login → **Security** nav → `security.cisco.com/?cl_token=…`
  holds. `IDAC_SCC_SECTIONS` lists Cloud Control first; `_scc_open_session` verifies the
  session still holds after 10s and retries the Security click once (it can land on
  `chrome-error://`).
- **One ISE integration per SCC org**, and orgs are reused across lab events. A leftover
  row from another POD (any state) blocks ours — the Integration Hub tile reads "Connected"
  with no Connect. The SCC step deletes any ISE row that isn't this POD's own
  (`ISE-POD-<pod_id>-<n>`, matched by `_scc_has_own_ise_row`) before creating ours. Never
  test for ISE with a bare `"ise" in page_text` — "Enterprise" contains it.
- `/api/ise/logs/<pod>` returns the first 400 lines unless you pass `since=`; busy PODs
  look frozen to a poller that doesn't page.
- `kill -USR1 <dashboard pid>` dumps every thread's stack to `dashboard.log` (py-spy needs
  root on macOS).
- **ISE 3.5 bottom warning bar** (2026-12-21: "Avoid installing or upgrading to ISE 3.5 Patch 5 … CSCwy54864")
  covers the lower half of the Integration Catalog's Activate button; a centre click lands on the bar, ISE never
  fetches an OTP and steps 2/4 fail "Could not read OTP token". `_ise_dismiss_banners` (called from
  `_ise_dismiss_modal` and before each Activate) closes or hides small fixed bars at the bottom edge.
- **SGT verify (ISE step 6)** checks Secure Access every 5 min for up to **50 min**
  (`SGT_VERIFY_WINDOW_S`; container waits 75 min, `SGT_IPC_DEADLINE_S`). 20 min was too
  short: on 2026-12-07 eight PODs had their tags only ~35 min in; 40 was ~3 min short on 2026-12-21. **Pass = `Production`,
  `Main` and `IoT` all present** (`SGT_MUST_HAVE`, exact label — `Production_Servers` is
  another tag); the total count no longer matters. It reads the FULL list by replaying
  the page's own API call (`management.api.umbrella.com/.../security_group_tag`, paged) —
  the table shows only 10 rows. A must-have present **more than once** (leftover from an
  earlier session's ISE) passes with `WARN: duplicate SGTs … report this` → degraded.
  Other duplicates are listed for information only. `Re-verify SGTs`
  (`/api/ise/sgt-recheck/<pod>`) checks once, immediately, and rewrites the step's status.

### Duo admin UI
- The application page is ~5,400px tall and its **Save is a submit at y≈5353**. Neither
  a coordinate click nor Playwright's locator click reaches it — `scroll_into_view_if_needed`
  times out on the sticky layout — and **both fail silently with no POST at all**. Submit
  the form instead: `form.requestSubmit()` on `modify-integration-form` (SAML/app settings)
  or `outbound-scim-configuration` (SCIM/provisioning).
- `entity_id` / `acs_url` are **hidden** fields. Writing to them is discarded on save; they
  are populated only by uploading Secure Access's SP XML through `input[name=xml_file]`.
  While they read "None", Duo silently refuses to persist "Enable for all users".
- The IdP metadata URL is **not derivable**. `api-{hash}` does not map to `sso-{hash}.sso` —
  the SSO host has a different hash and an extra segment (`admin-demodemo…` vs
  `sso-3d52ddf2.demo.sso…`). Use the "Download XML" control.
- Attribute mapping: the editable control is the **cds combobox on the table row**,
  identified via hidden `attributeMapping.0.internalName`. Do not open "Edit mappings" —
  that is the checklist of *which* attributes to send, and its modal covers the row.
  Mapped correctly, `internalName` flips `uname` -> `email`.
- Group multi-select: clicking the picker with **no text** lists exactly the groups not yet
  selected. Do not type to filter — clearing the input drops the chips already chosen, which
  is why only the last group ever survived Save. Re-open the dropdown each round.

### Duo SSO (getting a user actually logged in)
Four things beyond the SAML metadata exchange, all of which fail silently or with
misleading messages:
- The **AD external authentication source must be Enabled** *and* carry its server
  configuration (host/port/base DN). Blank config → "The authentication source is not
  configured"; disabled → the login is refused before any auth event is logged.
- **The base domain `corp.pseudoco.com` must be a Permitted Domain.** Users carry per-pod
  subdomains (`kit@sjc14.corp.pseudoco.com`), but Duo matches a subdomain against the
  permitted base domain, so the base alone is enough — the guide asks for exactly that and
  `sso_test` passes with it on every POD (verified 2026-10-11, 13 PODs).
- The **Routing Rules default rule** must point at Active Directory. It defaults to Duo,
  which cannot authenticate AD-synced users.
- The **Auth Proxy must be enrolled with Duo SSO**, or the login reaches the password
  prompt and returns "Invalid credentials". The tell is `40112` / "Rotate call failed" in
  `authproxy.log`. Enrol with **`authproxy_update_sso_enrollment_code.exe`** — *not*
  `authproxyctl.exe` — and get the code from the UI ("Add Authentication Proxy" →
  "Generate command"); it only renders on a freshly created proxy page, is single-use, and
  the base64 blob wraps across lines and contains characters PowerShell treats specially,
  so rejoin it and pass it as a quoted argument.
- `/admin/v1/integrations` returns 403 for the lab's Admin API key; the guide never uses
  the API for any of this.
- MFA is on by default and blocks the lab. The guide sets **Global Policy** → New user
  policy = "Allow access without MFA" (`sections.new_user.new_user_behavior=no-mfa`) and
  Authentication policy = "Skip MFA"
  (`sections.authentication_policy.user_auth_behavior=bypass`). Do **not** edit the
  separate Default Self-Service Portal Policy. The editor's first-run overlay blocks its
  section nav until dismissed, those sections live in a `<nav>`, and saving navigates back
  to the table — so capture the editor URL before saving or verification reads the wrong page.
- Secure Access's SSO rows are **collapsed accordions**; the label is inert, the chevron
  opens them, and only then do "Edit" and "Test Configuration" exist.

### Duo card: unreadable session log stops the card (since 2026-11-30)
`duo_refresh_session_scope` reads the iDAC URL from the jump host to prove the stored
Duo credentials belong to THIS session. It retries twice (10s, 20s). If the read still
fails **and** the org holds stored Duo state, it returns `"unreadable"`; `duo_run_card` and
`duo_saml_full_setup` then stop before any step and mark `bootstrap` red. It never clears
on a failed read (clearing an activated admin locks it out). Why: on POD-3, one timed-out
read made the card keep an old Duo org's credentials, and the whole run configured that
org. The fix is WinRM on the jump host, then re-run from step 0.

### Secure Access Configuration management (broke all PODs 2026-11-30)
- Cloud Control's frame shows a **"Navigation could not be updated." toast** at the top
  right, directly over the **Configuration management** button. A coordinate click hits
  the toast and nothing happens. `_scc_click` now checks `elementFromPoint` and dismisses
  toasts (`_scc_dismiss_toasts`) before clicking; a covered target returns False.
- The Users page's help text reads "go to **Configuration management > Integrate
  directories**", so a body-text search for either phrase passes on the WRONG page. Use
  `_sa_open_config_management()`: page marker `_SA_CFG_MARKER` ("Select how you want to
  connect users") plus an exact-text control check (`_scc_has_control`).
- The symptom was `saml_scim_config: provisioning wizard did not open`, followed by
  knock-on failures: `sso_saml` "duo_saml_app_ikey not set" or "no Duo-NNNNN directory",
  and `sso_test` "SSO row 'DuoSSO' not listed".

### DUO-SCC vs the Duo card
Never both on one POD: each points AD1's Auth Proxy at its own Duo. Every legacy function that rewrites AD1 for a
POD (`duo_run_card`, `duo_saml_full_setup`, `duo_push_authproxy_config`, both enroll functions, legacy-mode
`duo_setup_external_directory`) refuses a POD whose org json has `bound_pod` = that POD (`_duo_scc_owner`); the DUO-SCC run refuses a POD with
the duo card selected or running. `duo_setup_external_directory` and `duo_sync_now` take `admin_page=` +
`org_creds=` for DUO-SCC (no passkey login, no org_credentials read). A direct goto to security.cisco.com lands
on Security Cloud Sign On; enter SCC through the CC top bar, and wait for `https://security.cisco.com/`, not
`sign-on.security.cisco.com`.
- **Org mode.** The SSO steps (`sa_scim`, `sso_saml`, `sso_authsource`, `mfa_policy`, `sso_test`) call the duo card's own
  functions inside `duo_automation.org_mode(duo_scc.OrgCtx(...))`. Per thread and per POD it swaps three things:
  the `org_credentials` row they read (`_oc_for`) becomes the org json, `duo_passkey_login` / `_scc_open_session`
  become the automator's sign-in, and their writes (`_oc_save`) go to the org json. A new reused function needs
  `oc = _oc_for(pod_id, oc)` after its read and `_oc_save(...)` for each write, or it will use the stale DB row.
  Close the card's own browser first: two sync Playwrights on one thread fail.
- Run modes `+ DUO-SCC` and `+ DUO-SCC + ISE` (`run_addons` `duoscc`); `_clean_addons` refuses duo + duoscc.
  `_one_lab_duo_conflict` refuses `+ Duo` (409) on a POD whose org is a One Lab org with DUO-SCC keys
  (`automator_mode.for_pod(...).has_duo`); the dropdown alerts the server's reason instead of silently reverting.
- The DUO column dot and the DUO CONFIGURED tile use DUO-SCC's steps (`_duoscc_summary`) when the POD asked for
  `duoscc` or the duo card never ran there; `release_prev` clears the released POD's DUO-SCC rows.
- `proxy_cleanup` (last, soft): every bind enrolls a new Auth Proxy record; after a verified bind it disconnects the
  "Not connected to Duo" ones, and only if at least one record is connected (`dead_proxy_ids`). Duo's Disconnect
  and its "Disconnect proxy" confirm ignore role locators: coordinate clicks.
- **Split binding (option B).** Every Mac with the bundle has its own copy of `duo/<org>.json` (`bound_pod`).
  `release_prev` refuses when this Mac records no binding but Duo shows a connected Auth Proxy
  (`foreign_binding`); `verify` requires exactly one connected record (re-reads ~3 min for a just-stopped proxy).

### `ui_wait.wait_for` returns on the first truthy probe
A probe that returns `'disabled'` ends the wait at once. Wait for the ready value only and classify after the
wait (fixed in `duo_sync_now`, 2026-12-15: it reported "stayed disabled for 90s" after one read).

### Duo DOM: never use `input[type=text]`
Duo renders inputs with **no `type` attribute**, so the CSS attribute selector
`input[type=text]` matches **zero** elements while the DOM property `.type` still
reads `"text"`. On the directory-sync page all four text inputs are `attr=null`.
Filter on the property instead:
`Array.from(document.querySelectorAll('input')).filter(x => x.type === 'text')`.
This silently broke the AD group picker — it logged "group picker input never
rendered" and "visible text inputs = []" on a page that plainly had four, which
left the sync with no groups, Complete Setup disabled, no users, and every
downstream card step failing.

### Secure Access SSO wizard
- **SAML is selected by default**; clicking the tile toggles it OFF and leaves Next
  permanently disabled.
- `authName` is the input's **id/placeholder**, not its `name` attribute.
- cds comboboxes render options as **plain visible leaves** — not `li`, not `[role=option]`.
  Match on text among leaf nodes.
- A directory can back only **one** SSO configuration. Once used it vanishes from the User
  Directory dropdown ("No matches found") rather than erroring, so re-running the wizard on
  a configured org fails at step 1. Check the SSO card first.
- Abandoning the wizard before Done creates nothing, so a metadata-download pass is safe.

### Embedding JS in Python strings
- Nested backtick template literals that interpolate variables are fine.
- Do **not** use `\'` inside triple-quoted Python to build `onclick="..."` attributes —
  escaped quotes collapse and break the JS string.
- Pattern: build HTML with `+` concatenation, attach handlers after render via
  `setTimeout(() => { el.onclick = fn; }, 0)`.
- In Python→JS triple-quoted strings, use `\\n` not `\n` for JS literal newlines.

### Dashboard JS
- Parse ISO timestamps with a strict regex (`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z`).
  A loose `[\d\-T:Z]+` captures a trailing `:` → `NaN` → elapsed always reads `0s`.
- Long-running pollers need generous limits: base-config reset takes ~390s, so a
  40-poll/120s cap freezes the card mid-run.
- Re-start the poller on page load if a RUNNING state is detected.

### Switch recheck
`api_switches_recheck` must not call `_ensure_pipeline_container()` — launching the
pipeline container re-runs `cdfmc_check` and `ad_verify` even when already completed.
Use `docker run --rm --network container:vpn-{pod_id}` directly.

### AD1 clock (`ad_time_sync`, runs just before `ad_verify`)
dCloud ships AD1 with **no NTP source** (`w32tm /query /source` → "Local CMOS Clock" on
every POD, 2026-10-26). It free-runs, and on POD-5/POD-9 came up 5½+ minutes fast —
past Kerberos' 300s, so ISE's AD join failed and TEAP was rejected (24708). The step
points w32time at the dCloud gateway NTP `198.18.128.1` and verifies source **and**
skew. The resync steps the clock, which drops WinRM mid-command (HTTP 400 /
`WinRMTransportError`) — that is expected; it reconnects and re-applies, because on
POD-9 the source did not persist on the first pass. Proven live on POD-11 with an
injected +361s skew.

### AD verification
Use `get_info=NONE` + UPN bind (`administrator@corp.pseudoco.com`). `get_info=ALL` hangs;
NTLM needs MD4, which is disabled in Python 3.14-slim.

## Conventions

- Package manager: `uv`. Run scripts as `uv run python3 <script>`.
- Dashboard table column order: POD → Assigned → Session → Status → VPN → Serial →
  SD-WAN → DUO → ISE → SCC Org → Pipeline → Actions → Notes.
  The DUO and ISE dots: green = every step completed, red = failed,
  orange = degraded only (ISE; `stepIsDegraded` in JS mirrors `_GREEN_BUT_WRONG`),
  amber = part-way, grey = never run. Grey matters — both cards sit
  outside the core pipeline, so "not run yet" is the normal state for most PODs
  and must not look like a failure. A step marked `skipped` counts as done only
  when it skipped itself deliberately; `ise_run_card` records a stepped-over
  failure as `skipped` with a `[soft-fail]` prefix, and those count as degraded.
- Tests live in `tests/`; run them with
  `uv run --with pytest python3 -m pytest tests/ -q`. The suite is small and new —
  when you fix a bug in a pure function (version parsing, timestamp handling,
  config generation, result classification), add a test next to it rather than
  deferring it again.
- Broad `except Exception` is heavily used (~780 occurrences). Don't add more; when you
  touch one, narrow it and log the exception rather than swallowing it.
