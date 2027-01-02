"""Host-side coordinator for switch repairs. Started by dashboard.py.

A pipeline whose switch check failed files a request (db_ops.switch_repair_request)
and carries on. This module picks it up, one thread per POD:

    check again -> leaves (in parallel) -> Border Spine, only if it still fails
                -> final checks -> close -> POD READY

Only console work is queued: ONE console session at a time over ALL PODs, first
come first served, because the dCloud gateway has crossed sessions between PODs.
The reset itself runs over SSH and is not queued.

State lives in the DB, so a dashboard restart resumes: containers that were left
running are waited for (never killed in the middle of an erase), then each open
repair starts again with a fresh check. All lab access is in switch_console.py /
onboard_router.py inside containers; `deps` holds everything external, so the
logic is tested without docker or a lab.
"""
import json
import os
import subprocess
import threading
import time
from collections import deque

from switch_rules import LEAVES, PROTECTED_PODS, REPAIRABLE, ROLES, classify

IMAGE = "pod-automator:latest"
MAX_TURNS = 3
READY_WAIT = 240          # session.xml can stall; this wait does not hold the queue
TURN_WAIT = 200           # after GO; the container limits itself to less than this
WIPE_WAIT = 120           # more, once an erase has begun: never cut that short
RESET_WAIT = 1200
BOOT_WAIT = 300           # after a console wipe
SETTLE_WAIT = 300         # OSPF needs ~3-4 min after a reload
CONSOLE_PREFIX, RESET_PREFIX = "switch-console-", "switch-reset-"

# reset_switches.py log text -> stage shown to the proctor
RESET_STAGES = (("Transferring base config", "Loading base config"),
                ("Erasing NVRAM", "Erasing old config"),
                ("Reload initiated", "Reloading"))


class Gone(Exception):
    """The repair is no longer open: cancelled, POD deleted or pipeline reset."""


class Failed(Exception):
    pass


class FifoLock:
    """A lock that serves waiters in order and tells them their place."""

    def __init__(self):
        self._cv = threading.Condition()
        self._q = deque()

    def acquire(self, label, on_place=None, still_wanted=lambda: True):
        """True when held. False if still_wanted() turned false while waiting."""
        me = (object(), label)
        with self._cv:
            self._q.append(me)
        try:
            return self._wait(me, on_place, still_wanted)
        except BaseException:                       # a failed DB write must not jam every POD
            self._drop(me)
            raise

    def _drop(self, me):
        with self._cv:
            if me in self._q:
                self._q.remove(me)
            self._cv.notify_all()

    def _wait(self, me, on_place, still_wanted):
        told = None
        while True:
            with self._cv:
                place = self._q.index(me)
            if place == 0:
                if still_wanted():
                    return True
                self._drop(me)
                return False
            if place != told and on_place:
                on_place(place)
                told = place
            if not still_wanted():
                self._drop(me)
                return False
            with self._cv:
                self._cv.wait(2)

    def release(self):
        with self._cv:
            self._q.popleft()
            self._cv.notify_all()

    def snapshot(self):
        with self._cv:
            return [label for _, label in self._q]


# ── everything external ───────────────────────────────────────────────────────

class Deps:
    """Docker, DB and clock. Tests replace this."""

    def __init__(self, db_path, log, pod_busy=lambda pod: "", addons_running=lambda pod: False,
                 on_done=lambda pod: None):
        self.db_path, self.log = str(db_path), log
        self.pod_busy, self.addons_running, self.on_done = pod_busy, addons_running, on_done

    def db(self, op, **kw):
        import hostdb
        return hostdb.call(op, db_path=self.db_path, **kw)

    sleep = staticmethod(time.sleep)
    now = staticmethod(time.time)

    @staticmethod
    def _cmd(pod, name, args, interactive=False):
        cmd = ["docker", "run", "--rm", "--name", name] + (["-i"] if interactive else []) + [
            "--network", f"container:vpn-{pod}", "-e", f"POD_ID={pod}",
            "-e", "CATC_USER", "-e", "CATC_PASS", "--entrypoint", "python3", IMAGE, "-u"]
        return cmd + args

    def vpn_up(self, pod) -> bool:
        r = subprocess.run(["docker", "inspect", f"vpn-{pod}", "--format", "{{.State.Status}}"],
                           capture_output=True, text=True, timeout=15)
        return r.returncode == 0 and r.stdout.strip() == "running"

    def containers(self, prefix) -> list:
        r = subprocess.run(["docker", "ps", "--format", "{{.Names}}", "--filter", f"name=^{prefix}"],
                           capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            raise OSError(f"docker ps failed: {r.stderr.strip()[:120]}")
        return r.stdout.split()

    def remove(self, name):
        try:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=30)
        except (OSError, subprocess.SubprocessError) as e:
            print(f"[switch-repair] could not remove {name}: {e}", flush=True)

    def console_json(self, pod, mode, timeout=150) -> dict | None:
        """Run a read-only switch_console.py mode and return its result event."""
        name = f"switch-read-{pod}-{mode}-{int(self.now() * 1000) % 10**9}"
        try:
            r = subprocess.run(self._cmd(pod, name, ["switch_console.py", mode]),
                               capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            self.remove(name)
            return None
        for line in reversed(r.stdout.splitlines()):
            if line.startswith("@@"):
                return json.loads(line[2:])
        self.log(pod, f"[switch-repair] {mode} gave no result: {(r.stderr or r.stdout).strip()[-200:]}")
        return None

    def function(self, pod, call, timeout=900) -> tuple:
        """(ok, text) from an onboard_router function, as the Recheck button runs it."""
        import ast
        name = f"switch-read-{pod}-fn-{int(self.now() * 1000) % 10**9}"
        try:
            r = subprocess.run(self._cmd(pod, name, ["-c", f"import onboard_router as o; print(repr(o.{call}))"]),
                               capture_output=True, text=True, timeout=timeout)
            return ast.literal_eval(r.stdout.strip().splitlines()[-1])
        except subprocess.TimeoutExpired:
            return False, f"no answer within {timeout}s"
        except (IndexError, ValueError, SyntaxError):
            return False, f"unexpected output: {(r.stderr or r.stdout).strip()[-200:]}"

    def turn(self, pod, role, allow_wipe):
        return ConsoleTurn(self, pod, role, allow_wipe)

    def reset(self, pod, role, on_line) -> tuple:
        """SSH reset to base config. Never killed: that could leave an erased switch."""
        name = f"{RESET_PREFIX}{pod}-{role}"
        code = (f"import onboard_router as o; print(repr(o.phase_baseconfig_reset('{role}', "
                f"log_fn=lambda m: print(m, flush=True))))")
        import ast
        p = subprocess.Popen(self._cmd(pod, name, ["-c", code]), stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        last, stop = "", threading.Timer(RESET_WAIT, p.kill)   # the docker client only
        stop.daemon = True
        stop.start()
        try:
            for line in p.stdout:
                if line.strip():
                    last = line.strip()
                    on_line(last)
            p.wait()
        finally:
            stop.cancel()
        try:
            ok, text = ast.literal_eval(last)
            return bool(ok), str(text)
        except (ValueError, SyntaxError, TypeError):
            return False, f"the reset ended without a result: {last[:200]}"


class ConsoleTurn:
    """One switch_console.py `turn` container: started early, then told GO."""

    def __init__(self, deps, pod, role, allow_wipe):
        self.deps, self.pod, self.role = deps, pod, role
        self.name = f"{CONSOLE_PREFIX}{pod}-{role}"
        self.critical = False
        self.serial = ""
        self._result = None
        self._ready, self._done = threading.Event(), threading.Event()
        self.p = subprocess.Popen(
            deps._cmd(pod, self.name, ["switch_console.py", "turn", role, "1" if allow_wipe else "0"], True),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        last = ""
        for line in self.p.stdout:
            line = line.rstrip()
            if not line.startswith("@@"):
                if line:
                    last = line
                    self.deps.log(self.pod, f"[switch-repair/{self.role}] console: {line[:300]}")
                continue
            ev = json.loads(line[2:])
            if ev["event"] == "ready":
                self._ready.set()
            elif ev["event"] == "critical":
                self.critical = True
            elif ev["event"] == "serial":
                self.serial = ev["serial"]
            elif ev["event"] == "result":
                self._result = (ev["outcome"], ev["detail"])
        self.p.wait()
        if self._result is None:
            self._result = ("retry", f"the console helper stopped: {last[:200] or 'no output'}")
        self._ready.set()
        self._done.set()

    def wait_ready(self) -> tuple | None:
        """None when ready for GO, else the (outcome, detail) it ended with."""
        if not self._ready.wait(READY_WAIT):
            self.close()
            return "retry", "the jump host did not answer in time"
        return self._result

    def go(self) -> tuple:
        try:
            self.p.stdin.write("GO\n")
            self.p.stdin.flush()
        except OSError:
            pass                                    # it has ended; its result says why
        if not self._done.wait(TURN_WAIT) and not (self.critical and self._done.wait(WIPE_WAIT)):
            self.close()
            return "retry", "the console turn did not end in time"
        return self._result

    def close(self):
        if not self._done.is_set():
            self.deps.remove(self.name)


# ── coordinator ───────────────────────────────────────────────────────────────

class Coordinator:
    def __init__(self, deps):
        self.d = deps
        self.console = FifoLock()
        self._pods, self._critical = {}, set()
        self._mx = threading.Lock()

    # -- used by the dashboard --

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="switch-repair").start()

    def is_critical(self, pod) -> bool:
        """An erase or reload is under way: the POD's containers must not be removed."""
        with self._mx:
            if any(p == pod for p, _ in self._critical):
                return True
        # a reset left over from before a dashboard restart
        return bool(self.d.containers(f"{RESET_PREFIX}{pod}-"))

    def is_open(self, pod) -> bool:
        return any(r["state"] in ("requested", "active") for r in self.d.db("switch_repair_list", pod_id=pod))

    def cancel(self, pod, role) -> tuple:
        with self._mx:
            busy = (pod, role) in self._critical
        row = next((r for r in self.d.db("switch_repair_list", pod_id=pod) if r["role"] == role), None)
        if not row or row["state"] not in ("requested", "active"):
            return False, "no open repair for this switch"
        if busy or not row["stage"].startswith(("Waiting", "Queued")):
            return False, "too late to cancel: the repair is already working on the switch"
        self.d.db("switch_repair_close", pod_id=pod, role=role, state="cancelled", detail="Cancelled by the proctor")
        self.d.db("switch_repair_settle", pod_id=pod)
        self._log(pod, role, "cancelled by the proctor")
        return True, "cancelled"

    # -- main loop --

    def _loop(self):
        while True:
            try:
                self._recover()
                break
            except Exception as e:  # without this loop every later request would wait for ever
                print(f"[switch-repair] recovery failed, trying again: {type(e).__name__}: {e}", flush=True)
                self.d.sleep(10)
        while True:
            try:
                self.poll()
            except Exception as e:  # the loop must outlive any single bad pass
                print(f"[switch-repair] poll error: {type(e).__name__}: {e}", flush=True)
            self.d.sleep(5)

    def poll(self):
        for pod in {r["pod_id"] for r in self.d.db("switch_repair_list") if r["state"] == "requested"}:
            with self._mx:
                if pod in self._pods:
                    continue
                t = threading.Thread(target=self._pod_thread, args=(pod,), daemon=True,
                                     name=f"switch-repair-{pod}")
                self._pods[pod] = t
            t.start()

    def _recover(self):
        """After a dashboard restart. Console containers left behind must be gone
        before anyone gets a turn, or two consoles could be open at once. They end
        by themselves (no GO on a closed stdin, or their own time limit)."""
        end = self.d.now() + TURN_WAIT
        while True:
            try:
                left = self.d.containers(CONSOLE_PREFIX)
            except (OSError, subprocess.SubprocessError) as e:
                print(f"[switch-repair] waiting for docker: {e}", flush=True)
                self.d.sleep(10)
                continue
            if not left:
                break
            if self.d.now() > end:
                for n in left:
                    self.d.remove(n)
                break
            self.d.sleep(3)
        for r in self.d.db("switch_repair_list"):
            if r["state"] == "active":
                self._log(r["pod_id"], r["role"], "dashboard restarted; checking this repair again")
                self.d.db("switch_repair_resume", pod_id=r["pod_id"], role=r["role"])

    def _pod_thread(self, pod):
        try:
            self._run_pod(pod)
        except Exception as e:  # thread top level: never leave a repair open for ever
            self._log(pod, "", f"stopped by an error: {type(e).__name__}: {e}")
            for r in self.d.db("switch_repair_list", pod_id=pod):
                self._close(pod, r["role"], "failed", f"Repair stopped by an error: {type(e).__name__}: {e}")
        finally:
            with self._mx:
                self._pods.pop(pod, None)
            self.d.db("switch_repair_settle", pod_id=pod)
            self.d.on_done(pod)

    # -- helpers --

    def _log(self, pod, role, msg):
        self.d.log(pod, f"[switch-repair{'/' + role if role else ''}] {msg}")

    def _stage(self, pod, role, stage, **kw):
        if not self.d.db("switch_repair_stage", pod_id=pod, role=role, stage=stage, **kw):
            raise Gone(f"{pod} {role}")

    def _open(self, pod, role) -> bool:
        return any(r["role"] == role and r["state"] in ("requested", "active")
                   for r in self.d.db("switch_repair_list", pod_id=pod))

    def _close(self, pod, role, state, detail):
        if self.d.db("switch_repair_close", pod_id=pod, role=role, state=state, detail=detail):
            self._log(pod, role, f"{state.upper()}: {detail}")

    def _checks(self, pod) -> dict | None:
        res = self.d.console_json(pod, "check")
        return res.get("checks") if res else None

    def _store_step(self, pod, step, ok, text):
        self.d.db("pipeline_step_set", pod_id=pod, step_name=step,
                  status="completed" if ok else "skipped", result=text if ok else f"WARN: {text}")

    # -- one POD --

    def _run_pod(self, pod):
        rows = {r["role"]: r for r in self.d.db("switch_repair_list", pod_id=pod) if r["state"] == "requested"}
        if not rows:
            return
        if pod in PROTECTED_PODS:
            raise Failed(f"{pod} is protected")
        while (why := self.d.pod_busy(pod)):
            for role in rows:
                self._stage_quiet(pod, role, f"Waiting ({why} is running)")
            self.d.sleep(15)
        for name in self.d.containers(f"{RESET_PREFIX}{pod}-"):
            self._log(pod, "", f"waiting for {name}, left running by a dashboard restart")
            while name in self.d.containers(f"{RESET_PREFIX}{pod}-"):
                self.d.sleep(10)
        if not self.d.vpn_up(pod):
            for role in rows:
                self._close(pod, role, "failed", f"The VPN of {pod} is not connected; nothing was changed")
            return

        for role in list(rows):
            try:
                self._stage(pod, role, "Checking again")
            except Gone:
                del rows[role]
        checks = self._checks(pod)
        if checks is None:
            for role in rows:
                self._close(pod, role, "failed", "The switch checks could not be run; nothing was changed")
            return
        manual = any(r["manual"] for r in rows.values())
        if not manual and all(classify(t)["kind"] == "unreachable" for _, t in checks.values()):
            for role in rows:
                self._close(pod, role, "failed", "No switch of this POD answers, which looks like a lab or VPN "
                            "outage; nothing was changed. Use Repair now to repair anyway")
            return

        todo = {}
        for role, row in rows.items():
            kind = classify(checks[role][1])
            if kind["kind"] == "ok" and not row["manual"]:
                self._store_step(pod, f"verify_{role}", True, checks[role][1])
                self._close(pod, role, "ok", "Passed when checked again; no reset was needed")
            elif kind["kind"] == "version" and not row["manual"]:
                self._close(pod, role, "failed", f"Only the software version is wrong ({kind['reason']}); "
                                                 "a reset cannot change it")
            elif row["attempts"]:
                self._close(pod, role, "failed", "Still failing after the repair that a dashboard restart "
                            f"interrupted: {kind['reason'] or 'not confirmed'}. Use Repair now to try again")
            else:
                todo[role] = kind

        results, was_reset = {}, set()               # role -> "" or why it failed
        leaves = [r for r in LEAVES if r in todo]
        was_reset.update(leaves)
        if leaves:
            if "border_spine" in todo:
                self._stage_quiet(pod, "border_spine", "Waiting for the leaf repair")
            ts = [threading.Thread(target=lambda r=r: results.__setitem__(r, self._repair(pod, r, todo[r])),
                                   daemon=True) for r in leaves]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        spine_reset = False
        if "border_spine" in todo and self._open(pod, "border_spine"):
            kind = todo["border_spine"]
            # A leaf repaired just before (a pre-check repair) also needs minutes to come back in OSPF.
            if (leaves or kind["kind"] == "neighbors") and not rows["border_spine"]["manual"]:
                kind = self._recheck_spine(pod)
            bad_leaf = [ROLES[r]["name"] for r in LEAVES
                        if results.get(r) or (r not in todo and classify(checks[r][1])["kind"] == "unreachable")]
            if kind["kind"] == "ok" and not rows["border_spine"]["manual"]:
                results["border_spine"] = ""
            elif kind["kind"] == "neighbors" and bad_leaf:
                results["border_spine"] = f"Not reset: it is missing {', '.join(bad_leaf)}, which is still down"
            else:
                spine_reset = True
                was_reset.add("border_spine")
                results["border_spine"] = self._repair(pod, "border_spine", kind)

        # Filed from the pre-check, so the pipeline still has its own route and connectivity steps to do.
        early = all(r["kind"] == "precheck" for r in rows.values()) and self.d.addons_running(pod)
        self._finish(pod, results, spine_reset, was_reset, early)

    def _stage_quiet(self, pod, role, stage):
        try:
            self._stage(pod, role, stage)
        except Gone:
            pass

    def _recheck_spine(self, pod) -> dict:
        """Its usual failure is a missing leaf, and OSPF takes minutes to return."""
        self._stage_quiet(pod, "border_spine", "Checking again")
        end, kind = self.d.now() + SETTLE_WAIT, {"kind": "unreachable", "reason": "not checked"}
        while True:
            checks = self._checks(pod)
            if checks:
                kind = classify(checks["border_spine"][1])
            if kind["kind"] not in ("neighbors", "unreachable") or self.d.now() > end:
                return kind
            self.d.sleep(20)

    # -- one switch --

    def _repair(self, pod, role, kind) -> str:
        """'' when the reset worked, else why not."""
        try:
            if kind["kind"] == "unreachable":
                self._console(pod, role)
            ok, text = self._reset(pod, role)
            if not ok and "Could not SSH" in text and kind["kind"] != "unreachable":
                self._console(pod, role)
                ok, text = self._reset(pod, role)
            return "" if ok else text
        except Gone:
            return "cancelled"
        except Failed as e:
            return str(e)
        except Exception as e:  # one switch's surprise must not stop the other's repair
            return f"{type(e).__name__}: {e}"

    def _reset(self, pod, role) -> tuple:
        self._stage(pod, role, "Connecting over SSH", attempt=True)
        with self._mx:
            self._critical.add((pod, role))

        def _line(text):
            self._log(pod, role, text[:300])
            for needle, stage in RESET_STAGES:
                if needle in text:
                    self._stage_quiet(pod, role, stage)
        try:
            return self.d.reset(pod, role, _line)
        finally:
            with self._mx:
                self._critical.discard((pod, role))

    def _console(self, pod, role):
        """Restore SSH access over the console. Raises Failed when it cannot."""
        allow_wipe, turns, why = True, 0, ""
        while turns < MAX_TURNS:
            turns += 1
            outcome, why = self._one_turn(pod, role, allow_wipe)
            self._log(pod, role, f"console turn {turns}: {outcome}: {why}")
            if outcome == "access":
                return
            if outcome == "wiped":
                allow_wipe, turns = False, 0
                self._stage(pod, role, "Reloading (old config erased)")
                self.d.sleep(BOOT_WAIT)
            elif outcome not in ("retry", "wrong_device"):
                break
            else:
                self._stage(pod, role, "Waiting to try the console again")
                self.d.sleep(5)
        raise Failed(f"Console: {why}")

    def _one_turn(self, pod, role, allow_wipe) -> tuple:
        self._stage(pod, role, "Waiting for the jump host")
        turn = self.d.turn(pod, role, allow_wipe)
        try:
            early = turn.wait_ready()
            if early:
                return early
            if not self.console.acquire(
                    f"{pod} {ROLES[role]['name']}",
                    on_place=lambda n: n and self._stage_quiet(pod, role, f"Queued for the console (place {n})"),
                    still_wanted=lambda: self._open(pod, role)):
                raise Gone(f"{pod} {role}")
            key = (pod, role)
            try:
                self._stage(pod, role, "Restoring access over the console")
                with self._mx:
                    self._critical.add(key)
                result = turn.go()
                if turn.serial:
                    self._stage_quiet_serial(pod, role, turn.serial)
                return result
            finally:
                try:
                    turn.close()                     # gone before the next one starts
                finally:
                    with self._mx:
                        self._critical.discard(key)
                    self.console.release()
        finally:
            turn.close()

    def _stage_quiet_serial(self, pod, role, serial):
        self.d.db("switch_repair_stage", pod_id=pod, role=role,
                  stage="Restoring access over the console", serial=serial)

    # -- after the resets --

    def _finish(self, pod, results, spine_reset, was_reset, early=False):
        waiting = [r for r, err in results.items() if not err]
        for role, err in results.items():
            if err and err != "cancelled":
                self._close(pod, role, "failed", err)
        # Nothing repaired or nothing left of this POD (deleted, pipeline reset):
        # writing step rows now would bring a deleted POD's rows back.
        if all(e == "cancelled" for e in results.values()) or not self.d.db("switch_repair_list", pod_id=pod):
            return
        for role in waiting:
            self._stage_quiet(pod, role, "Final checks")
        end, checks = self.d.now() + SETTLE_WAIT, None
        while True:
            checks = self._checks(pod) or checks
            if checks and all(checks[r][0] for r in waiting):
                break
            if self.d.now() > end:
                break
            self.d.sleep(20)
        if not self.d.db("switch_repair_list", pod_id=pod):
            return
        if checks:
            for role, (ok, text) in checks.items():
                if ok or role in results:            # others: only ever turn them green
                    self._store_step(pod, f"verify_{role}", ok, text)
            ok, text = self.d.function(pod, "phase_connectivity_test()", timeout=150)
            # always returns True, so the verdict is in its text
            ok = ok and "FAIL" not in text
            if ok or not early:
                self._store_step(pod, "connectivity_test", ok, text)
        if spine_reset and "border_spine" in waiting:
            self._stage_quiet(pod, "border_spine", "Checking routes")
        self._routes(pod, spine_reset)
        for role in waiting:
            if checks and checks[role][0]:
                self._close(pod, role, "ok", "Reset to base config; all checks pass" if role in was_reset
                            else "Passes again now that the leaf is repaired; it was not reset")
            else:
                why = classify(checks[role][1])["reason"] if checks else "the checks gave no result"
                self._close(pod, role, "failed", ("Reset, but still failing: " if role in was_reset
                                                    else "Not reset, and failing again: ") + why)

    def _routes(self, pod, spine_reset):
        """Read-only first. Only a spine reset may end in route_verification, which
        reloads the HQ router, and never while a Duo or ISE card is running."""
        end, res = self.d.now() + (SETTLE_WAIT if spine_reset else 0), None
        while True:
            res = self.d.console_json(pod, "routes") or res
            if (res and res["complete"]) or self.d.now() >= end:
                break
            self.d.sleep(20)
        if res and res["complete"]:
            self._store_step(pod, "route_verification", True, res["text"])
        elif spine_reset:
            while self.d.addons_running(pod):
                self._stage_quiet(pod, "border_spine", "Waiting (Duo or ISE card is running)")
                self.d.sleep(20)
            self._stage_quiet(pod, "border_spine", "Checking routes")
            ok, text = self.d.function(pod, "phase_route_verification()", timeout=900)
            self._store_step(pod, "route_verification", ok, text)
        elif res:
            self._log(pod, "", "routes incomplete after the leaf repair; HQ router not reloaded. "
                               + res["text"].splitlines()[0])
