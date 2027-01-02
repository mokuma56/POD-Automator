"""Run the lab pre-check by itself when a POD's VPN comes up.

A fresh lab is often still booting at that moment, so a check that finds anything down is
repeated until the lab is healthy or RETRY_FOR is over. It waits while a run or a card is active.
A healthy result is not repeated: after that it is a click on the badge. Read-only: this
never starts a repair, it only leaves the result that the next pipeline run reads.
"""
import threading
import time
from concurrent.futures import ThreadPoolExecutor

POLL = 10
RETRY_EVERY = 120
RETRY_FOR = 25 * 60
WAIT_BUSY = 30


class AutoPrecheck:
    def __init__(self, vpns, check, last, running, workers=6, now=time.time, sleep=time.sleep):
        """vpns() -> {pod: start time of its healthy VPN container}, or None when docker gave
        no answer; check(pod, fresh) -> True when everything answered; last(pod) ->
        (time, healthy) of the stored result or None; running(pod) -> a run or card is active."""
        self.vpns, self.check, self.last, self.running = vpns, check, last, running
        self.now, self.sleep = now, sleep
        self._up, self._busy, self._mx = {}, set(), threading.Lock()
        self._first = True
        self._ex = ThreadPoolExecutor(workers, thread_name_prefix="auto-precheck")

    def start(self):
        threading.Thread(target=self._loop, daemon=True, name="auto-precheck").start()

    def _loop(self):
        while True:
            try:
                self.poll()
            except Exception as e:  # the loop must outlive any single bad pass
                print(f"[auto-precheck] {type(e).__name__}: {e}", flush=True)
            self.sleep(POLL)

    def again(self, pod):
        """Check once more soon, e.g. after a switch repair."""
        with self._mx:
            if pod in self._up:
                self._up[pod].update(next=self.now(), asked=True)     # asked: also past RETRY_FOR

    def poll(self) -> list:
        """One pass. Returns the started futures (for the tests)."""
        live = self.vpns()
        if live is None:                              # docker did not answer: not "VPN down"
            return []
        now, due = self.now(), []
        with self._mx:
            for pod in set(self._up) - set(live):
                del self._up[pod]
            for pod, started in live.items():
                u = self._up.get(pod)
                if u is None or u["started"] != started:
                    u = self._up[pod] = {"started": started, "until": now + RETRY_FOR, "next": now,
                                         "fresh": True, "asked": False}
                    done = self.last(pod) if self._first else None
                    if done and done[0] >= started:   # dashboard restart: this VPN was checked already
                        u["fresh"], u["until"] = False, started + RETRY_FOR
                        u["next"] = None if done[1] or now > u["until"] else now
                if u["next"] is not None and now >= u["next"] and pod not in self._busy:
                    self._busy.add(pod)
                    due.append((pod, u))
            self._first = False
        return [self._ex.submit(self._run, pod, u) for pod, u in due]

    def _run(self, pod, u):
        try:
            if self.running(pod):
                u["next"] = self.now() + WAIT_BUSY
                return
            u["asked"] = False
            fresh, u["fresh"] = u["fresh"], False
            healthy = self.check(pod, fresh)
            later = self.now() + RETRY_EVERY
            if not u["asked"]:                        # again() may have come in meanwhile
                u["next"] = None if healthy or later > u["until"] else later
        except Exception as e:  # pool thread: nobody reads the future
            print(f"[auto-precheck] {pod}: {type(e).__name__}: {e}", flush=True)
            u["next"] = self.now() + RETRY_EVERY if self.now() < u["until"] else None
        finally:
            with self._mx:
                self._busy.discard(pod)
