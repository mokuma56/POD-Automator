"""Cloud Control → Security: a click that does nothing is retried once (POD-2, 2026-12-31)."""
import pytest

import duo_scc

SCC = "https://security.cisco.com/overview?x=1"
STUCK = "https://cloud.cisco.com/home/assistant"
SIGNON = "https://sign-on.security.cisco.com/?token=secret"


class Page:
    def __init__(self, ctx, url):
        self.ctx, self.url, self.gotos, self.shots = ctx, url, [], []
        ctx.pages.append(self)

    def wait_for_timeout(self, ms):
        pass

    def goto(self, url, **k):
        self.gotos.append(url)
        self.url = url

    def close(self):
        self.ctx.pages.remove(self)

    def screenshot(self, path):
        self.shots.append(path)


class Ctx:
    def __init__(self):
        self.pages = []


def _run(monkeypatch, clicks):
    """clicks: what each Security click does, a callable(ctx, pg)."""
    ctx, log, todo = Ctx(), [], list(clicks)
    pg = Page(ctx, STUCK)
    monkeypatch.setattr(duo_scc, "_topbar_click", lambda p, label: todo.pop(0)(ctx, p))
    return ctx, pg, log, todo, lambda: duo_scc._open_security(ctx, pg, "506", log.append)


def nothing(ctx, pg):
    pass


def tab(url):
    return lambda ctx, pg: Page(ctx, url)


def test_first_click_works_in_new_tab_or_same_tab(monkeypatch):
    ctx, pg, log, _, go = _run(monkeypatch, [tab(SCC)])
    assert go().url == SCC and not log and not pg.gotos
    ctx, pg, log, _, go = _run(monkeypatch, [lambda c, p: setattr(p, "url", SCC)])
    assert go() is pg and not log


def test_dead_click_reloads_home_and_clicks_again(monkeypatch):
    ctx, pg, log, todo, go = _run(monkeypatch, [nothing, tab(SCC)])
    assert go().url == SCC and pg.gotos == [duo_scc.CC_HOME] and len(log) == 1 and not todo


def test_stuck_signon_tab_is_closed_before_the_second_try(monkeypatch):
    ctx, pg, log, _, go = _run(monkeypatch, [tab(SIGNON), tab(SCC)])
    assert go().url == SCC and [p.url for p in ctx.pages] == [duo_scc.CC_HOME, SCC]
    assert "secret" not in log[0]


def test_missing_security_item_is_retried_too(monkeypatch):
    def missing(ctx, pg):
        raise RuntimeError("Cloud Control top bar has no 'Security' after 45s")
    _, _, log, _, go = _run(monkeypatch, [missing, tab(SCC)])
    assert go().url == SCC and "no 'Security'" in log[0]


def test_two_dead_clicks_fail_with_a_screenshot(monkeypatch):
    _, pg, _, todo, go = _run(monkeypatch, [nothing, nothing])
    with pytest.raises(RuntimeError, match=r"did not open SCC .*2 tries \(screenshot .*506_nosecurity"):
        go()
    assert not todo and len(pg.shots) == 1


def test_an_scc_page_that_was_already_open_is_not_taken_for_ours(monkeypatch):
    ctx = Ctx()
    Page(ctx, SCC)
    pg = Page(ctx, STUCK)
    monkeypatch.setattr(duo_scc, "_topbar_click", lambda p, label: None)
    with pytest.raises(RuntimeError):
        duo_scc._open_security(ctx, pg, "506", lambda m: None)
