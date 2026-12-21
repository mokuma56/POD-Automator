import generate_lab_cards as g

R = ("All updated | Kit=kit@sjc05.corp.pseudoco.com [OK] | Lee=lee@sjc05.corp.pseudoco.com [OK] | "
     "Pat=pat@sjc05.corp.pseudoco.com [OK] | Nik=nik@sjc05.corp.pseudoco.com [OK]")


def test_this_sessions_addresses():
    assert g.lab_user_emails(R, "sjc", "05") == [
        ("Kit", "kit@sjc05.corp.pseudoco.com"), ("Lee", "lee@sjc05.corp.pseudoco.com"),
        ("Pat", "pat@sjc05.corp.pseudoco.com"), ("Nik", "nik@sjc05.corp.pseudoco.com")]


def test_result_from_another_session_is_not_printed():
    # same POD row, new session detected as sjc03: the old sjc05 result must not reach the card
    assert all(e == "" for _, e in g.lab_user_emails(R, "sjc", "03"))
    assert all(e == "" for _, e in g.lab_user_emails(R, "rtp", "05"))


def test_not_updated_or_missing():
    bad = "NOT updated (Kit still @corp.pseudoco.com) | Kit=kit@corp.pseudoco.com [FAIL] | Lee=lee@sjc05.corp.pseudoco.com [OK]"
    got = dict(g.lab_user_emails(bad, "sjc", "05"))
    assert got == {"Kit": "", "Lee": "lee@sjc05.corp.pseudoco.com", "Pat": "", "Nik": ""}
    assert all(e == "" for _, e in g.lab_user_emails("", "sjc", "05"))
    assert all(e == "" for _, e in g.lab_user_emails(R, "sjc", ""))


def test_pdf_renders_with_and_without_users():
    pods = [{"pod_id": "POD-1", "pod_number": "05", "session_id": "500069", "event_id": "399865", "vpn_host": "h",
             "lab_users": g.lab_user_emails(R, "sjc", "05")},
            {"pod_id": "POD-2", "pod_number": "03", "session_id": "500070", "vpn_host": "h"}]
    assert g.generate_pdf(pods).startswith(b"%PDF")


def test_seat_number_is_the_org_number():
    assert g.seat_number("cisco-pseudoco-517--t90nv3.app.us.cdo.cisco.com") == "517"
    assert g.seat_number("cisco-pseudoco-5001--abc.app.us.cdo.cisco.com") == "5001"
    assert g.seat_number("") == ""
    assert g.seat_number("some-other-org") == ""
