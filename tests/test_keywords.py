from phish_triage.keywords import check_keywords


def rules(subject, body=""):
    return {f.rule for f in check_keywords(subject, body)}


def test_plain_message_has_no_hits():
    assert rules("Lunch on Friday?", "Want to grab tacos after the team meeting?") == set()


def test_urgency():
    assert rules("URGENT: action needed", "Your account will be suspended") == {"urgency_language"}


def test_credential_lure():
    assert "credential_lure" in rules("", "Please verify your account to keep access.")


def test_payment_request():
    assert "payment_request" in rules("", "Can you buy gift cards for a client?")


def test_secrecy():
    assert "secrecy_request" in rules("", "Keep this between us for now.")


def test_generic_greeting():
    assert "generic_greeting" in rules("", "Dear Customer, thanks for banking with us.")


def test_one_finding_per_rule_listing_every_phrase():
    findings = check_keywords("Urgent", "Respond immediately or the mailbox will be locked within 24 hours.")
    urgency = [f for f in findings if f.rule == "urgency_language"]
    assert len(urgency) == 1
    for phrase in ("urgent", "immediately", "within 24 hours", "will be locked"):
        assert phrase in urgency[0].detail


def test_word_boundaries():
    # "urgently" should match, "insurgent" should not
    assert rules("", "insurgent forces") == set()
    assert rules("", "Please reply urgently") == {"urgency_language"}
