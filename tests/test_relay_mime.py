"""smtp-relay message preparation: who Graph will deliver to, what is rewritten, and what must pass through untouched."""
import base64
import re

import pytest

from uapp.plugins.smtp_relay import mime
from relayhelp import cfg, prep, raw


def to_headers(m: bytes) -> dict:
    head = m.split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
    out = {}
    for line in re.split(r"\r\n(?![ \t])", head):
        k, _, v = line.partition(":")
        out.setdefault(k.strip().lower(), []).append(v.strip())
    return out


def body_of(m: bytes) -> bytes:
    return m.split(b"\r\n\r\n", 1)[1]


# ------------------------------------------------------------------ the copies: who receives what

def test_a_plain_message_is_one_copy_to_the_visible_recipient():
    p = prep(raw())
    assert len(p.copies) == 1 and p.copies[0].to == ["bob@example.org"] and p.mailbox == "scan@contoso.com"
    h = to_headers(p.copies[0].mime)
    assert h["to"] == ["bob@example.org"] and h["from"] == ["Scanner <scan@contoso.com>"] and h["subject"] == ["Scan 42"]
    assert p.subject == "Scan 42" and not p.rewritten


def test_to_and_cc_recipients_share_one_copy_with_the_headers_untouched():
    p = prep(raw(to="a@example.org, B <b@example.org>", cc="c@example.org"), rcpts=["a@example.org", "b@example.org", "c@example.org"])
    assert len(p.copies) == 1 and p.copies[0].to == ["a@example.org", "b@example.org", "c@example.org"]
    h = to_headers(p.copies[0].mime)
    assert h["to"] == ["a@example.org, B <b@example.org>"] and h["cc"] == ["c@example.org"]


def test_a_blind_copied_recipient_gets_a_separate_copy_addressed_to_only_them():
    """Graph delivers to the To/Cc headers, not to the envelope. A hidden recipient therefore needs their own copy, and
    nobody else may be named in it or learn about them."""
    p = prep(raw(to="bob@example.org"), rcpts=["bob@example.org", "hidden@example.org"])
    assert [c.to for c in p.copies] == [["bob@example.org"], ["hidden@example.org"]]
    shared, solo = (to_headers(c.mime) for c in p.copies)
    assert shared["to"] == ["bob@example.org"] and "hidden@example.org" not in p.copies[0].mime.decode()
    assert solo["to"] == ["hidden@example.org"] and "bob@example.org" not in p.copies[1].mime.decode()
    assert "cc" not in solo


def test_each_blind_copied_recipient_is_a_copy_of_their_own():
    p = prep(raw(to="bob@example.org"), rcpts=["bob@example.org", "x@example.org", "y@example.org"])
    assert [c.to for c in p.copies] == [["bob@example.org"], ["x@example.org"], ["y@example.org"]]
    assert "x@example.org" not in p.copies[2].mime.decode() and "y@example.org" not in p.copies[1].mime.decode()


def test_when_every_recipient_is_hidden_there_is_no_shared_copy():
    p = prep(raw(to="undisclosed-recipients:;"), rcpts=["a@example.org", "b@example.org"])
    assert [c.to for c in p.copies] == [["a@example.org"], ["b@example.org"]]


def test_a_message_with_no_to_header_at_all_still_gets_a_valid_recipient():
    p = prep(raw(to=None), rcpts=["a@example.org"])
    assert len(p.copies) == 1 and to_headers(p.copies[0].mime)["to"] == ["a@example.org"]


def test_header_recipients_the_client_did_not_ask_for_are_NOT_delivered():
    """The headers name three people but the envelope asked for one: Graph must not be given the other two."""
    p = prep(raw(to="a@example.org, b@example.org", cc="c@example.org"), rcpts=["a@example.org"])
    assert len(p.copies) == 1 and p.copies[0].to == ["a@example.org"]
    m = p.copies[0].mime.decode()
    assert "b@example.org" not in m and "c@example.org" not in m and to_headers(p.copies[0].mime)["to"] == ["a@example.org"]
    assert "cc" not in to_headers(p.copies[0].mime) and any("not requested" in n for n in p.notes)


def test_envelope_recipients_are_deduplicated_and_case_folded():
    p = prep(raw(to="Bob@Example.org"), rcpts=["BOB@example.org", "bob@example.org", "<bob@example.org>"])
    assert len(p.copies) == 1 and p.copies[0].to == ["bob@example.org"]


def test_a_bcc_header_is_never_passed_to_graph():
    """Graph's handling of a raw-MIME Bcc header is not something to rely on, and it would reveal the blind copy."""
    p = prep(raw(to="bob@example.org", bcc="secret@example.org"), rcpts=["bob@example.org", "secret@example.org"])
    assert all(b"bcc:" not in c.mime.lower() for c in p.copies)
    assert [c.to for c in p.copies] == [["bob@example.org"], ["secret@example.org"]]


# ------------------------------------------------------------------ the sender

def test_the_graph_mailbox_is_the_from_address_not_the_envelope_sender():
    p = prep(raw(frm="scan@contoso.com"), mail_from="envelope-only@elsewhere.com")
    assert p.mailbox == "scan@contoso.com"


def test_no_from_header_uses_the_envelope_sender_and_adds_one():
    p = prep(raw(frm=None), mail_from="scan@contoso.com")
    assert to_headers(p.copies[0].mime)["from"] == ["scan@contoso.com"] and p.mailbox == "scan@contoso.com"


def test_no_sender_anywhere_is_refused():
    with pytest.raises(mime.MessageRejected) as e:
        prep(raw(frm=None), mail_from="")
    assert e.value.code == 550


def test_a_sender_that_is_not_allowed_is_refused_with_the_reason():
    with pytest.raises(mime.MessageRejected) as e:
        prep(raw(frm="ceo@elsewhere.com"), mail_from="ceo@elsewhere.com")
    assert e.value.code == 550 and "5.7.1" in e.value.reply() and "ceo@elsewhere.com" in e.value.text


def test_a_spoofed_header_from_cannot_borrow_an_allowed_envelope_sender():
    """The policy judges the address Graph will use (the From header), not the envelope."""
    with pytest.raises(mime.MessageRejected):
        prep(raw(frm="ceo@elsewhere.com"), mail_from="scan@contoso.com")


def test_more_than_one_from_address_is_refused():
    with pytest.raises(mime.MessageRejected, match="more than one From"):
        prep(raw(frm="a@contoso.com, b@contoso.com"))


def test_rewrite_policy_sends_as_the_relay_mailbox_and_keeps_the_original_for_replies():
    p = prep(raw(frm="Front Desk Scanner <scanner@corp.local>"), mail_from="scanner@corp.local",
             sender_policy="rewrite")
    assert p.rewritten and p.mailbox == "relay@contoso.com"
    h = to_headers(p.copies[0].mime)
    assert h["from"] == ["Front Desk Scanner <relay@contoso.com>"]
    assert h["reply-to"] == ["scanner@corp.local"] and h["x-original-from"] == ["scanner@corp.local"]
    assert any("sent as relay@contoso.com" in n for n in p.notes)


def test_rewrite_keeps_an_existing_reply_to():
    p = prep(raw(frm="scanner@corp.local", extra="Reply-To: helpdesk@contoso.com"), mail_from="scanner@corp.local",
             sender_policy="rewrite")
    assert to_headers(p.copies[0].mime)["reply-to"] == ["helpdesk@contoso.com"]


def test_a_device_with_no_display_name_is_shown_by_its_local_part_never_by_its_address():
    p = prep(raw(frm="front-desk@corp.local"), mail_from="front-desk@corp.local", sender_policy="rewrite")
    assert to_headers(p.copies[0].mime)["from"] == ["front-desk <relay@contoso.com>"]
    p = prep(raw(frm="x@corp.local"), mail_from="x@corp.local", sender_policy="rewrite")
    assert "@corp.local" not in to_headers(p.copies[0].mime)["from"][0]


def test_an_allowed_sender_is_not_rewritten_even_under_the_rewrite_policy():
    p = prep(raw(frm="scan@contoso.com"), sender_policy="rewrite")
    assert not p.rewritten and p.mailbox == "scan@contoso.com"


# ------------------------------------------------------------------ limits and policy

def test_too_large_is_552():
    with pytest.raises(mime.MessageRejected) as e:
        prep(raw(body="x" * (2 * 1024 * 1024)), max_message_mb=1)
    assert e.value.code == 552


def test_too_many_recipients_is_a_temporary_452():
    with pytest.raises(mime.MessageRejected) as e:
        prep(raw(), rcpts=[f"u{i}@example.org" for i in range(6)], max_recipients=5)
    assert e.value.code == 452


def test_no_recipients_and_disallowed_domains():
    with pytest.raises(mime.MessageRejected) as e:
        prep(raw(), rcpts=[])
    assert e.value.code == 554
    with pytest.raises(mime.MessageRejected) as e:
        prep(raw(), rcpts=["a@example.org", "b@evil.org"], allowed_recipient_domains=["example.org"])
    assert e.value.code == 550 and "evil.org" in e.value.text


def test_a_message_that_has_been_through_too_many_relays_is_a_loop():
    looped = raw(extra="\r\n".join("Received: from a by b; Mon, 1 Jan 2024 00:00:00 +0000" for _ in range(31)))
    with pytest.raises(mime.MessageRejected) as e:
        prep(looped)
    assert e.value.code == 554 and "loop" in e.value.text
    prep(raw(extra="\r\n".join("Received: from a by b; Mon, 1 Jan 2024 00:00:00 +0000" for _ in range(30))))   # at the limit: fine


def test_a_message_with_no_headers_is_refused():
    with pytest.raises(mime.MessageRejected):
        prep(b"\r\n\r\njust a body\r\n")


# ------------------------------------------------------------------ what we add and what we strip

def test_message_id_and_date_are_added_when_missing_and_kept_when_present():
    h = to_headers(prep(raw()).copies[0].mime)
    assert re.match(r"<[0-9a-f]{32}@uapp\.test>", h["message-id"][0]) and "2023" in h["date"][0]
    h = to_headers(prep(raw(extra="Message-ID: <mine@device>\r\nDate: Tue, 2 Jan 2024 10:00:00 +0000")).copies[0].mime)
    assert h["message-id"] == ["<mine@device>"] and h["date"] == ["Tue, 2 Jan 2024 10:00:00 +0000"]


def test_a_received_header_names_the_client_and_comes_first():
    p = prep(raw(extra="Received: from older by hop; Mon, 1 Jan 2024 00:00:00 +0000"))
    assert p.copies[0].mime.startswith(b"Received: from printer1 [10.0.0.5] by uapp.test with ESMTP id ")
    assert to_headers(p.copies[0].mime)["received"][1].startswith("from older")           # the earlier hop is kept after it
    tls = mime.prepare(raw(), "scan@contoso.com", ["bob@example.org"], cfg(), "relay@contoso.com", tls=True, hostname="h")
    assert b"with ESMTPS id" in tls.copies[0].mime


def test_return_path_and_a_forged_relay_marker_are_removed():
    p = prep(raw(extra="Return-Path: <evil@x.com>\r\nX-UAPP-Relay: forged"))
    h = to_headers(p.copies[0].mime)
    assert "return-path" not in h and h["x-uapp-relay"] == [p.message_id] and len(h["x-uapp-relay"]) == 1


def test_header_injection_through_the_peer_name_is_neutralised():
    p = mime.prepare(raw(), "scan@contoso.com", ["bob@example.org"], cfg(), "relay@contoso.com",
                     peer_text="evil\r\nBcc: attacker@x.com", hostname="h\nX-Evil: 1")
    assert b"\r\nBcc:" not in p.copies[0].mime and b"\nX-Evil:" not in p.copies[0].mime


def test_subject_is_sanitised_for_the_queue_display_but_the_message_keeps_its_own():
    p = prep(raw(subject="Hello\tthere " + "x" * 400))
    assert len(p.subject) == 200 and "\t" not in p.subject


# ------------------------------------------------------------------ the body is passed through exactly

def test_the_body_bytes_are_untouched_including_attachments_and_odd_encodings():
    body = (b"--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\ncaf\xe9\r\n--b\r\n"
            b"Content-Type: application/pdf\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERi0xLjQK\r\n--b--\r\n\x00\xff trailing\r\n")
    data = raw(extra='MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b"', body="x").split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n" + body
    p = prep(data)
    assert body_of(p.copies[0].mime) == body
    assert body_of(p.copies[0].mime) == body_of(prep(data, rcpts=["bob@example.org", "h@example.org"]).copies[1].mime)


def test_folded_headers_survive():
    p = prep(raw(extra="X-Long: one\r\n two\r\n\tthree"))
    assert b"X-Long: one\r\n two\r\n\tthree" in p.copies[0].mime


def test_bare_lf_input_comes_out_as_crlf():
    p = prep(raw(eol="\n"))
    assert b"\r\n\r\n" in p.copies[0].mime and b"\n" not in p.copies[0].mime.replace(b"\r\n", b"")


def test_graph_body_is_the_whole_message_base64_encoded():
    p = prep(raw())
    assert base64.b64decode(mime.graph_body(p.copies[0].mime)) == p.copies[0].mime


def test_a_test_message_prepares_cleanly():
    msg = mime.build_test_message("relay@contoso.com", "me@example.org", "host", now=1_700_000_000.0)
    p = mime.prepare(msg, "relay@contoso.com", ["me@example.org"], cfg(allowed_senders=[]), "relay@contoso.com")
    assert p.mailbox == "relay@contoso.com" and to_headers(p.copies[0].mime)["subject"][0].startswith("Test message")
