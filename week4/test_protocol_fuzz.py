"""Property-based regression tests for the Week 4 relay frame boundary."""
import json
import unittest
from contextlib import redirect_stdout
from io import StringIO

from hypothesis import given, settings, strategies as st

from relay import LIMIT, audit_event, decode_frame


class RelayFrameFuzzTests(unittest.TestCase):
    def test_rejects_invalid_utf8_json_and_envelopes(self):
        for payload in (b"\xff", b"{not-json}", b"[]",
                        b'{"type":"msg","ct":7}'):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    decode_frame(payload)

    def test_rejects_duplicate_keys_and_nonstandard_constants(self):
        for payload in (b'{"type":"msg","ct":"a","ct":"b"}',
                        b'{"value":NaN}', b'{"value":Infinity}'):
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    decode_frame(payload)

    def test_rejects_oversized_frame(self):
        with self.assertRaises(ValueError):
            decode_frame(b" " * (LIMIT + 1))

    def test_accepts_valid_message_envelope(self):
        self.assertEqual(
            decode_frame(b'{"type":"msg","ct":"YWJj"}'),
            {"type": "msg", "ct": "YWJj"},
        )

    @settings(max_examples=250, deadline=None)
    @given(st.binary(min_size=0, max_size=LIMIT + 128))
    def test_arbitrary_bytes_fail_closed_or_return_valid_object(self, payload):
        if len(payload) > LIMIT:
            with self.assertRaises(ValueError):
                decode_frame(payload)
            return
        try:
            frame = decode_frame(payload)
        except ValueError:
            return
        self.assertIs(type(frame), dict)
        if frame.get("type") == "msg":
            self.assertIsInstance(frame.get("ct"), str)

    @settings(max_examples=150, deadline=None)
    @given(st.dictionaries(
        keys=st.text(max_size=16),
        values=st.one_of(st.none(), st.booleans(), st.integers(),
                         st.text(max_size=64)),
        max_size=12,
    ))
    def test_json_object_round_trip_has_only_documented_acceptance(self, value):
        payload = json.dumps(value).encode("utf-8")
        if value.get("type") == "msg" and not isinstance(value.get("ct"), str):
            with self.assertRaises(ValueError):
                decode_frame(payload)
        else:
            self.assertEqual(decode_frame(payload), value)

    def test_audit_event_name_is_allowlisted(self):
        output = StringIO()
        with redirect_stdout(output):
            audit_event("attacker-controlled-event")
        self.assertEqual(json.loads(output.getvalue())["event"], "invalid_audit_event")

    def test_audit_events_do_not_emit_unapproved_fields(self):
        output = StringIO()
        with redirect_stdout(output):
            audit_event("connection_accepted", reason="malformed", message="secret text",
                        ciphertext="secret ciphertext", token="secret token")
        event = json.loads(output.getvalue())
        self.assertEqual(event["event"], "connection_accepted")
        self.assertEqual(event["reason"], "malformed")
        self.assertNotIn("message", event)
        self.assertNotIn("ciphertext", event)
        self.assertNotIn("token", event)


if __name__ == "__main__":
    unittest.main()
