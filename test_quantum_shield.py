import contextlib
import io
import json
import unittest
from datetime import datetime, timezone

from quantum_shield import build_report, family_evidence, main


class IdentifierMatchingTests(unittest.TestCase):
    def test_matches_family_identifiers_and_variants(self):
        output = "Provided: ML_KEM_768, Kyber1024, ML-DSA-65, SLH-DSA-SHA2-128s, Falcon512"
        result = family_evidence(output, ["ML-KEM", "KYBER", "ML-DSA", "SLH-DSA", "FALCON"])
        self.assertEqual(result, {
            "ML-KEM": ["ML-KEM-768"],
            "KYBER": ["KYBER1024"],
            "ML-DSA": ["ML-DSA-65"],
            "SLH-DSA": ["SLH-DSA-SHA2-128S"],
            "FALCON": ["FALCON512"],
        })

    def test_does_not_match_generic_prose_or_embedded_substrings(self):
        output = "KEM support is enabled; MY-KEM-STYLE, NOTKYBER, DILITHIUMISH are labels only"
        self.assertEqual(family_evidence(output, ["ML-KEM", "KYBER", "DILITHIUM"]), {})

    def test_failed_query_output_never_counts_as_capability(self):
        def fake_run(command):
            return {"available": False, "output": "error: ML-KEM provider not loaded", "error": "query failed"}
        report = build_report("/fake/openssl", runner=fake_run, generated_at="2026-12-02T00:00:00+00:00")
        self.assertFalse(report["capabilities"]["kem"]["querySucceeded"])
        self.assertEqual(report["capabilities"]["kem"]["signalsFound"], [])
        self.assertEqual(report["readiness"], "no-pq-support-detected")

    def test_successful_queries_keep_verifiable_identifier_evidence(self):
        def fake_run(command):
            if command[-1] == "version":
                return {"available": True, "output": "OpenSSL 9.0 test", "error": None}
            if "kem" in command[-1]:
                return {"available": True, "output": "ML-KEM-768 @ provider", "error": None}
            return {"available": True, "output": "ML-DSA-65 @ provider", "error": None}
        report = build_report("/fake/openssl", runner=fake_run, generated_at="2026-12-02T00:00:00+00:00")
        self.assertEqual(report["version"], "OpenSSL 9.0 test")
        self.assertEqual(report["capabilities"]["kem"]["identifierEvidence"], {"ML-KEM": ["ML-KEM-768"]})
        self.assertEqual(report["capabilities"]["signatures"]["identifierEvidence"], {"ML-DSA": ["ML-DSA-65"]})
        self.assertEqual(report["readiness"], "some-pq-support-advertised")

    def test_missing_openssl_is_a_clear_empty_report(self):
        called = False
        def fake_run(command):
            nonlocal called
            called = True
            raise AssertionError("runner should not be called without OpenSSL")
        report = build_report(None, runner=fake_run, generated_at="2026-12-02T00:00:00+00:00")
        self.assertFalse(called)
        self.assertEqual(report["capabilities"], {})
        self.assertIsNone(report["version"])
        self.assertEqual(report["readiness"], "no-pq-support-detected")

    def test_json_cli_is_machine_readable_and_clock_can_be_fixed(self):
        now = datetime(2026, 12, 2, tzinfo=timezone.utc)
        def fake_run(command):
            return {"available": True, "output": "OpenSSL test" if command[-1] == "version" else "RSA", "error": None}
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            result = main(["--json"], openssl_path="/fake/openssl", runner=fake_run, now=now)
        self.assertEqual(json.loads(stdout.getvalue()), result)
        self.assertEqual(result["generatedAt"], "2026-12-02T00:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
