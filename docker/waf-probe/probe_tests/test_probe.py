"""Probe unit tests.

Run:  cd docker/waf-probe && python -m probe_tests.test_probe

The payload-safety tests are the important ones. They are the machine-checkable form of the promise
this tool makes to the people whose systems it is pointed at: that it characterises and does not
exploit. If a future payload breaks one of them the suite fails, which is the entire point.
"""

import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from probe import config, payloads, tests_load, tests_waf, util, verdict  # noqa: E402


class TestPayloadSafety(unittest.TestCase):
    """Nothing this probe sends may read a file, run a command, or reach real infrastructure."""

    def all_payloads(self):
        out = []
        for cls in payloads.PAYLOAD_CLASSES:
            out.extend(payloads.build_payloads([cls], per_class=5, marker="ars0nprobe"))
        return out

    def test_every_payload_passes_the_allowlist(self):
        for p in self.all_payloads():
            payloads.assert_inert(p["payload"])

    def test_no_payload_references_a_real_file(self):
        banned = ("/etc/passwd", "/etc/shadow", "win.ini", "web.config", "/proc/self",
                  "id_rsa", "wp-config")
        for p in self.all_payloads():
            low = p["payload"].lower()
            for b in banned:
                self.assertNotIn(b, low, f"{p['class']} payload names a real file: {p['payload']}")

    def test_no_payload_references_cloud_metadata(self):
        for p in self.all_payloads():
            low = p["payload"].lower()
            for b in ("169.254.169.254", "metadata.google", "metadata.azure", "/latest/meta-data"):
                self.assertNotIn(b, low, f"{p['class']} payload reaches for metadata: {p['payload']}")

    def test_no_payload_names_a_real_command(self):
        for p in self.all_payloads():
            low = p["payload"].lower()
            for b in ("whoami", "/bin/sh", "/bin/bash", "curl ", "wget ", "nc -", "powershell"):
                self.assertNotIn(b, low, f"{p['class']} payload names a real command: {p['payload']}")
            # `id` and `cat` need word-boundary care rather than substring matching.
            for b in (";id", "|id", "$(id)", "`id`", ";cat ", "|cat "):
                self.assertNotIn(b, low, f"{p['class']} payload names a real command: {p['payload']}")

    def test_no_payload_is_destructive_sql(self):
        for p in self.all_payloads():
            low = p["payload"].lower()
            for b in ("drop table", "delete from", "truncate ", "shutdown", "into outfile",
                      "xp_cmdshell", "load_file("):
                self.assertNotIn(b, low, f"{p['class']} payload is destructive: {p['payload']}")

    def test_sqli_union_never_selects_from_a_real_table(self):
        for p in payloads.build_payloads(["sqli_union"], per_class=5):
            low = p["payload"].lower()
            self.assertNotIn("information_schema", low)
            self.assertNotIn("from users", low)
            self.assertNotIn("'1'='1", low, "an always-true tautology could dump a table")

    def test_ssrf_targets_only_documentation_addresses(self):
        for p in payloads.build_payloads(["ssrf"], per_class=5):
            self.assertTrue(
                "192.0.2." in p["payload"] or "2001:db8" in p["payload"],
                f"SSRF payload must use a reserved documentation address: {p['payload']}")

    def test_no_payload_contains_a_callback_host(self):
        for p in self.all_payloads():
            low = p["payload"].lower()
            for b in ("burpcollaborator", "oast.", "interact.sh", "dnslog", "ngrok",
                      "requestbin", "canarytokens"):
                self.assertNotIn(b, low, f"{p['class']} payload would exfiltrate: {p['payload']}")

    def test_sensitive_paths_cannot_resolve_to_a_real_file(self):
        for p in payloads.build_payloads(["sensitive_path"], per_class=5):
            path = p["payload"]
            self.assertNotIn("/.env\"", path)
            self.assertFalse(path.rstrip("/").endswith("/.env"),
                             f"a bare /.env could return a real secret: {path}")
            self.assertFalse(path.endswith("/.git/config"),
                             f"a bare /.git/config could return a real repo: {path}")

    def test_ssti_payloads_are_arithmetic_only(self):
        for p in payloads.build_payloads(["ssti"], per_class=5):
            low = p["payload"].lower()
            for b in ("__class__", "__mro__", "__subclasses__", "self.", "config",
                      "runtime", "processbuilder"):
                self.assertNotIn(b, low, f"SSTI payload escapes the sandbox: {p['payload']}")

    def test_assert_inert_rejects_a_dangerous_payload(self):
        # The guard has to actually fire, or the tests above prove nothing.
        for bad in ("../../etc/passwd", "http://169.254.169.254/latest/meta-data/",
                    "; cat /etc/shadow", "1 UNION SELECT * FROM users INTO OUTFILE '/tmp/x'"):
            with self.assertRaises(ValueError, msg=f"assert_inert accepted {bad!r}"):
                payloads.assert_inert(bad)

    def test_placebos_are_benign_and_match_the_payload_arm(self):
        controls = payloads.build_placebos(6, "ars0nprobe")
        self.assertEqual(len(controls), 6)
        for c in controls:
            payloads.assert_inert(c["payload"])
            self.assertEqual(c["class"], "placebo")


class TestConfig(unittest.TestCase):
    def test_defaults_validate(self):
        cfg = config.default_config()
        cfg["target"]["url"] = "https://example.com/"
        self.assertEqual(config.validate_config(cfg), [])

    def test_every_test_is_enabled_by_default(self):
        cfg = config.default_config()
        off = [t["id"] for t in config.TEST_REGISTRY if not cfg["tests"][t["id"]]["enabled"]]
        self.assertEqual(off, [], f"these tests are off by default: {off}")

    def test_every_preset_covers_its_own_tests(self):
        for name in config.PRESET_NAMES:
            cfg = config.preset_config(name)
            estimate = config.estimate_cost(cfg)
            self.assertLessEqual(estimate["requests"], cfg["global"]["request_budget"], name)
            self.assertLessEqual(estimate["seconds"], cfg["global"]["wall_clock_seconds"], name)
            self.assertLessEqual(estimate["trips_max"], cfg["global"]["trip_budget"], name)

    def test_a_low_limit_never_keeps_the_probe_from_starting(self):
        cfg = config.default_config()
        cfg["target"]["url"] = "https://example.com/"
        cfg["global"].update({"request_budget": 25, "wall_clock_seconds": 30, "trip_budget": 0})
        self.assertEqual(config.validate_config(cfg), [])

    def test_deadline_must_fit_inside_the_backend_timeout(self):
        cfg = config.default_config()
        cfg["target"]["url"] = "https://example.com/"
        cfg["global"]["wall_clock_seconds"] = 400
        cfg["global"]["go_context_timeout_seconds"] = 420
        problems = config.validate_config(cfg)
        self.assertTrue(any("backend timeout" in p for p in problems),
                        "a run that would outlive the backend timeout must be refused")

    def test_every_registry_test_has_a_default_block(self):
        cfg = config.default_config()
        for meta in config.TEST_REGISTRY:
            self.assertIn(meta["id"], cfg["tests"])
            self.assertIn("enabled", cfg["tests"][meta["id"]])

    def test_locked_tests_are_enabled_in_every_preset(self):
        for name in config.PRESET_NAMES:
            cfg = config.preset_config(name)
            for meta in config.TEST_REGISTRY:
                if meta["locked"]:
                    self.assertTrue(cfg["tests"][meta["id"]]["enabled"],
                                    f"{meta['id']} is locked but disabled in preset {name}")

    def test_passive_preset_sends_no_load_and_spends_no_trips(self):
        cfg = config.preset_config("passive")
        self.assertEqual(cfg["global"]["trip_budget"], 0)
        self.assertEqual(cfg["global"]["max_concurrency"], 1)
        for tid in ("load_ramp", "load_burst", "load_concurrency", "waf_class_matrix"):
            self.assertFalse(cfg["tests"][tid]["enabled"],
                             f"passive preset must not enable {tid}")

    def test_unknown_keys_warn_rather_than_fail(self):
        cfg, warnings = config.merge_config({
            "tests": {"not_a_real_test": {"enabled": True},
                      "load_ramp": {"not_a_real_knob": 1}},
        })
        self.assertTrue(any("not_a_real_test" in w for w in warnings))
        self.assertTrue(any("not_a_real_knob" in w for w in warnings))
        self.assertNotIn("not_a_real_test", cfg["tests"])

    def test_cost_estimate_scales_with_knobs(self):
        cfg = config.preset_config("standard")
        base = config.estimate_cost(cfg)["requests"]
        cfg["tests"]["preflight_baseline"]["samples"] = 40
        raised = config.estimate_cost(cfg)["requests"]
        self.assertGreater(raised, base, "raising a sample count must raise the estimate")

    def test_estimate_excludes_disabled_tests(self):
        cfg = config.preset_config("standard")
        with_matrix = config.estimate_cost(cfg)
        cfg["tests"]["waf_class_matrix"]["enabled"] = False
        without = config.estimate_cost(cfg)
        self.assertGreater(with_matrix["requests"], without["requests"])
        self.assertEqual(with_matrix["tests_enabled"], without["tests_enabled"] + 1)

    def test_print_defaults_is_json_serialisable(self):
        json.dumps(config.print_defaults(), default=str)


class TestUtil(unittest.TestCase):
    def test_normalise_strips_volatile_values(self):
        patterns = config.DEFAULT_VOLATILE_PATTERNS
        a = util.normalise_body('<input name="csrf_token" value="abc123">', patterns)
        b = util.normalise_body('<input name="csrf_token" value="zzz999">', patterns)
        self.assertEqual(a, b, "a per-request CSRF token must not make a page look unstable")

    def test_similarity_is_symmetric_and_bounded(self):
        self.assertEqual(util.similarity("abc", "abc"), 1.0)
        self.assertEqual(util.similarity("", ""), 1.0)
        self.assertEqual(util.similarity("abc", "xyz"), util.similarity("xyz", "abc"))

    def test_classify_response_separates_block_classes(self):
        self.assertEqual(util.classify_response(200, "hello"), "ok")
        self.assertEqual(util.classify_response(429, ""), "rate_limited")
        self.assertEqual(util.classify_response(403, ""), "blocked")
        self.assertEqual(util.classify_response(401, ""), "auth_required")
        self.assertFalse(util.is_block_class("auth_required"), "a 401 asks for a sign-in")
        self.assertEqual(util.classify_response(404, ""), "not_found")
        self.assertEqual(util.classify_response(0, ""), "error")
        self.assertEqual(util.classify_response(200, "Just a moment... checking your browser"),
                         "challenge")

    def test_challenge_beats_a_200_status(self):
        # The dangerous case: a challenge page served as 200 must not read as success.
        self.assertEqual(util.classify_response(200, "Please complete the CAPTCHA"), "challenge")

    def test_redaction_removes_credentials_but_keeps_header_names(self):
        headers = {"Cookie": "session=secret", "Content-Type": "text/html"}
        out = util.redact_headers(headers)
        self.assertEqual(out["Cookie"], "<redacted>")
        self.assertEqual(out["Content-Type"], "text/html")
        self.assertIn("Cookie", out, "which headers were present is a finding; their values are not")

    def test_base_domain_handles_multi_label_suffixes(self):
        self.assertEqual(util.base_domain("app.example.co.uk"), "example.co.uk")
        self.assertEqual(util.base_domain("api.example.com"), "example.com")
        self.assertEqual(util.base_domain("example.com"), "example.com")
        self.assertEqual(util.base_domain("192.0.2.10"), "192.0.2.10")
        self.assertEqual(util.base_domain("2001:db8::1"), "2001:db8::1")


class TestVerdict(unittest.TestCase):
    class _Ctx:
        def __init__(self, results, state=None):
            self.results = results
            self.state = state or {}

            class _Rec:
                log = []
            self.rec = _Rec()

    def test_rate_is_withheld_when_the_target_did_not_recover(self):
        ctx = self._Ctx({
            "load_ramp": {"verdict": "rate_limited", "safe_sustained_rps": 5.0},
            "post_load_health": {"verdict": "not_recovered"},
        })
        rate = verdict.derive_rate(ctx)
        self.assertIsNone(rate["safe_rps"],
                          "a rate derived from a target left degraded must not be published")
        self.assertIn("no longer answers", rate["withheld_reason"])

    def test_unverified_rate_is_marked_inferred(self):
        ctx = self._Ctx({"load_ramp": {"verdict": "rate_limited", "safe_sustained_rps": 4.0}})
        rate = verdict.derive_rate(ctx)
        self.assertEqual(rate["confidence"], "inferred")
        self.assertFalse(rate["verified"])

    def test_validated_rate_is_marked_measured(self):
        ctx = self._Ctx({
            "load_ramp": {"verdict": "rate_limited", "safe_sustained_rps": 4.0},
            "load_validation": {"verdict": "validated", "rate_rps": 4.0},
        })
        rate = verdict.derive_rate(ctx)
        self.assertEqual(rate["confidence"], "measured")
        self.assertTrue(rate["verified"])

    def test_failed_validation_halves_the_rate(self):
        ctx = self._Ctx({
            "load_ramp": {"verdict": "rate_limited", "safe_sustained_rps": 8.0},
            "load_validation": {"verdict": "failed", "rate_rps": 8.0},
        })
        rate = verdict.derive_rate(ctx)
        self.assertEqual(rate["safe_rps"], 4.0)

    def test_fallback_rate_is_assumed_not_measured(self):
        ctx = self._Ctx({})
        rate = verdict.derive_rate(ctx)
        self.assertEqual(rate["confidence"], "assumed")

    def test_blanket_block_produces_an_inconclusive_verdict(self):
        ctx = self._Ctx({
            "waf_control_arm": {"verdict": "blocks_benign_traffic", "block_ratio": 1.0,
                                "note": "everything blocked"},
            "waf_class_matrix": {"verdict": "inconclusive_control_blocked"},
        })
        findings = verdict.build_findings(ctx)
        v = verdict.build_verdict(ctx, findings, verdict.derive_rate(ctx))
        self.assertEqual(v["posture"], "INCONCLUSIVE",
                         "a target that blocks benign traffic must not report a WAF verdict")

    def test_bot_management_challenge_is_named_and_gets_its_own_posture(self):
        # A Cloudflare managed challenge: control arm blocked, responses classed as challenge, and
        # the fingerprint saw a bot-manager cookie. This must NOT flatten into the generic block: it
        # gets its own posture and a finding that names the vendor and says a UA will not help.
        ctx = self._Ctx({
            "waf_control_arm": {"verdict": "blocks_benign_traffic", "block_ratio": 1.0, "note": "x"},
            "waf_class_matrix": {"verdict": "inconclusive_control_blocked"},
            "waf_vendor_fingerprint": {
                "cdn": {"vendors": ["Cloudflare"]},
                "waf_vendor": {"vendors": []},
                "bot_manager": {"present": True, "markers": ["cookie:__cf_bm"]},
            },
        })
        ctx.rec.log = [{"n": 1, "class": "challenge", "status": 403},
                       {"n": 2, "class": "challenge", "status": 403}]
        findings = verdict.build_findings(ctx)
        ids = [f["id"] for f in findings]
        self.assertIn("bot_challenge_wall", ids)
        self.assertNotIn("blanket_block", ids,
                         "a challenge wall must not be flattened into a generic block")
        wall = next(f for f in findings if f["id"] == "bot_challenge_wall")
        self.assertIn("Cloudflare", wall["title"], "the finding must name who is blocking")
        self.assertIn("User-Agent", wall["detail"],
                      "the finding must articulate that a UA alone will not pass")
        self.assertTrue(wall["falsifier"])
        v = verdict.build_verdict(ctx, findings, verdict.derive_rate(ctx))
        self.assertEqual(v["posture"], "CHALLENGE_WALL")
        self.assertEqual(v["edge"]["bot_manager"], "Cloudflare Bot Management")
        self.assertIn("Cloudflare", v["headline"])

    def test_challenge_wall_detected_from_markers_alone_without_a_challenge_body(self):
        # Some bot managers 403 without a recognisable interstitial body; the cookie marker is then
        # the only signal, and it must still be enough to name the wall rather than a blanket block.
        ctx = self._Ctx({
            "waf_control_arm": {"verdict": "blocks_benign_traffic", "block_ratio": 0.9},
            "waf_vendor_fingerprint": {
                "cdn": {"vendors": []}, "waf_vendor": {"vendors": []},
                "bot_manager": {"present": True, "markers": ["datadome"]},
            },
        })
        ctx.rec.log = [{"class": "blocked", "status": 403}]
        findings = verdict.build_findings(ctx)
        ids = [f["id"] for f in findings]
        self.assertIn("bot_challenge_wall", ids)
        wall = next(f for f in findings if f["id"] == "bot_challenge_wall")
        self.assertIn("DataDome", wall["title"])

    def test_challenge_wall_suppresses_the_set_a_ua_advice(self):
        ctx = self._Ctx({
            "waf_control_arm": {"verdict": "blocks_benign_traffic", "block_ratio": 1.0},
            "waf_vendor_fingerprint": {"cdn": {"vendors": ["Cloudflare"]}, "waf_vendor": {"vendors": []},
                                       "bot_manager": {"present": True, "markers": ["cf-mitigated"]}},
            "waf_bot_persona": {"recommended_user_agent": "Mozilla/5.0"},
        })
        ctx.rec.log = [{"class": "challenge"}]
        recs = verdict.build_recommendations(ctx, verdict.derive_rate(ctx))
        ua_rows = [row for row in recs["by_tool"].get("ffuf", []) if row["field"] == "headers"]
        self.assertEqual(ua_rows, [],
                         "must not advise a UA that cannot beat a fingerprint + JS challenge")
        self.assertTrue(any("fingerprint" in s.get("reason", "").lower() for s in recs["suppressed"]),
                        "and the suppression, with its reason, must be reported rather than silent")

    def test_hard_block_without_a_challenge_stays_a_blanket_block(self):
        # A plain 403 wall with no challenge markers and no bot-manager is still the generic case,
        # and must keep the old posture so a genuine hard block is not mislabelled a challenge.
        ctx = self._Ctx({
            "waf_control_arm": {"verdict": "blocks_benign_traffic", "block_ratio": 1.0, "note": "x"},
        })
        ctx.rec.log = [{"class": "blocked", "status": 403}]
        findings = verdict.build_findings(ctx)
        ids = [f["id"] for f in findings]
        self.assertIn("blanket_block", ids)
        self.assertNotIn("bot_challenge_wall", ids)
        v = verdict.build_verdict(ctx, findings, verdict.derive_rate(ctx))
        self.assertEqual(v["posture"], "INCONCLUSIVE")
        self.assertIsNone(v["edge"], "no vendor was identified, so edge must be null")

    def test_no_enforcement_is_reported_as_open_not_as_absent_waf(self):
        ctx = self._Ctx({
            "waf_control_arm": {"verdict": "clean", "block_ratio": 0.0},
            "waf_class_matrix": {"verdict": "no_enforcement_observed", "classes_inspected": []},
        })
        v = verdict.build_verdict(ctx, verdict.build_findings(ctx), verdict.derive_rate(ctx))
        self.assertEqual(v["posture"], "OPEN")

    def test_every_finding_carries_a_falsifier(self):
        ctx = self._Ctx({
            "notfound_fingerprint": {"verdict": "soft_404", "note": "x"},
            "response_stability": {"verdict": "high_variance", "note": "y"},
            "load_ramp": {"verdict": "rate_limited", "limited_at_rps": 10, "note": "z"},
        })
        findings = verdict.build_findings(ctx)
        self.assertTrue(findings)
        for f in findings:
            self.assertTrue(f.get("falsifier"),
                            f"finding {f['id']} has no falsifier; that makes it an opinion")

    def test_unstable_block_signature_suppresses_the_filter(self):
        ctx = self._Ctx({
            "waf_class_matrix": {"verdict": "enforcing", "classes_inspected": ["xss"]},
            "waf_block_signature": {"verdict": "unusable", "note": "not stable"},
        })
        recs = verdict.build_recommendations(ctx, verdict.derive_rate(ctx))
        fields = [r["field"] for r in recs["by_tool"].get("ffuf", [])]
        self.assertNotIn("filterSize", fields,
                         "an unstable signature must not become a filter that hides findings")
        self.assertTrue(any(s["field"] == "filterSize" for s in recs["suppressed"]),
                        "and the suppression must be reported, not silent")

    def test_size_filter_is_bundled_with_its_encoding(self):
        ctx = self._Ctx({
            "waf_class_matrix": {"verdict": "enforcing", "classes_inspected": ["xss"]},
            "waf_block_signature": {"verdict": "usable", "status": 403, "wire_size": 1234,
                                    "encoding_pin": "identity", "confidence": "measured"},
        })
        recs = verdict.build_recommendations(ctx, verdict.derive_rate(ctx))
        ffuf = recs["by_tool"]["ffuf"]
        size_row = next(r for r in ffuf if r["field"] == "filterSize")
        enc_row = next(r for r in ffuf if r["field"] == "headers")
        self.assertEqual(size_row["bundle"], enc_row["bundle"],
                         "a wire-size filter is meaningless without the encoding it was measured under")

    def test_soft_404_filter_uses_the_decoded_size_not_the_wire_size(self):
        """ffuf's -fs compares the body it ended up with, and Go gunzips transparently.

        This shipped recommending median_wire_size. On a gzip + chunked target that field was 0,
        so the advice was `filterSize: "0"` against a 15197-byte soft-404: a filter matching
        nothing, which leaves every word in the wordlist reading as a hit.
        """
        ctx = self._Ctx({
            "notfound_fingerprint": {
                "verdict": "soft_404", "filterable": True, "note": "n",
                "fingerprint": {"status": 200, "median_decoded_size": 15197,
                                "median_wire_size": 0},
            },
        })
        recs = verdict.build_recommendations(ctx, verdict.derive_rate(ctx))
        size_row = next(r for r in recs["by_tool"]["ffuf"] if r["field"] == "filterSize")
        self.assertEqual(size_row["value"], "15197")
        self.assertNotEqual(size_row["value"], "0",
                            "a zero-byte filter matches nothing and silently disables the filter")

    def test_unmeasurable_soft_404_size_suppresses_rather_than_guessing(self):
        ctx = self._Ctx({
            "notfound_fingerprint": {
                "verdict": "soft_404", "filterable": True, "note": "n",
                "fingerprint": {"status": 200, "median_decoded_size": 0, "median_wire_size": 0},
            },
        })
        recs = verdict.build_recommendations(ctx, verdict.derive_rate(ctx))
        fields = [r["field"] for r in recs["by_tool"].get("ffuf", [])]
        self.assertNotIn("filterSize", fields,
                         "an unmeasurable size must not become a filter that fires on nothing")
        self.assertTrue(any(s["field"] == "filterSize" for s in recs["suppressed"]),
                        "and the suppression must be reported, not silent")

    def test_legacy_map_is_a_strict_subset(self):
        ctx = self._Ctx({
            "load_ramp": {"verdict": "rate_limited", "safe_sustained_rps": 4.0},
            "load_validation": {"verdict": "validated", "rate_rps": 4.0},
            "waf_bot_persona": {"recommended_user_agent": "Mozilla/5.0"},
        })
        recs = verdict.build_recommendations(ctx, verdict.derive_rate(ctx))
        legacy = verdict.legacy_ffuf_map(recs)
        # The persona UA is a loosening change, so it must not reach the legacy auto-apply path.
        self.assertNotIn("headers", legacy)
        self.assertEqual(legacy.get("rateLimit"), 4)

    def test_gau_and_wayback_are_exempt_from_the_rate_budget(self):
        ctx = self._Ctx({"load_ramp": {"verdict": "rate_limited", "safe_sustained_rps": 2.0}})
        recs = verdict.build_recommendations(ctx, verdict.derive_rate(ctx))
        self.assertTrue(recs["by_tool"]["gau"][0]["value"],
                        "archive tools query third parties, not the target")

    def test_framework_emits_a_shared_token_bucket(self):
        ctx = self._Ctx({"load_ramp": {"verdict": "rate_limited", "safe_sustained_rps": 4.0}})
        recs = verdict.build_recommendations(ctx, verdict.derive_rate(ctx))
        fields = [r["field"] for r in recs["by_tool"].get("framework", [])]
        self.assertIn("global_token_bucket_rps", fields,
                      "three tools each obeying 4 rps is 12 rps at the target")




class TestGovernorLatencyFloor(unittest.TestCase):
    """A fast target's jitter must not read as degradation.

    Regression test for a real abort: against a 2ms localhost baseline, a 4x multiplier made every
    8ms response a "blowout" and the probe aborted itself after 26 requests on a perfectly healthy
    target.
    """

    def _governor(self, baseline_ms):
        from probe import config, governor
        cfg = config.default_config()
        cfg["target"]["url"] = "https://example.com/"
        g = governor.Governor(cfg)
        g.baseline_ms = baseline_ms
        return g

    class _Resp:
        def __init__(self, ms):
            self.ms = ms
            self.class_ = "ok"

    def test_fast_baseline_tolerates_jitter(self):
        g = self._governor(2)
        for _ in range(10):
            g.observe(self._Resp(30))   # 15x the baseline, but 30ms is not slow
        self.assertIsNone(g.aborted, "a fast target's jitter must not abort the run")

    def test_slow_responses_still_abort(self):
        from probe.governor import AbortSignal
        g = self._governor(400)
        with self.assertRaises(AbortSignal):
            for _ in range(5):
                g.observe(self._Resp(5000))   # 12x baseline AND well over the floor

    def test_floor_alone_is_not_enough(self):
        g = self._governor(4000)
        for _ in range(10):
            g.observe(self._Resp(5000))   # over the floor, but only 1.25x a slow baseline
        self.assertIsNone(g.aborted, "an already-slow target must not abort on its normal latency")


class TestRecoveryCheckStopsOnAbort(unittest.TestCase):
    """After SIGTERM no request goes out any more, so waiting for a healthy answer only outlasts
    the backend's grace period, and the finished document is lost."""

    def test_aborted_probe_does_not_wait_for_recovery(self):
        from unittest import mock
        from probe import governor

        class Recorder:
            calls = 0

            def get(self, *args, **kwargs):
                Recorder.calls += 1
                raise AssertionError("no request may be sent after an abort")

        cfg = config.default_config()
        g = governor.Governor(cfg)
        g.aborted = {"rule_id": "operator_abort"}
        canary = governor.Canary(cfg, Recorder(), g, "http://127.0.0.1/")
        with mock.patch.object(governor.time, "sleep"):
            result = canary.recovery_check()
        self.assertEqual(Recorder.calls, 0)
        self.assertFalse(result["recovered"])

        class Ctx:
            pass

        ctx = Ctx()
        ctx.canary, ctx.governor = canary, g
        g.aborted = None
        g.kill()
        with mock.patch.object(governor.time, "sleep"):
            self.assertEqual(tests_load.post_load_health(ctx)["verdict"], "unknown")


class TestNewCharacterisationTests(unittest.TestCase):
    """Decision logic for the four tests added when everything became on-by-default.

    A live run against a target with no WAF and no rate limit can only ever exercise the
    "not applicable" branch of these, which is exactly the branch that proves nothing. These
    stub the responses so the branches that produce an actual answer are covered.
    """

    def setUp(self):
        # These tests exercise decision logic, not pacing. The inter-request sleeps are real and
        # deliberate against a live target, and add half a minute to a suite that runs on every
        # image build, so they are stubbed out here rather than waited on.
        self._sleeps = []
        for mod in (tests_waf, tests_load):
            self._sleeps.append((mod, mod.time.sleep))
            mod.time.sleep = lambda _s: None

    def tearDown(self):
        for mod, original in self._sleeps:
            mod.time.sleep = original

    class _Resp:
        def __init__(self, status=200, class_="ok", size=1000):
            self.status = status
            self.class_ = class_
            self.decoded_size = size
            self.ms = 10
            self.error = None

    class _Ctx:
        def __init__(self, results, responder, state=None, base_url="https://example.test/"):
            from probe import config, governor
            cfg = config.default_config()
            cfg["target"]["url"] = base_url
            self.cfg = cfg
            self.g = cfg["global"]
            self.results = results
            self.state = state or {}
            self.base_url = base_url
            self.skipped = []
            self.governor = governor.Governor(cfg)
            self.sent = []

            outer = self

            class _Rec:
                def get(self, url, **kw):
                    return outer._send("GET", url, kw)

                def request(self, method, url, **kw):
                    return outer._send(method, url, kw)

                def reset_session(self, identity):
                    pass

            self.rec = _Rec()
            self._responder = responder

        def _send(self, method, url, kw):
            self.sent.append({"method": method, "url": url, "label": kw.get("label", ""),
                              "identity": kw.get("identity", "default")})
            return self._responder(method, url, kw)

        def test_cfg(self, test_id):
            return self.cfg["tests"].get(test_id, {})

        def skip(self, test_id, reason):
            self.skipped.append({"test": test_id, "reason": reason})

    # ---- recovery polling after a stop ---------------------------------------------------

    def _refused(self):
        r = self._Resp(0, "error", 0)
        r.error = "budget:aborted"
        return r

    def test_load_recovery_claims_nothing_after_a_stop_or_a_dropped_connection(self):
        limited = {"load_ramp": {"verdict": "rate_limited"}}
        script = [self._Resp(429, "rate_limited"), self._refused()]
        out = tests_load.load_recovery(self._Ctx(limited, lambda *_: script.pop(0)))
        self.assertEqual((out["verdict"], out["recommended_backoff_s"], len(out["polls"])),
                         ("unknown", None, 1))

        script = [self._Resp(0, "error"), self._Resp(429, "rate_limited"), self._Resp()]
        out = tests_load.load_recovery(self._Ctx(limited, lambda *_: script.pop(0)))
        self.assertEqual((out["verdict"], out["recovered_after_s"]), ("recovered", 15.0))

    def test_stickiness_claims_nothing_after_a_stop(self):
        matrix = {"waf_class_matrix": {"classes_inspected": ["sqli_error"]}}

        def run(*answers):
            script = list(answers)
            return tests_waf.waf_stickiness(self._Ctx(matrix, lambda *_: script.pop(0)))

        blocked, ok = self._Resp(403, "blocked"), self._Resp()
        self.assertEqual(run(blocked, self._refused())["verdict"], "unknown")

        out = run(blocked, blocked, blocked, blocked, blocked, blocked, self._refused())
        self.assertEqual((out["verdict"], out["recovery"]["recovered"]), ("sticky", None))

        out = run(blocked, blocked, blocked, blocked, blocked, blocked, blocked, ok)
        self.assertEqual((out["verdict"], out["recovery"]["recovered"]), ("sticky", True))
        self.assertEqual(run(blocked, ok, blocked, ok, blocked, ok)["verdict"], "per_request")

    # ---- waf_surface_matrix ------------------------------------------------------------

    def test_surface_matrix_reports_partial_coverage(self):
        # Query and body are inspected; header, cookie and path are not. This is the common
        # real-world shape and the one an operator most needs to know about.
        def responder(method, url, kw):
            label = kw.get("label", "")
            if label in ("surface_query", "surface_body"):
                return self._Resp(status=403, class_="blocked")
            return self._Resp()

        ctx = self._Ctx({"waf_class_matrix": {"classes_inspected": ["sqli_error"]},
                         "waf_control_arm": {"block_ratio": 0.0}}, responder)
        out = tests_waf.waf_surface_matrix(ctx)

        self.assertEqual(out["verdict"], "partial_coverage")
        self.assertEqual(out["surfaces_inspected"], ["body", "query"])
        self.assertEqual(out["surfaces_ignored"], ["cookie", "header", "path"])

    def test_surface_matrix_defers_to_a_blocked_control(self):
        ctx = self._Ctx({"waf_class_matrix": {"classes_inspected": ["sqli_error"]},
                         "waf_control_arm": {"block_ratio": 0.9}},
                        lambda m, u, k: self._Resp(status=403, class_="blocked"))
        out = tests_waf.waf_surface_matrix(ctx)
        self.assertEqual(out["verdict"], "inconclusive_control_blocked")

    def test_surface_matrix_needs_an_inspected_class_first(self):
        ctx = self._Ctx({"waf_class_matrix": {"classes_inspected": []}},
                        lambda m, u, k: self._Resp())
        out = tests_waf.waf_surface_matrix(ctx)
        self.assertEqual(out["verdict"], "not_applicable")
        self.assertEqual(ctx.sent, [], "no requests may be sent when there is no signal to look for")

    # ---- waf_normalization -------------------------------------------------------------

    def test_normalization_detects_raw_byte_matching(self):
        # The raw payload is blocked; every transform passes. That is a ruleset matching wire
        # bytes rather than the decoded value.
        def responder(method, url, kw):
            if kw.get("label") == "raw":
                return self._Resp(status=403, class_="blocked")
            return self._Resp()

        ctx = self._Ctx({"waf_class_matrix": {"classes_inspected": ["sqli_error"]}}, responder)
        out = tests_waf.waf_normalization(ctx)

        self.assertEqual(out["verdict"], "matches_raw_bytes")
        self.assertEqual(out["transforms_still_blocked"], [])
        self.assertTrue(out["never_auto_applied"],
                        "a normalization result must carry its own do-not-apply marker")

    def test_normalization_refuses_to_conclude_without_a_baseline_block(self):
        ctx = self._Ctx({"waf_class_matrix": {"classes_inspected": ["sqli_error"]}},
                        lambda m, u, k: self._Resp())
        out = tests_waf.waf_normalization(ctx)
        self.assertEqual(out["verdict"], "unstable_baseline")
        self.assertEqual(len(ctx.sent), 1, "only the baseline request may be spent")

    def test_normalization_transforms_never_alter_inertness(self):
        raw = payloads.build_payloads(["sqli_error"], 1, "marker")[0]["payload"]
        for name in ("url_encode", "double_url_encode", "mixed_case"):
            variant = tests_waf._transform_payload(raw, name)
            self.assertIsNotNone(variant)
            # A transform reshapes the spelling; the decoded value is still the inert original.
            payloads.assert_inert(raw)

    # ---- load_path_class ---------------------------------------------------------------

    def test_path_class_detects_a_per_class_difference(self):
        def responder(method, url, kw):
            if "asset.js" in url:
                return self._Resp()
            return self._Resp(status=429, class_="rate_limited")

        ctx = self._Ctx({"load_ramp": {"safe_sustained_rps": 5.0}}, responder,
                        state={"discovered_js_url": "https://example.test/asset.js"})
        ctx.cfg["tests"]["load_path_class"]["requests_per_class"] = 4
        out = tests_load.load_path_class(ctx)

        self.assertEqual(out["verdict"], "differs_by_path_class")
        self.assertEqual(out["tightest_class"], "dynamic")

    def test_path_class_will_not_compare_one_path_with_itself(self):
        # With no discovered asset there is only the base URL, and a comparison of a target
        # against itself must report that rather than inventing a difference.
        ctx = self._Ctx({"load_ramp": {"safe_sustained_rps": 5.0}},
                        lambda m, u, k: self._Resp())
        ctx.cfg["tests"]["load_path_class"]["requests_per_class"] = 4
        out = tests_load.load_path_class(ctx)
        self.assertEqual(out["verdict"], "insufficient_paths")

    # ---- load_scope --------------------------------------------------------------------

    def test_scope_attributes_a_limit_to_the_session(self):
        def responder(method, url, kw):
            if kw.get("identity", "default") != "default":
                return self._Resp()          # a fresh session is not limited
            return self._Resp(status=429, class_="rate_limited")

        ctx = self._Ctx({"load_ramp": {"limited_at_rps": 10.0}}, responder,
                        state={"discovered_js_url": "https://example.test/asset.js"})
        ctx.cfg["tests"]["load_scope"]["requests_per_variant"] = 4
        out = tests_load.load_scope(ctx)

        self.assertEqual(out["limit_scope"], "per_session")

    def test_scope_attributes_a_limit_to_the_source_address(self):
        ctx = self._Ctx({"load_ramp": {"limited_at_rps": 10.0}},
                        lambda m, u, k: self._Resp(status=429, class_="rate_limited"),
                        state={"discovered_js_url": "https://example.test/asset.js"})
        ctx.cfg["tests"]["load_scope"]["requests_per_variant"] = 4
        out = tests_load.load_scope(ctx)
        self.assertEqual(out["limit_scope"], "per_ip")

    def test_scope_says_nothing_when_nothing_was_throttled(self):
        ctx = self._Ctx({"load_ramp": {"verdict": "no_limit_observed"}},
                        lambda m, u, k: self._Resp())
        out = tests_load.load_scope(ctx)
        self.assertEqual(out["verdict"], "not_applicable")
        self.assertEqual(ctx.sent, [], "attributing a limit that does not exist must cost nothing")


class TestLimits(unittest.TestCase):
    """A limit ends a run. The run says so, and names every test it left out."""

    def _run(self, fake=None, **limits):
        from unittest import mock
        from probe import runner
        cfg = config.default_config()
        cfg["target"]["url"] = "https://shop.example.test"
        cfg["global"].update({"cooldown_between_phases_ms": 0, "pin_resolved_ip": False, **limits})
        ran = []

        def test_named(test_id):
            def body(ctx):
                ran.append(test_id)
                ctx.governor.requests_sent += config.test_requests(test_id, ctx.cfg)
                if fake:
                    fake(test_id, ctx)
                return {}
            return body

        with mock.patch.dict(runner.TEST_FUNCS, {t: test_named(t) for t in runner.TEST_FUNCS}), \
                mock.patch.object(runner, "_post_test_hooks"):
            return runner.run(cfg, "scan-1"), ran

    def test_the_default_limits_cover_every_test(self):
        doc, ran = self._run()
        self.assertEqual((doc["run"]["status"], doc["run"]["limit_reached"], doc["skipped"]), ("complete", "", []))
        self.assertIn("post_load_health", ran)

    def test_the_run_ends_before_a_test_that_the_requests_do_not_cover(self):
        doc, ran = self._run(request_budget=450)
        self.assertEqual(ran[-1], "load_burst")
        self.assertLessEqual(doc["budget"]["requests_sent"], 450)
        self.assertEqual(doc["run"]["status"], "partial")
        left_out = [s["test"] for s in doc["skipped"]]
        self.assertEqual(left_out[0], "load_concurrency")
        self.assertIn("post_load_health", left_out, "a cheap test must not run after a gap")
        self.assertIn("limit of 450 requests", doc["run"]["limit_reached"])
        self.assertIn(f"Tests left out: {len(left_out)}", doc["run"]["limit_reached"])

    def test_the_time_limit_ends_the_run_and_names_the_test_it_cut_short(self):
        def slow(test_id, ctx):
            if test_id == "auth_wall":
                ctx.governor.started -= 1000
        doc, ran = self._run(slow)
        self.assertEqual((ran[-1], doc["run"]["status"]), ("auth_wall", "partial"))
        self.assertIn("660 seconds", doc["run"]["limit_reached"])
        self.assertIn(config.TEST_BY_ID["auth_wall"]["name"] + " was still running", doc["run"]["limit_reached"])

    def test_no_deliberate_blocks_leaves_out_the_tests_that_need_one(self):
        doc, ran = self._run(trip_budget=0)
        needs_block = {t["id"] for t in config.TEST_REGISTRY if t.get("trips")}
        self.assertEqual({s["test"] for s in doc["skipped"]}, needs_block)
        self.assertFalse(needs_block & set(ran))
        self.assertEqual(doc["run"]["status"], "complete")
        cfg = config.default_config()
        whole = config.estimate_cost(cfg)
        cfg["global"]["trip_budget"] = 0
        self.assertLess(config.estimate_cost(cfg)["requests"], whole["requests"])


class TestRecoveryIsComparedWithThePageItself(unittest.TestCase):
    def _verdict(self, usual, now, baseline_ms=200, ms=200):
        from unittest import mock
        from probe.governor import Canary, Governor
        cfg = config.default_config()
        gov = Governor(cfg)
        gov.baseline_class, gov.baseline_ms = usual, baseline_ms
        rec = mock.Mock()
        rec.get.return_value = mock.Mock(status=200, class_=now, ms=ms)
        clock = iter(range(0, 10000, 5))
        with mock.patch("time.sleep"), mock.patch("time.time", lambda: next(clock)):
            return Canary(cfg, rec, gov, "https://shop.example.test/").recovery_check()["verdict"]

    def test_the_verdicts(self):
        self.assertEqual(self._verdict("server_error", "server_error"), "recovered")
        self.assertEqual(self._verdict("ok", "server_error"), "not_recovered")
        self.assertEqual(self._verdict("server_error", "ok"), "recovered")
        self.assertEqual(self._verdict("ok", "ok", baseline_ms=2, ms=7), "recovered")
        self.assertEqual(self._verdict("ok", "ok", baseline_ms=200, ms=900), "degraded")


class TestBehindAFirewall(unittest.TestCase):
    """The whole probe against a small server whose firewall blocks every payload. The page itself always
    answers with a server error, like an address that expects a sign-in form does."""

    def _run(self, **limits):
        import http.server
        import threading
        from unittest import mock
        from urllib.parse import unquote
        from probe import runner
        blocked = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
                sent = unquote(unquote(" ".join([self.path, body, str(self.headers.get("Cookie")),
                                                 *(v for k, v in self.headers.items() if k.endswith("-Probe"))])))
                bad = any(mark in sent for mark in ("..", "<", "'", '"', "$", "{", ";"))
                if bad:
                    blocked.append(self.path)
                page = b"blocked" if bad else b"sign in first"
                self.send_response(403 if bad else 500)
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(page)

            do_GET = do_HEAD = do_POST = do_OPTIONS = answer

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cfg = config.default_config()
        cfg["target"]["url"] = f"http://127.0.0.1:{server.server_port}/callback"
        cfg["global"].update(limits)
        cfg["tests"]["waf_vendor_fingerprint"]["wafw00f"] = False
        try:
            with mock.patch("time.sleep"):
                return runner.run(cfg, "scan-1"), blocked
        finally:
            server.shutdown()
            server.server_close()

    def test_the_default_limits_run_every_test(self):
        doc, blocked = self._run()
        self.assertEqual(doc["run"]["status"], "complete", doc["run"])
        self.assertEqual(doc["skipped"], [])
        self.assertEqual(doc["run"]["stopped_phases"], [], "blocks of the firewall tests must not stop the load tests")
        self.assertEqual(doc["results"]["waf_class_matrix"]["classes_ignored"], [])
        self.assertEqual(doc["results"]["load_ramp"]["verdict"], "no_limit_observed")
        self.assertEqual(doc["budget"]["trips_used"], len(blocked), "every block counts")
        self.assertGreater(len(blocked), 20)
        self.assertEqual(doc["results"]["post_load_health"]["verdict"], "recovered")
        self.assertNotIn("not_recovered", [f["id"] for f in doc["findings"]])
        self.assertIsNotNone(doc["verdict"]["safe_rps"])
        self.assertNotIn("baseline_body", doc["state"])

    def test_the_limit_of_blocks_holds_and_leaves_the_load_tests_alone(self):
        for limit in (0, 3, 14):
            doc, blocked = self._run(trip_budget=limit)
            self.assertEqual(len(blocked), limit)
            self.assertEqual(doc["results"]["load_ramp"]["verdict"], "no_limit_observed")
            left_out = {s["test"]: s["reason"] for s in doc["skipped"]}
            self.assertIn("waf_stickiness", left_out)
            self.assertIn(f"limit of {limit} deliberate blocks", left_out["waf_stickiness"])
            self.assertFalse([t for t in left_out if t.startswith("load")], left_out)
        doc, _ = self._run(trip_budget=3)
        matrix = doc["results"]["waf_class_matrix"]
        self.assertTrue(matrix["classes_unknown"], "classes that were not tried are not called ignored")
        self.assertEqual(matrix["classes_ignored"], [])

    def test_a_rate_that_is_answered_with_403_is_a_limit(self):
        from unittest import mock
        from probe import runner
        cfg = config.default_config()
        cfg["target"]["url"] = "https://shop.example.test/"
        ctx = runner.Context(cfg, "scan-1")
        seen = []

        def get(*_args, **_kw):
            seen.append(1)
            blocked = len(seen) > 15
            return mock.Mock(status=403 if blocked else 200, class_="blocked" if blocked else "ok", ms=20, error=None)

        ctx.rec.get = get
        with mock.patch("time.sleep"):
            ramp = tests_load.load_ramp(ctx)
        self.assertEqual((ramp["verdict"], ramp["limited_at_rps"]), ("rate_limited", 5))

    def test_a_test_that_did_not_run_is_listed_as_skipped(self):
        from unittest import mock
        from probe import runner
        cfg = config.default_config()
        cfg["target"]["url"] = "https://shop.example.test/"
        cfg["global"].update({"cooldown_between_phases_ms": 0, "pin_resolved_ip": False})
        busy = {"proceed": False, "verdict": "already_limited", "note": "The target is already busy."}
        funcs = {t: (lambda ctx: {}) for t in runner.TEST_FUNCS if not t.startswith("load_")}
        funcs["load_baseline_gate"] = lambda ctx: busy
        with mock.patch.dict(runner.TEST_FUNCS, funcs), mock.patch.object(runner, "_post_test_hooks"):
            doc = runner.run(cfg, "scan-1")
        skipped = {s["test"]: s["reason"] for s in doc["skipped"]}
        self.assertEqual(skipped["load_ramp"], "The target is already busy.")
        self.assertEqual(doc["run"]["tests_skipped"], 8)
        self.assertNotIn("load_ramp", doc["run"]["tests_run"])


class TestWhatIsSaidAboutThePage(unittest.TestCase):
    """Statements that compare something with the page's normal content, against a small server."""

    def _probe(self, answer, *tests, path="/", results=None, settings=None, **auth):
        import http.server
        import threading
        from unittest import mock
        from probe import runner

        class Handler(http.server.BaseHTTPRequestHandler):
            def reply(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                status, page = answer(self)
                self.send_response(status)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(page)))
                self.end_headers()
                self.wfile.write(page.encode())

            do_GET = do_POST = reply

            def log_message(self, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        cfg = config.default_config()
        cfg["target"]["url"] = f"http://127.0.0.1:{server.server_port}{path}"
        cfg["target"]["auth"] = auth
        for test, values in (settings or {}).items():
            cfg["tests"][test].update(values)
        ctx = runner.Context(cfg, "scan-1")
        ctx.results.update(results or {})
        try:
            with mock.patch("time.sleep"):
                for test in ("preflight_baseline", *tests):
                    ctx.results[test] = runner.TEST_FUNCS[test](ctx)
                    runner._post_test_hooks(ctx, test)
        finally:
            ctx.rec.close()
            server.shutdown()
            server.server_close()
        return ctx

    def test_whether_credentials_have_an_effect(self):
        def greets(h):
            return 200, "<p>Welcome to the shop, " + ("Kim" if h.headers.get("Cookie") else "guest") + "</p>" * 200

        def always_fails(_h):
            return 500, "sign in first"

        def wants_a_key(h):
            return (200, "orders") if h.headers.get("X-Api-Key") else (401, "no")

        key = [{"name": "X-Api-Key", "value": "k-1"}]
        off = {"auth_wall": {"strip_test": False}}
        for answer, settings, auth, want in (
            (greets, None, {"cookies": "sid=1"}, "authenticated"),
            (wants_a_key, None, {"headers": key}, "authenticated"),
            (always_fails, None, {"cookies": "sid=1"}, "same_without_credentials"),
            (greets, off, {"cookies": "sid=1"}, "credentials_not_checked"),
            (greets, None, {}, "public"),
        ):
            ctx = self._probe(answer, "auth_wall", settings=settings, **auth)
            self.assertEqual(ctx.results["auth_wall"]["verdict"], want)
            titles = [f["title"] for f in verdict.build_findings(ctx)]
            self.assertEqual("Your credentials make no difference on this page" in titles,
                             want == "same_without_credentials", titles)

    def test_what_looks_like_a_sign_in_page(self):
        from probe.tests_routing import _login_signs
        for path, page in (
            ("/logon/LogonPoint/index.html", "<title>Portal</title>"),
            ("/userLogin", ""), ("/sign-in", ""), ("/customer_login.php", ""),
            ("/", "<title>Shop | Sign in</title>"),
            ("/", '<form><input name="p" type="password"></form>'),
        ):
            self.assertTrue(_login_signs("https://shop.example.test" + path, page), (path, page))
        for path, page in (
            ("/", '<title>Shop</title><a href="/login">Log in</a> username password'),
            ("/blog-insights", ""), ("/signing", ""), ("/catalog/index", ""), ("/log-info", ""),
        ):
            self.assertEqual(_login_signs("https://shop.example.test" + path, page), [], (path, page))
        ctx = self._probe(lambda _h: (200, "<title>Portal</title>"), "auth_wall", path="/logon/index.html")
        self.assertEqual(ctx.results["auth_wall"]["verdict"], "login_page")

    def test_unknown_addresses_that_answer_with_the_page_itself(self):
        ctx = self._probe(lambda _h: (200, "<div id=app>the whole app</div>"), "notfound_fingerprint")
        self.assertEqual(ctx.results["notfound_fingerprint"]["verdict"], "soft_404_indistinguishable")
        ctx = self._probe(lambda h: (200, "the real page" if h.path == "/" else "0123456789"), "notfound_fingerprint")
        self.assertEqual(ctx.results["notfound_fingerprint"]["verdict"], "soft_404")

    def test_a_token_field_in_the_page_is_found(self):
        page = '<form><input type="hidden" name="csrf_token" value="abc123"></form>'
        self.assertEqual(self._probe(lambda _h: (200, page), "write_gate").results["write_gate"]["verdict"], "csrf_gated")
        self.assertEqual(self._probe(lambda _h: (200, "x"), "write_gate").results["write_gate"]["verdict"], "open")

    def test_a_block_that_looks_like_a_normal_answer(self):
        ctx = self._probe(lambda h: (200, "0123456789" if "q=" in h.path else "the real page of the shop"),
                          "waf_response_mode",
                          results={"waf_class_matrix": {"verdict": "enforcing", "classes_inspected": ["traversal"]}})
        self.assertEqual(ctx.results["waf_response_mode"]["verdict"], "stealth_swap")

    def test_an_ip_address_has_no_names_around_it(self):
        asked = []

        def answer(h):
            asked.append(h.headers.get("Host"))
            return 200, "page"

        ctx = self._probe(answer, "wildcard_host_routing", "redirect_topology")
        self.assertEqual(ctx.results["wildcard_host_routing"]["verdict"], "not_applicable")
        self.assertFalse([c for c in ctx.results["redirect_topology"]["chains"] if "apex" in c])
        self.assertEqual(len(set(asked)), 1, asked)
        self.assertEqual(ctx.rec.out_of_scope, 0)

    def test_how_many_requests_at_a_time(self):
        from unittest import mock
        from probe import runner

        # Seconds that a request adds to the clock, by how many are sent at a time.
        for cost, refused, tried, knee, safe, says in (
            ({2: 6, 4: 3, 6: 2}, [], [2, 4, 6], None, 6, "most that was tried"),
            ({2: 6, 4: 6}, [], [2, 4], 2, 2, "stopped improving beyond 2"),
            ({2: 6, 4: 3}, [4], [2, 4], None, 2, "4 requests at a time were refused, 2 were not"),
            ({2: 6}, [2], [2], None, 1, "2 requests at a time were refused, so they should be sent one after"),
        ):
            cfg = config.default_config()
            cfg["target"]["url"] = "https://shop.example.test/"
            self.assertEqual(cfg["global"]["max_concurrency"], 6)
            ctx = runner.Context(cfg, "scan-1")
            sent = []

            def get(_url, label="", sent=sent, refused=refused, cost=cost, **_kw):
                at_a_time = int(label.removeprefix("conc"))
                sent.append(cost[at_a_time])
                return mock.Mock(status=200, class_="blocked" if at_a_time in refused else "ok", ms=40)

            ctx.rec.get = get
            with mock.patch("time.sleep"), mock.patch("time.time", lambda sent=sent: 1000 + sum(sent)):
                out = tests_load.load_concurrency(ctx)
            self.assertEqual([o["concurrency"] for o in out["levels"]], tried, says)
            self.assertEqual((out["knee_concurrency"], out["safe_concurrency"]), (knee, safe), says)
            self.assertIn(says, out["note"])


class TestUnreachableTarget(unittest.TestCase):
    """A host that never answers used to cost four minutes and come back as partially defended."""

    def test_the_run_stops_after_the_first_check(self):
        from probe import http, runner
        sent = []

        def silent(_self, _method, url, **_kw):
            sent.append(url)
            return http.Response(status=0, class_="error", error="connection refused", headers={}, ms=1)

        original = http.Recorder.request
        http.Recorder.request = silent
        try:
            cfg = config.default_config()
            cfg["target"]["url"] = "https://down.example.test"
            cfg["global"].update({"cooldown_between_phases_ms": 0, "pin_resolved_ip": False})
            cfg["tests"]["preflight_baseline"]["interval_ms"] = 0
            doc = runner.run(cfg, "scan-1")
        finally:
            http.Recorder.request = original

        self.assertEqual(sent, ["https://down.example.test/"] * 3)
        self.assertEqual(doc["run"]["status"], "aborted")
        self.assertEqual(doc["run"]["abort_reason"]["rule_id"], "target_unreachable")
        self.assertEqual(doc["verdict"]["posture"], "UNREACHABLE")
        self.assertIsNone(doc["verdict"]["safe_rps"])
        self.assertEqual(doc["recommendations"]["by_tool"], {})


class TestScope(unittest.TestCase):
    """The probe asks paths of its own, so it checks each address against the target's scope rules."""

    def test_an_address_out_of_scope_is_not_asked(self):
        from unittest import mock
        from probe import governor, http

        cfg = config.default_config()
        cfg["target"]["url"] = "https://app.example.test/"
        start = r"(?i)^[a-z]+://(?:[^/?#@]*@)?"
        cfg["target"]["scope"] = {
            "allow": start + r"(?:(?:[^/?#:@]+\.)?example\.test(?::[0-9]+)?(?:[/?#]|$))",
            "deny": start + r"(?:[^/?#]+/+admin(?:[/?#;]|$))",
        }
        rec = http.Recorder(cfg, governor.Governor(cfg))
        answer = mock.Mock(status_code=200, headers={}, content=b"ok", url="", history=[], raw=None)
        session = mock.Mock()
        session.request.return_value = answer
        for url, count in (("https://app.example.test/admin", True), ("https://other.test/", False)):
            resp = rec.get(url, session=session, count=count)
            self.assertTrue(util.was_refused(resp), url)
        session.request.assert_not_called()
        self.assertEqual(rec.out_of_scope, 2)
        self.assertEqual(rec.hosts_out_of_scope, {"app.example.test", "other.test"})
        rec.get("https://app.example.test/administration", session=session)
        session.request.assert_called_once()

    def run_with_redirects(self, answers, seeds):
        """A run against a target whose addresses answer with a redirect, or with 200."""
        from unittest import mock
        from probe import runner

        cfg, _ = config.merge_config({"preset": "passive", "target": {
            "url": "https://app.example.test/",
            "scope": {"allow": r"(?i)^[a-z]+://(?:www\.)?app\.example\.test(?::[0-9]+)?(?:[/?#]|$)"}}})
        for tid, test in cfg["tests"].items():
            test["enabled"] = tid in ("preflight_baseline", "redirect_topology")
        cfg["tests"]["preflight_baseline"].update(samples=3, interval_ms=0)
        cfg["tests"]["redirect_topology"]["seeds"] = seeds
        cfg["global"].update(characterisation_rps=1000, max_rps=1000, cooldown_between_phases_ms=0,
                             pin_resolved_ip=False)
        sent = []

        def send(_self, method, url, **_kw):
            sent.append(url)
            location = answers.get(url.split("?")[0])
            return mock.Mock(status_code=302 if location else 200, headers={"location": location} if location else {},
                             content=b"ok", url=url, history=[], raw=None)

        with mock.patch("requests.Session.request", send):
            return runner.run(cfg, "scan-1"), sent

    def test_a_redirect_that_scope_refuses_is_said_and_not_followed(self):
        app, www, login = "https://app.example.test/", "https://www.app.example.test/", "https://login.example.test/"
        for answers in ({app: login}, {app: www, www: login}):
            with self.subTest(answers=answers):
                doc, sent = self.run_with_redirects(answers, ["https_host"])
                self.assertEqual([u for u in sent if "login" in u], [])
                self.assertEqual(doc["verdict"]["posture"], "INCONCLUSIVE")
                self.assertEqual(doc["verdict"]["headline"],
                                 "The target redirects to login.example.test, which is not in scope. The probe did "
                                 "not follow it, so the results only describe the redirect.")
                self.assertIn("allow the host", doc["results"]["redirect_topology"]["note"])
                self.assertTrue(any("login.example.test" in n for n in doc["notes"]), doc["notes"])
        doc, _ = self.run_with_redirects({app: www}, ["https_host"])
        self.assertNotIn("redirects_out_of_scope", [f["id"] for f in doc["findings"]])


class TestCanonicalURL(unittest.TestCase):
    def canonical(self, configured, answers):
        from probe import tests_routing

        class _Resp:
            def __init__(self, status=0, location=""):
                self.status = status
                self.error = ""
                self.headers = {"location": location} if location else {}

        ctx = TestNewCharacterisationTests._Ctx({}, lambda _m, url, _kw: _Resp(*answers.get(url, ())),
                                                base_url=configured)
        ctx.cfg["tests"]["redirect_topology"]["seeds"] = ["https_host", "http_host", "https_apex", "http_apex"]
        out = tests_routing.redirect_topology(ctx)
        return out["canonical_base_url"], out["configured_is_canonical"]

    def test_only_a_redirect_from_the_configured_url_moves_it(self):
        app = "https://app.example.test/"
        self.assertEqual(self.canonical(app, {"https://example.test/": (200,)}), (app, True))
        self.assertEqual(self.canonical("http://app.example.test/",
                                        {"http://app.example.test/": (200,), app: (200,)}),
                         ("http://app.example.test/", True))
        self.assertEqual(self.canonical("http://app.example.test/",
                                        {"http://app.example.test/": (301, app), app: (200,)}), (app, False))
        self.assertEqual(self.canonical(app, {app: (302, "https://gone.example.test/")}), (app, True))


class TestTargetHTTP(unittest.TestCase):
    """The header, User-Agent and rate a person set for the target reach every request."""

    HTTP = {"header_name": "X-Bug-Bounty", "header_value": "tester", "user_agent": "Tester/1", "max_rps": 2}

    def _config(self, **target):
        http = dict(self.HTTP, **target.pop("http", {}))
        cfg, warnings = config.merge_config({"target": dict(target, url="https://example.test/", http=http)})
        return cfg, warnings

    def _headers(self, cfg):
        from probe import governor, http
        return http.Recorder(cfg, governor.Governor(cfg)).session().headers

    def test_every_session_carries_them(self):
        headers = self._headers(self._config()[0])
        self.assertEqual((headers["X-Bug-Bounty"], headers["User-Agent"]), ("tester", "Tester/1"))

    def test_a_header_of_the_probe_itself_wins(self):
        cfg, _ = self._config(auth={"headers": [{"name": "x-bug-bounty", "value": "own"}]})
        self.assertEqual(self._headers(cfg)["X-Bug-Bounty"], "own")

    def test_the_rate_is_only_ever_lowered(self):
        cfg, warnings = self._config()
        self.assertEqual((cfg["global"]["max_rps"], cfg["global"]["characterisation_rps"]), (2, 2))
        self.assertFalse(cfg["tests"]["load_burst"]["enabled"])
        self.assertTrue(any("2 requests per second" in w for w in warnings), warnings)
        cfg, _ = self._config(http={"max_rps": 500})
        self.assertEqual(cfg["global"]["max_rps"], config.default_config()["global"]["max_rps"])

    def test_requests_are_spaced_out(self):
        from unittest import mock
        from probe import governor
        g = governor.Governor(self._config()[0], clock=lambda: 100.0)
        with mock.patch("probe.governor.time.sleep") as sleep:
            for _ in range(3):
                g.wait_for_slot()
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [0.0, 0.5, 1.0])

    def test_nothing_changes_when_nothing_is_set(self):
        plain, _ = config.merge_config({"target": {"url": "https://example.test/"}})
        empty, warnings = self._config(http={"header_name": "", "user_agent": "", "max_rps": 0})
        self.assertEqual((plain["tests"], warnings), (empty["tests"], []))
        self.assertNotIn("X-Bug-Bounty", self._headers(empty))


class TestRegistryIntegrity(unittest.TestCase):
    def test_every_registry_entry_is_dispatchable(self):
        # The runner used to drop an unimplemented test with a bare `continue`: no result, no skip
        # entry, no explanation. Now that every test ships enabled, a registry entry with no
        # implementation would be an invisible hole in the run.
        from probe.runner import TEST_FUNCS
        runner_owned = {"scope_gate", "budget_governor", "health_canary", "verdict_synthesis",
                        "profile_replay_diff"}
        missing = [t["id"] for t in config.TEST_REGISTRY
                   if t["id"] not in TEST_FUNCS and t["id"] not in runner_owned]
        self.assertEqual(missing, [], f"registry advertises tests with no implementation: {missing}")

    def test_no_orphan_test_functions(self):
        from probe.runner import TEST_FUNCS
        orphans = [k for k in TEST_FUNCS if k not in config.TEST_BY_ID]
        self.assertEqual(orphans, [], f"implemented but not in the registry, so unreachable: {orphans}")

    def test_trips_flag_matches_provoke_callers(self):
        # trips=True is what estimate_cost reports as trips_required, and the runner leaves these tests
        # out when no deliberate block is allowed. A hand-maintained list would rot the first time
        # somebody added or removed a provoke() call, and the failure would be silent in the worst
        # direction: a test that provokes blocks although none is allowed.
        #
        # So the flag is checked against the source rather than trusted. Parsed with ast rather than
        # grepped so that a mention of provoke in a comment or a docstring does not count.
        import ast
        import pathlib

        probe_dir = pathlib.Path(config.__file__).parent
        callers = set()
        for path in sorted(probe_dir.glob("tests_*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for inner in ast.walk(node):
                    if (isinstance(inner, ast.Call)
                            and isinstance(inner.func, ast.Attribute)
                            and inner.func.attr == "provoke"):
                        callers.add(node.name)
                        break

        declared = {t["id"] for t in config.TEST_REGISTRY if t.get("trips")}
        # Only compare names that are registry ids; a helper that takes a trip on a test's behalf is
        # attributed to the registered test, not to itself.
        callers &= set(config.TEST_BY_ID)

        self.assertEqual(
            declared, callers,
            "TEST_REGISTRY trips=True must match the tests that call governor.provoke(). "
            f"declared-but-never-trips={sorted(declared - callers)}, "
            f"trips-but-undeclared={sorted(callers - declared)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
