"""Standalone zero-dependency unit tests for nsa-safe-harbor."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import nsa_safe_harbor as nsh

ROOT = Path(__file__).resolve().parent
SAMPLE_835 = ROOT / "examples" / "sample_x12_835_synthetic_phi.edi"


class NsaSafeHarborTests(unittest.TestCase):
    def test_standalone_stdlib_only_and_auditable_size(self) -> None:
        src = (ROOT / "nsa_safe_harbor.py").read_text(encoding="utf-8")
        self.assertNotIn("sovereign" + "_core", src)
        self.assertNotIn("/" + "Users/", src)
        # HIPAA Compliance Officers should be able to audit the entire file in 2 minutes
        line_count = len(src.splitlines())
        self.assertLessEqual(line_count, 360, f"Unexpected bloat: {line_count} lines")

    def test_17_restricted_zip3_and_age_over_89_safe_harbor_rules(self) -> None:
        self.assertEqual(len(nsh.HIPAA_RESTRICTED_ZIP3), 17)
        for z in ("03601", "05902", "06320", "10280", "20301", "55604", "69201", "79015",
                  "82190", "82301", "83001", "83101", "87801", "87901", "88401", "89011", "89301"):
            self.assertEqual(nsh.safe_harbor_zip3(z), "000", f"Restricted ZIP {z} must map to 000")
        self.assertEqual(nsh.safe_harbor_zip3("10019-4412"), "100")
        self.assertEqual(nsh.safe_harbor_zip3("14202"), "142")

        self.assertEqual(nsh.safe_harbor_dob("19300511", reference_year=2026), "AGE90PLUS")
        self.assertEqual(nsh.safe_harbor_dob("19360101", reference_year=2026), "AGE90PLUS")
        self.assertEqual(nsh.safe_harbor_dob("19370101", reference_year=2026), "1937")
        self.assertEqual(nsh.safe_harbor_dob("19840922", reference_year=2026), "1984")

    def test_sample_835_strips_all_phi_and_preserves_rcm_revenue_signals(self) -> None:
        raw = SAMPLE_835.read_text(encoding="utf-8")
        res = nsh.deidentify_edi(raw, salt=b"fixed-unit-test-salt")
        scrubbed = res["deidentified_edi"]
        self.assertTrue(res["audit"]["passed"], res["audit"]["leaks_found"])
        self.assertFalse(res["audit"]["baa_required"])
        self.assertEqual(res["audit"]["safe_harbor_cfr"], "45 CFR §164.514(b)(2)")
        self.assertGreater(res["total_stripped"], 40)

        # Zero synthetic PHI may survive in scrubbed output
        forbidden_phi = [
            "VALENZUELA", "MARIA", "KOWALSKI", "ARTHUR", "PATEL", "DEVON", "CHEN", "EVELYN",
            "900-12-3456", "900-34-7890", "900-56-1122", "900-78-3344",
            "UHC99881122", "MRN-774411", "742 EVERGREEN TERRACE", "CHARLESTOWN",
            "03601", "10019-4412", "19300511", "19840922",
            "212-555-0194", "maria.synthetic@example.invalid",
            "https://patient.example.invalid/case/101", "192.0.2.44",
            "20261104", "20261108", "9988776655", "CLM-NY-99285-001",
        ]
        for token in forbidden_phi:
            self.assertNotIn(token, scrubbed, f"Residual PHI found: {token}")

        # Safe Harbor transformations verified
        self.assertIn("N4**NH*000~", scrubbed)
        self.assertIn("N4**NY*100~", scrubbed)
        self.assertIn("DMG*Y*AGE90PLUS*F~", scrubbed)
        self.assertIn("DMG*Y*1984*M~", scrubbed)
        self.assertIn("PLAN_ERISA_ASO_", scrubbed)

        # Essential non-PHI RCM & NSA-IDR fields preserved verbatim
        for preserved in (
            "1234567893", "134567890", "N4*NEW YORK*NY*10022~",
            "SVC*HC:99285:26*1650.00*240.00**1~",
            "SVC*HC:00790:AA*2450.00*360.00**1~",
            "CAS*CO*45*1335.00~", "CAS*CO*253*1900.00~",
            "AMT*B6*315.00~", "LQ*HE*N830~", "LQ*HE*N859~", "LQ*HE*N871~", "LQ*HE*N872~",
            "SH_CLM_", "SH_LN_",
        ):
            self.assertIn(preserved, scrubbed, f"Missing preserved RCM field: {preserved}")

    def test_deterministic_hmac_join_keys_across_837p_and_835(self) -> None:
        s837 = (
            "ST*837*0001~\n"
            "NM1*85*2*METRO ER PC*****XX*1234567893~\n"
            "NM1*IL*1*DOE*JANE***MI*MEM12345~\n"
            "CLM*ACCT-442211*1650.00***23:B:1~\n"
            "SV1*HC:99285:26*1650.00*UN*1~\n"
            "REF*6R*LINE-JOIN-99~\n"
            "SE*7*0001~\n"
        )
        s835 = (
            "ST*835*0001~\n"
            "CLP*ACCT-442211*1*1650.00*240.00*75.00*CI*ICN555*23~\n"
            "NM1*QC*1*DOE*JANE***MI*MEM12345~\n"
            "SVC*HC:99285:26*1650.00*240.00**1~\n"
            "REF*6R*LINE-JOIN-99~\n"
            "SE*6*0001~\n"
        )
        salt = b"shared-session-salt"
        r837 = nsh.deidentify_edi(s837, salt=salt)["deidentified_edi"]
        r835 = nsh.deidentify_edi(s835, salt=salt)["deidentified_edi"]
        expected_clm = nsh.hmac_token("SH_CLM", "ACCT-442211", salt)
        expected_ln = nsh.hmac_token("SH_LN", "LINE-JOIN-99", salt)
        self.assertIn(f"CLM*{expected_clm}*", r837)
        self.assertIn(f"CLP*{expected_clm}*", r835)
        self.assertIn(f"REF*6R*{expected_ln}~", r837)
        self.assertIn(f"REF*6R*{expected_ln}~", r835)

    def test_post_june_2026_15_dollar_estimator_and_fee_splitting_states(self) -> None:
        raw = SAMPLE_835.read_text(encoding="utf-8")
        sh = nsh.deidentify_edi(raw, salt=b"est-salt")
        est = nsh.estimate_post_june_2026_idr(sh["deidentified_edi"])

        self.assertEqual(est["provider_npi"], "1234567893")
        self.assertEqual(est["provider_tin"], "134567890")
        self.assertEqual(est["provider_state"], "NY")
        self.assertEqual(est["federal_admin_fee_usd"], 15.0)
        self.assertEqual(est["max_batch_items_cap"], 50)
        # 4 eligible commercial ERISA NSA lines (2x 99285:26 + 2x 00790:AA), 1 excluded Medicare (MB)
        self.assertEqual(est["total_service_lines"], 5)
        self.assertEqual(est["eligible_lines"], 4)
        self.assertEqual(est["excluded_lines"], 1)
        self.assertEqual(est["batch_count"], 2)
        self.assertGreater(est["expected_net_ev_usd"], 0.0)
        self.assertGreater(est["post_june_2026_unlock_gain_usd"], 0.0)

        # All 6 fee-splitting prohibition states must enforce FIXED_TIERED_BATCH_FEE
        for st in ("NY", "CA", "FL", "IL", "NJ", "MI"):
            e_st = nsh.estimate_post_june_2026_idr(sh["deidentified_edi"], state_override=st)
            self.assertTrue(e_st["fee_splitting_prohibited"], st)
            self.assertEqual(e_st["pricing_mode"], "FIXED_TIERED_BATCH_FEE", st)

        # Permissive state switches cleanly
        e_tx = nsh.estimate_post_june_2026_idr(sh["deidentified_edi"], state_override="TX")
        self.assertFalse(e_tx["fee_splitting_prohibited"])
        self.assertEqual(e_tx["pricing_mode"], "CONTINGENCY_NET_LIFT")

    def test_audit_fails_closed_on_unscrubbed_phi(self) -> None:
        raw = SAMPLE_835.read_text(encoding="utf-8")
        report = nsh.audit_safe_harbor(raw)
        self.assertFalse(report["passed"])
        self.assertTrue(report["baa_required"])
        self.assertGreater(len(report["leaks_found"]), 0)

    def test_cli_outputs_json_md_and_scrubbed_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_edi = Path(td) / "scrubbed.edi"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "nsa_safe_harbor.py"),
                    "--input", str(SAMPLE_835),
                    "--output", str(out_edi),
                    "--date-mode", "year_only",
                    "--format", "json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["safe_harbor"]["audit"]["passed"])
            self.assertFalse(payload["safe_harbor"]["audit"]["baa_required"])
            self.assertEqual(payload["estimator"]["provider_state"], "NY")
            written = out_edi.read_text(encoding="utf-8")
            self.assertIn("DTM*472*2026~", written)
            self.assertNotIn("VALENZUELA", written)

    def test_browser_demo_html_is_self_contained_and_zero_network(self) -> None:
        html_path = ROOT / "docs" / "index.html"
        self.assertTrue(html_path.exists())
        text = html_path.read_text(encoding="utf-8")
        self.assertIn("nsa-safe-harbor", text)
        self.assertIn("164.514(b)(2)", text)
        self.assertIn("github.com/pjrpjr/nsa-safe-harbor/issues", text)
        self.assertNotIn("fetch(", text)
        self.assertNotIn("XMLHttpRequest", text)
        self.assertNotIn("https://cdn.", text)
        self.assertNotIn("/" + "Users/", text)


if __name__ == "__main__":
    unittest.main()
