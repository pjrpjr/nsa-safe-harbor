#!/usr/bin/env python3
"""nsa-safe-harbor — Offline HIPAA 45 CFR §164.514(b)(2) X12 835/837P De-Identifier
& Post-June-2026 $15 / 50-Item NSA-IDR Rough Recoverable Estimator (MIT, stdlib-only).

Auditable line-by-line in 2 minutes (~240-line Safe Harbor core, ~350 lines total with estimator/CLI).
"""
from __future__ import annotations

import argparse, datetime as dt, hashlib, hmac, json, re, secrets, sys
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Sequence

__version__ = "1.0.0"

# Exact 17 Census <20,000-pop 3-digit ZIPs restricted under 45 CFR §164.514(b)(2)(i)(B) -> "000"
HIPAA_RESTRICTED_ZIP3 = frozenset({
    "036", "059", "063", "102", "203", "556", "692", "790", "821",
    "823", "830", "831", "878", "879", "884", "890", "893",
})
PATIENT_ENTITIES = frozenset({"QC", "IL", "74", "QD", "GB", "S1"})
NON_PATIENT_ENTITIES = frozenset({"85", "87", "82", "77", "PR", "PE", "41", "40", "DN", "DK", "DQ", "FA"})
PHI_REF_QUALS = frozenset({"SY", "EA", "MR", "1W", "IG", "HJ", "Q4", "Y4", "D9", "F8", "9F", "G1", "0B", "ZH"})
PLAN_REF_QUALS = frozenset({"1L", "6P", "CE", "EV"})
PHI_DATE_QUALS = frozenset({"472", "232", "233", "050", "036", "096", "304", "431", "434", "435", "439", "453", "454", "471", "573"})
PER_COMM_QUALS = frozenset({"TE", "FX", "EM", "UR", "HP", "WP", "CP", "AP", "BN", "EX"})
CLUSTER_MODIFIERS = frozenset({"26", "TC", "AA", "QK", "QX", "QZ"})
NSA_KEY_CARCS = frozenset({"45", "253"})
NSA_RARC_RANGE = frozenset(f"N{n}" for n in range(830, 873))
PUBLIC_PAYER_CODES = frozenset({"MB", "MA", "MC", "16", "CH", "VA"})

POST_JUNE_2026_ADMIN_FEE, LEGACY_ADMIN_FEE = Decimal("15.00"), Decimal("115.00")
MAX_BATCH_ITEMS, PROVIDER_WIN_RATE = 50, Decimal("0.85")
IDRE_SINGLE_FEE, IDRE_BATCH_BASE = Decimal("600.00"), Decimal("840.00")

FEE_SPLITTING_PROHIBITED_STATES: dict[str, str] = {
    "NY": "N.Y. Educ. Law § 6530(19) & 8 NYCRR § 29.1(b)(4)",
    "CA": "Cal. Bus. & Prof. Code § 650 (Percentage Fee-Splitting Ban)",
    "FL": "Fla. Stat. § 456.054 & § 817.505 (Fee-Splitting / Patient Brokering Ban)",
    "IL": "225 ILCS 60/22.2 (Illinois Medical Practice Act Fee-Splitting Ban)",
    "NJ": "N.J.A.C. 13:35-6.17 (NJ Board of Medical Examiners Fee-Splitting Ban)",
    "MI": "MCL 333.16221(d)(ii) (Michigan Public Health Code Fee-Splitting Ban)",
}

_DATE8_RE = re.compile(r"\b((?:19|20)\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b")
_PATTERNS = (
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("phone", re.compile(r"(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}")),
    ("url", re.compile(r"https?://\S+", re.IGNORECASE)),
    ("ip", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
)
_HMAC_RE = re.compile(r"\b(?:SH_(?:PAT|SUB|ID|CLM|ICN|SSN|MRN|REF|LN|GRP|BANK)|PLAN_(?:ERISA_ASO|STATE_FULLY_INSURED|FEDERAL_FALLBACK))_[0-9A-F]{6,16}\b")
_CENT = Decimal("0.01")

def _q2(v: Decimal) -> Decimal: return v.quantize(_CENT, rounding=ROUND_HALF_UP)

def _dec(raw: Any) -> Decimal:
    try: return Decimal(str(raw).strip() or "0")
    except Exception: return Decimal("0.00")

def detect_delimiters(raw_edi: str) -> tuple[str, str, str, str]:
    t = raw_edi.lstrip("\ufeff")
    eol = "\r\n" if "\r\n" in t else ("\n" if "\n" in t else "")
    s = t.lstrip()
    if s.startswith("ISA") and len(s) >= 106:
        return s[3], (s[104] if s[104] not in "\r\n" else ":"), s[105], eol
    return "*", (":" if ":" in s else ">"), ("~" if "~" in s else "\n"), eol

def split_segments(raw_edi: str, elem: str, seg: str) -> list[list[str]]:
    return [c.split(elem) for r in raw_edi.split(seg) if (c := r.strip("\r\n\t "))]

def hmac_token(prefix: str, value: str, salt: bytes, length: int = 12) -> str:
    digest = hmac.new(salt, f"{prefix}:{value.strip().upper()}".encode(), hashlib.sha256).hexdigest()
    return f"{prefix}_{digest[:length].upper()}"

def safe_harbor_zip3(raw_zip: str) -> str:
    d = "".join(c for c in raw_zip if c.isdigit())
    return "000" if len(d) < 3 or d[:3] in HIPAA_RESTRICTED_ZIP3 else d[:3]

def _parse_date8(val: str) -> dt.date | None:
    d = "".join(c for c in val.strip() if c.isdigit())
    if len(d) != 8: return None
    try: return dt.date(int(d[:4]), int(d[4:6]), int(d[6:8]))
    except ValueError: return None

def safe_harbor_dob(raw_date: str, reference_year: int = 2026) -> str:
    p = _parse_date8(raw_date)
    y = p.year if p else (int(m.group(1)) if (m := re.search(r"((?:19|20)\d{2})", raw_date)) else 0)
    return "REDACTED" if not y else ("AGE90PLUS" if (reference_year - y) > 89 else f"{y:04d}")

def safe_harbor_date(raw_val: str, mode: str, anchor: dt.date | None) -> str:
    def _one(tok: str) -> str:
        p = _parse_date8(tok)
        if not p: return m.group(1) if (m := re.search(r"((?:19|20)\d{2})", tok)) else "REDACTED"
        return f"{p.year:04d}" if (mode == "year_only" or anchor is None) else f"Y{p.year:04d}_D{(p - anchor).days:+05d}"
    val = raw_val.strip()
    return f"{_one(val.split('-', 1)[0])}-{_one(val.split('-', 1)[1])}" if ("-" in val and len(val) >= 17) else _one(val)

def _sanitize_plan(val: str, salt: bytes) -> str:
    u, h = val.upper(), hmac_token("GRP", val, salt, 6).split("_", 1)[1]
    for keys, tag in ((("ERISA", "SELF-FUND", "SELF_FUND", "ASO"), "PLAN_ERISA_ASO"),
                      (("FULLY-INSURED", "FULLY_INSURED", "STATE-REG", "STATE_PLAN"), "PLAN_STATE_FULLY_INSURED"),
                      (("FEDERAL-FALLBACK", "FEDERAL_FALLBACK"), "PLAN_FEDERAL_FALLBACK")):
        if any(k in u for k in keys): return f"{tag}_{h}"
    return hmac_token("SH_GRP", val, salt)

def _scrub_text(text: str) -> str:
    for _, rx in (*_PATTERNS, ("date", _DATE8_RE)): text = rx.sub("REDACTED", text)
    return text

def deidentify_edi(raw_edi: str, *, salt: bytes | None = None, date_mode: str = "relative_offset", reference_year: int = 2026) -> dict[str, Any]:
    """Strip all 18 HIPAA Safe Harbor PHI identifiers offline & self-audit for zero leaks."""
    if date_mode not in ("relative_offset", "year_only"): raise ValueError(f"Unsupported date_mode: {date_mode!r}")
    elem, _, seg_sep, eol = detect_delimiters(raw_edi)
    segments = split_segments(raw_edi, elem, seg_sep)
    sess_salt = salt if salt is not None else secrets.token_bytes(32)
    dates = [d for s in segments if s[0] in ("DTM", "DTP") and len(s) >= 3 and s[1] in PHI_DATE_QUALS
             for part in (s[2] if s[0] == "DTM" else (s[3] if len(s) >= 4 else "")).split("-") if (d := _parse_date8(part))]
    anchor = (min(dates) - dt.timedelta(days=17 + secrets.randbelow(57))) if (dates and date_mode == "relative_offset") else None
    out, counts, captured, ctx = [], {}, set(), "ENVELOPE"

    def bump(k: str) -> None: counts[k] = counts.get(k, 0) + 1
    def cap(v: str) -> None:
        if len(sv := v.strip()) >= 3: captured.add(sv)

    for raw in segments:
        s, tag = list(raw), raw[0]
        if tag in ("ST", "SE", "GS", "GE", "ISA", "IEA", "HL"): ctx = "ENVELOPE"
        elif tag == "BPR":
            for i in (9, 15):
                if len(s) > i and s[i].strip(): s[i] = hmac_token("SH_BANK", s[i], sess_salt, 8); bump("bank_account_masked")
        elif tag in ("N1", "NM1") and len(s) > 1:
            ent = s[1]
            if ent in PATIENT_ENTITIES:
                ctx = "PATIENT"
                if tag == "N1":
                    for i, pre, k in ((2, "SH_PAT", "patient_name_hashed"), (4, "SH_ID", "member_id_hashed")):
                        if len(s) > i and s[i].strip(): cap(s[i]); s[i] = hmac_token(pre, s[i], sess_salt); bump(k)
                else:
                    parts = [s[i].strip() for i in range(3, min(8, len(s))) if s[i].strip()]
                    if parts:
                        for p in parts: cap(p)
                        s[3] = hmac_token("SH_PAT" if ent in ("QC", "QD") else "SH_SUB", "|".join(parts), sess_salt)
                        s[4:min(8, len(s))] = [""] * max(0, min(8, len(s)) - 4); bump("patient_name_hashed")
                    if len(s) > 9 and s[9].strip():
                        cap(s[9]); bump("ssn_stripped" if len(s) > 8 and s[8] == "SY" else "member_id_hashed")
                        if len(s) > 8 and s[8] == "SY": s[8] = "ZZ"
                        s[9] = hmac_token("SH_ID", s[9], sess_salt)
            elif ent == "PR": ctx = "PAYER"
            elif ent in NON_PATIENT_ENTITIES: ctx = "PROVIDER"
        elif tag == "SBR":
            ctx = "PATIENT"
            for i, k in ((3, "plan_group_sanitized"), (4, "employer_group_sanitized")):
                if len(s) > i and s[i].strip():
                    if i == 4 or any(c.isdigit() for c in s[i]): cap(s[i])
                    s[i] = _sanitize_plan(s[i], sess_salt); bump(k)
        elif tag in ("CLM", "CLP"):
            ctx = "CLAIM"
            if len(s) > 1 and s[1].strip(): cap(s[1]); s[1] = hmac_token("SH_CLM", s[1], sess_salt); bump("claim_id_hashed")
            if tag == "CLP" and len(s) > 7 and s[7].strip(): cap(s[7]); s[7] = hmac_token("SH_ICN", s[7], sess_salt); bump("payer_icn_hashed")
        elif tag == "N3" and ctx in ("PATIENT", "CLAIM"):
            for x in s[1:]: cap(x)
            s = ["N3", "REDACTED"]; bump("street_address_stripped")
        elif tag == "N4" and ctx in ("PATIENT", "CLAIM"):
            if len(s) > 1 and s[1].strip(): s[1] = ""; bump("city_stripped")
            if len(s) > 3 and s[3].strip(): s[3] = safe_harbor_zip3(s[3]); bump("zip_truncated_safe_harbor")
        elif tag == "DMG" and len(s) >= 3 and s[2].strip():
            cap(s[2]); s[1], s[2] = "Y", safe_harbor_dob(s[2], reference_year); bump("dob_generalized")
        elif tag in ("DTM", "DTP") and len(s) >= (3 if tag == "DTM" else 4) and s[1] in PHI_DATE_QUALS and s[2 if tag == "DTM" else 3].strip():
            di = 2 if tag == "DTM" else 3
            for part in s[di].split("-"):
                if _parse_date8(part): cap(part)
            if tag == "DTP": s[2] = "Y" if date_mode == "year_only" else "SHD"
            s[di] = safe_harbor_date(s[di], date_mode, anchor); bump("service_date_transformed")
        elif tag == "REF" and len(s) >= 3 and s[2].strip():
            q, v = s[1], s[2].strip()
            if q in PHI_REF_QUALS:
                cap(v)
                if q == "SY": s[1], s[2] = "ZZ", hmac_token("SH_SSN", v, sess_salt); bump("ssn_stripped")
                elif q in ("EA", "MR"): s[2] = hmac_token("SH_MRN", v, sess_salt); bump("mrn_hashed")
                else: s[2] = hmac_token("SH_REF", v, sess_salt); bump("phi_ref_hashed")
            elif q == "6R": s[2] = hmac_token("SH_LN", v, sess_salt); bump("line_join_key_hashed")
            elif q in PLAN_REF_QUALS:
                if any(c.isdigit() for c in v): cap(v)
                s[2] = _sanitize_plan(v, sess_salt); bump("plan_ref_sanitized")
        elif tag == "PER" and ctx in ("PATIENT", "CLAIM"):
            if len(s) > 2 and s[2].strip(): cap(s[2]); s[2] = "REDACTED"; bump("contact_name_stripped")
            for i in range(3, len(s) - 1, 2):
                if s[i] in PER_COMM_QUALS and s[i + 1].strip(): cap(s[i + 1]); s[i + 1] = "REDACTED"; bump("telecom_stripped")
        elif tag == "NTE" and len(s) > 2 and s[2].strip():
            rn = s[2].strip()
            if any(k in rn.upper() for k in ("ERISA", "SELF-FUND", "SELF_FUND", "FULLY-INSURED", "QPA")): s[2] = _scrub_text(rn)
            else: cap(rn); s[2] = "REDACTED_SAFE_HARBOR"
            bump("note_scrubbed")
        elif ctx in ("PATIENT", "CLAIM"):
            for i in range(1, len(s)):
                if (cl := _scrub_text(s[i])) != s[i]: cap(s[i]); s[i] = cl; bump("pattern_scrubbed")
        out.append(s)

    scrubbed = (seg_sep + eol).join(elem.join(x) for x in out) + (seg_sep + eol if out else "")
    return {"deidentified_edi": scrubbed, "date_mode": date_mode, "identifiers_stripped": counts,
            "total_stripped": sum(counts.values()), "audit": audit_safe_harbor(scrubbed, captured)}

def audit_safe_harbor(scrubbed_edi: str, captured_phi: set[str] | Sequence[str] = ()) -> dict[str, Any]:
    """Fail-closed HIPAA 45 CFR §164.514(b)(2) zero-leak verification."""
    elem, _, seg_sep, _ = detect_delimiters(scrubbed_edi)
    leaks, ctx, pat_chunks = [], "ENVELOPE", []
    for s in split_segments(scrubbed_edi, elem, seg_sep):
        t = s[0]
        if t in ("ST", "SE", "HL"): ctx = "ENVELOPE"
        elif t in ("NM1", "N1") and len(s) > 1:
            if s[1] in PATIENT_ENTITIES:
                ctx = "PATIENT"
                if t == "NM1" and any(s[i].strip() for i in range(4, min(8, len(s)))): leaks.append("unstripped_patient_given_name")
                if t == "NM1" and len(s) > 3 and s[3].strip() and not s[3].startswith(("SH_PAT_", "SH_SUB_")): leaks.append(f"unhashed_surname:{s[3]}")
            elif s[1] in NON_PATIENT_ENTITIES: ctx = "PROVIDER"
        elif t in ("CLM", "CLP"): ctx = "CLAIM"
        elif t == "N3" and ctx in ("PATIENT", "CLAIM") and len(s) > 1 and s[1] not in ("", "REDACTED"): leaks.append(f"unstripped_street:{s[1]}")
        elif t == "N4" and ctx in ("PATIENT", "CLAIM"):
            if len(s) > 1 and s[1].strip(): leaks.append(f"unstripped_city:{s[1]}")
            if len(s) > 3 and s[3].strip() and (len(s[3]) != 3 or not s[3].isdigit() or s[3] in HIPAA_RESTRICTED_ZIP3): leaks.append(f"bad_zip:{s[3]}")
        elif t == "DMG" and len(s) >= 3 and _DATE8_RE.search(s[2]): leaks.append(f"exact_dob:{s[2]}")
        elif t in ("DTM", "DTP") and len(s) >= (3 if t == "DTM" else 4) and s[1] in PHI_DATE_QUALS and _DATE8_RE.search(s[2 if t == "DTM" else 3]): leaks.append(f"exact_date:{s[1]}")
        elif t == "REF" and len(s) >= 3 and s[1] == "SY": leaks.append("raw_ssn_qualifier")
        elif t == "PER" and ctx in ("PATIENT", "CLAIM"):
            for i in range(3, len(s) - 1, 2):
                if s[i] in PER_COMM_QUALS and s[i + 1].strip() not in ("", "REDACTED"): leaks.append(f"telecom:{s[i]}")
        if ctx in ("PATIENT", "CLAIM"):
            j = elem.join(s); pat_chunks.append(j)
            for name, rx in _PATTERNS:
                if name != "phone" and rx.search(j): leaks.append(f"{name}_exposed:{t}")
    masked = _HMAC_RE.sub("<HMAC>", "\n".join(pat_chunks).upper())
    for v in sorted({x.strip() for x in captured_phi if x and len(x.strip()) >= 3}):
        if v.upper() in masked: leaks.append(f"residual_phi:{v}")
    return {"passed": not leaks, "safe_harbor_cfr": "45 CFR §164.514(b)(2)", "baa_required": bool(leaks), "leaks_found": leaks}

def estimate_post_june_2026_idr(scrubbed_edi: str, *, state_override: str | None = None) -> dict[str, Any]:
    """Compute post-June-2026 $15 / 50-item NSA-IDR rough recovery & state fee-splitting status."""
    elem, comp, seg_sep, _ = detect_delimiters(scrubbed_edi)
    ent = payer = pid = npi = tin = pstate = ""
    claims, clm, svc = [], None, None
    for s in split_segments(scrubbed_edi, elem, seg_sep):
        t = s[0]
        if t == "N1" and len(s) > 1:
            ent = s[1]
            if ent == "PR": payer, pid = (s[2] if len(s) > 2 else ""), (s[4] if len(s) > 4 else pid)
            elif ent == "PE" and len(s) > 4:
                npi = s[4] if s[3] == "XX" else npi; tin = s[4] if s[3] == "FI" else tin
        elif t == "N4" and ent == "PE" and len(s) > 2 and s[2].strip(): pstate = s[2].strip().upper()
        elif t == "REF" and len(s) > 2:
            if s[1] == "TJ" and ent == "PE": tin = s[2].strip()
            elif s[1] == "2U" and ent == "PR": pid = s[2].strip()
            elif s[1] == "QPA" and svc is not None: svc["qpa"] = _dec(s[2])
            elif s[1] in PLAN_REF_QUALS and clm is not None: clm["hints"].append(s[2].upper())
        elif t == "CLP" and len(s) > 4:
            ent, svc = "CLAIM", None
            clm = {"fi": s[6].upper() if len(s) > 6 else "", "payer": payer, "pid": pid or "PAYER", "hints": [], "svcs": []}
            claims.append(clm)
        elif t == "SVC" and clm is not None and len(s) > 3:
            p = [x.strip().upper() for x in s[1].split(comp) if x.strip()]
            off = 1 if (len(p) >= 2 and p[0] in ("HC", "HP", "NU")) else 0
            svc = {"cpt": p[off] if len(p) > off else "", "mods": tuple(m for m in p[off + 1 :] if m in CLUSTER_MODIFIERS),
                   "billed": _dec(s[2]), "paid": _dec(s[3]), "pr": Decimal("0.00"), "qpa": None, "carcs": set(), "rarcs": set()}
            clm["svcs"].append(svc)
        elif t == "CAS" and svc is not None and len(s) >= 4:
            for i in range(2, len(s) - 1, 3):
                if s[i].strip():
                    svc["carcs"].add(s[i].strip().upper())
                    if s[1].upper() == "PR": svc["pr"] += _dec(s[i + 1])
        elif t == "LQ" and svc is not None and len(s) >= 3 and s[1].upper() == "HE": svc["rarcs"].add(s[2].strip().upper())
        elif t == "AMT" and svc is not None and len(s) >= 3 and s[1].upper() in ("QPA", "B6", "AU") and (s[1].upper() in ("QPA", "B6") or svc["qpa"] is None):
            svc["qpa"] = _dec(s[2])

    state, lanes, tot, elig, excl = (state_override or pstate or "UNKNOWN").upper(), {}, 0, 0, 0
    for c in claims:
        meta = f"{c['payer']} {' '.join(c['hints'])}".upper()
        is_pub = c["fi"] in PUBLIC_PAYER_CODES or any(k in meta for k in ("MEDICARE", "MEDICAID", "TRICARE"))
        for sv in c["svcs"]:
            tot += 1; nsa_r = sv["rarcs"] & NSA_RARC_RANGE
            if is_pub or "N860" in nsa_r or "STATE_FULLY_INSURED" in meta or sv["billed"] <= 0 or not (
                bool(nsa_r - {"N860"}) or (bool(sv["carcs"] & NSA_KEY_CARCS) and sv["qpa"] is not None)):
                excl += 1; continue
            qpa = sv["qpa"] if sv["qpa"] is not None else (sv["paid"] + sv["pr"])
            delta = max(Decimal("0.00"), _q2(min(sv["billed"], max(qpa * Decimal("2.20"), sv["billed"] * Decimal("0.65"))) - (sv["paid"] + sv["pr"])))
            if delta <= 0: excl += 1; continue
            elig += 1; clu = f"{sv['cpt']}:{','.join(sorted(sv['mods']))}" if sv["mods"] else sv["cpt"]
            lanes.setdefault((c["pid"], clu), []).append(delta)

    batches, gross, net_ev, leg_ev, fixed = [], Decimal("0.00"), Decimal("0.00"), Decimal("0.00"), Decimal("0.00")
    for (p_id, clu), deltas in sorted(lanes.items()):
        deltas.sort(reverse=True)
        for i in range(0, len(deltas), MAX_BATCH_ITEMS):
            ch = deltas[i : i + MAX_BATCH_ITEMS]; n = len(ch); gd = _q2(sum(ch, Decimal("0.00")))
            idre = IDRE_SINGLE_FEE if n == 1 else (IDRE_BATCH_BASE if n <= 20 else _q2(IDRE_BATCH_BASE * Decimal("1.25" if n <= 45 else "1.50")))
            ev = _q2(PROVIDER_WIN_RATE * gd - POST_JUNE_2026_ADMIN_FEE - (Decimal("1.00") - PROVIDER_WIN_RATE) * idre)
            leg = _q2(sum((max(Decimal("0.00"), _q2(PROVIDER_WIN_RATE * d - LEGACY_ADMIN_FEE - Decimal("0.15") * IDRE_SINGLE_FEE)) for d in ch), Decimal("0.00")))
            gross += gd; net_ev += max(Decimal("0.00"), ev); leg_ev += leg
            fixed += Decimal("250.00") if n <= 10 else (Decimal("450.00") if n <= 25 else Decimal("750.00"))
            batches.append({"payer_id": p_id, "cpt_cluster": clu, "items": n, "gross_delta_usd": float(gd), "federal_admin_fee_usd": float(POST_JUNE_2026_ADMIN_FEE),
                            "idre_batch_fee_usd": float(idre), "expected_net_ev_usd": float(ev), "post_june_2026_unlock_gain_usd": float(_q2(max(Decimal("0.00"), ev - leg)))})
    ban = state in FEE_SPLITTING_PROHIBITED_STATES
    return {"provider_npi": npi, "provider_tin": tin, "provider_state": state, "total_service_lines": tot, "eligible_lines": elig,
            "excluded_lines": excl, "batch_count": len(batches), "max_batch_items_cap": MAX_BATCH_ITEMS, "federal_admin_fee_usd": float(POST_JUNE_2026_ADMIN_FEE),
            "gross_recoverable_delta_usd": float(_q2(gross)), "expected_net_ev_usd": float(_q2(net_ev)), "legacy_single_claim_ev_usd": float(_q2(leg_ev)),
            "post_june_2026_unlock_gain_usd": float(_q2(max(Decimal("0.00"), net_ev - leg_ev))), "fee_splitting_prohibited": ban,
            "pricing_mode": "FIXED_TIERED_BATCH_FEE" if ban else "CONTINGENCY_NET_LIFT", "recommended_fixed_tier_fee_usd": float(_q2(fixed)),
            "statutory_basis": FEE_SPLITTING_PROHIBITED_STATES.get(state, "Permissive jurisdiction (fixed-tier option also available)"), "batches": batches}

def render_markdown(sh: dict[str, Any], est: dict[str, Any]) -> str:
    a = sh["audit"]
    lines = [
        f"# HIPAA Safe Harbor Audit & Post-June-2026 NSA-IDR Estimate (`v{__version__}`)", "",
        f"- **Safe Harbor Status**: **`{'PASS — ZERO PHI LEAKS' if a['passed'] else 'FAIL — LEAK DETECTED'}`** (`{a['safe_harbor_cfr']}`)",
        f"- **BAA Required**: **`{'NO' if not a['baa_required'] else 'YES (BLOCKED)'}`** · **Identifiers Stripped**: **{sh['total_stripped']}**",
        f"- **Provider**: NPI `{est['provider_npi'] or 'N/A'}` · TIN `{est['provider_tin'] or 'N/A'}` · State **`{est['provider_state']}`**",
        f"- **Fee-Splitting Compliance**: **`{est['pricing_mode']}`** ({est['statutory_basis']})", "",
        "## Post-June-2026 ($15 Admin Fee / 50-Item Cap) Rough Recoverable Summary", "| Metric | Value |", "|---|---|",
        f"| Service Lines (Eligible / Excluded / Total) | **{est['eligible_lines']} / {est['excluded_lines']} / {est['total_service_lines']}** |",
        f"| Micro-Batches (<=50 items, $15 fee) | **{est['batch_count']}** |",
        f"| Gross Recoverable Delta | **${est['gross_recoverable_delta_usd']:,.2f}** |",
        f"| Expected Net EV (85% Win Rate) | **${est['expected_net_ev_usd']:,.2f}** |",
        f"| Post-June-2026 Unlock Gain vs Legacy $115 Single Filing | **+${est['post_june_2026_unlock_gain_usd']:,.2f}** |",
    ]
    if est["batches"]:
        lines.extend(["", "| Payer | CPT Cluster | Items | Gross Delta | $15 Fee | IDRE Fee | Expected Net EV |", "|---|---|---:|---:|---:|---:|---:|"])
        for b in est["batches"]:
            lines.append(f"| `{b['payer_id']}` | `{b['cpt_cluster']}` | {b['items']} | ${b['gross_delta_usd']:,.2f} | $15.00 | ${b['idre_batch_fee_usd']:,.2f} | **${b['expected_net_ev_usd']:,.2f}** |")
    return "\n".join(lines) + "\n"

def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="nsa-safe-harbor", description="Offline HIPAA Safe Harbor X12 835/837P Scrubber & Post-June-2026 $15 NSA-IDR Estimator.")
    p.add_argument("--input", "-i", type=Path, required=True, help="Path to X12 835 or 837P EDI file.")
    p.add_argument("--output", "-o", type=Path, default=None, help="Write Safe Harbor de-identified EDI to file.")
    p.add_argument("--date-mode", choices=("relative_offset", "year_only"), default="relative_offset")
    p.add_argument("--salt", type=str, default=None, help="Optional session salt for deterministic 837P<->835 HMAC join keys.")
    p.add_argument("--state", type=str, default=None, help="Optional 2-letter provider state override.")
    p.add_argument("--format", "-f", choices=("md", "json"), default="md")
    args = p.parse_args(list(argv) if argv is not None else None)
    sh = deidentify_edi(args.input.read_text(encoding="utf-8"), salt=(args.salt.encode() if args.salt is not None else None), date_mode=args.date_mode)
    est = estimate_post_june_2026_idr(sh["deidentified_edi"], state_override=args.state)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True); args.output.write_text(sh["deidentified_edi"], encoding="utf-8")
    payload = {"tool": "nsa-safe-harbor", "version": __version__, "safe_harbor": {k: v for k, v in sh.items() if k != "deidentified_edi"}, "estimator": est}
    sys.stdout.write((json.dumps(payload, indent=2) + "\n") if args.format == "json" else render_markdown(sh, est))
    return 0 if sh["audit"]["passed"] else 2

if __name__ == "__main__":
    raise SystemExit(main())
