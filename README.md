# `nsa-safe-harbor` — Open-Source HIPAA 45 CFR §164.514(b)(2) Zero-BAA X12 835/837P Local De-Identifier & Post-June-2026 `$15` NSA-IDR Estimator

[![CI](https://github.com/pjrpjr/nsa-safe-harbor/actions/workflows/ci.yml/badge.svg)](https://github.com/pjrpjr/nsa-safe-harbor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![HIPAA Safe Harbor](https://img.shields.io/badge/HIPAA-45%20CFR%20%C2%A7164.514(b)(2)-22c55e.svg)](#why-open-source-eliminates-the-60-day-baa-bottleneck)
[![Zero Network Demo](https://img.shields.io/badge/Browser%20Demo-100%25%20Client--Side-38bdf8.svg)](./docs/index.html)

> **Audit every line in 2 minutes. Run 100% offline. Size your post-June-2026 `$15` NSA-IDR micro-claim backlog without waiting 60 days for a BAA.**
> Single-file Python 3 stdlib CLI (~240-line Safe Harbor scrubber core / ~350 lines total with `$15` estimator & CLI) · Zero `pip` dependencies · Zero network calls · MIT licensed.

> **Live Interactive Browser Demo**: https://pjrpjr.github.io/nsa-safe-harbor/ · **CI**: ![CI](https://github.com/pjrpjr/nsa-safe-harbor/actions/workflows/ci.yml/badge.svg)

---

## Why Open-Source Eliminates the 60-Day BAA Bottleneck

Two 2026 CMS regulatory changes unlocked millions of out-of-network (OON) Emergency Medicine, Anesthesia, and Radiology claims that were previously uneconomical to dispute:
- **June 11, 2026**: The non-refundable Federal NSA IDR administrative fee dropped from `$115` to **`$15`** per dispute.
- **November 1, 2026**: CMS instituted a **`50-item` batching cap** paired with a **90-day cooling-off lockout** per `(TIN, Payer, CPT+Modifier)` lane.

Yet most RCM revenue-integrity audits stall for **60–90 days** waiting for Legal to execute a HIPAA Business Associate Agreement (BAA) before any external vendor can inspect raw X12 835/837P remittances.

Under **`45 CFR §164.514(b)(2)` (HIPAA Safe Harbor)**, data stripped of all 18 statutory identifiers is **not Protected Health Information (PHI)** and requires **no BAA** for initial actuarial sizing. Instead of asking your HIPAA Compliance Officer to trust a black-box SaaS scrubber, **`nsa-safe-harbor`** puts the entire Safe Harbor scrubber in **~240 lines (~350 lines total with the `$15` estimator & CLI) of zero-dependency Python 3 stdlib** (plus a 100% client-side browser preview in [`docs/index.html`](./docs/index.html)):
- Your Compliance Officer reads every regex, segment handler, and HMAC call in **2 minutes**.
- Your RCM analyst runs it **air-gapped on-premise** over local X12 835 / 837P files.
- The built-in fail-closed audit (`exit 2` on any leak) proves **0 PHI leaks** before any file leaves your network.

---

## 3-Second Offline Quickstart

No `pip install`. No API keys. Runs completely offline on Python 3.10+:

```bash
python3 nsa_safe_harbor.py \
  --input examples/sample_x12_835_synthetic_phi.edi \
  --output scrubbed_safe_harbor.edi
```

Exact output:

```markdown
# HIPAA Safe Harbor Audit & Post-June-2026 NSA-IDR Estimate (`v1.0.0`)

- **Safe Harbor Status**: **`PASS — ZERO PHI LEAKS`** (`45 CFR §164.514(b)(2)`)
- **BAA Required**: **`NO`** · **Identifiers Stripped**: **79**
- **Provider**: NPI `1234567893` · TIN `134567890` · State **`NY`**
- **Fee-Splitting Compliance**: **`FIXED_TIERED_BATCH_FEE`** (N.Y. Educ. Law § 6530(19) & 8 NYCRR § 29.1(b)(4))

## Post-June-2026 ($15 Admin Fee / 50-Item Cap) Rough Recoverable Summary
| Metric | Value |
|---|---|
| Service Lines (Eligible / Excluded / Total) | **4 / 1 / 5** |
| Micro-Batches (<=50 items, $15 fee) | **2** |
| Gross Recoverable Delta | **$3,725.00** |
| Expected Net EV (85% Win Rate) | **$2,884.26** |
| Post-June-2026 Unlock Gain vs Legacy $115 Single Filing | **+$538.00** |

| Payer | CPT Cluster | Items | Gross Delta | $15 Fee | IDRE Fee | Expected Net EV |
|---|---|---:|---:|---:|---:|---:|
| `87726` | `00790:AA` | 2 | $2,230.50 | $15.00 | $840.00 | **$1,754.93** |
| `87726` | `99285:26` | 2 | $1,494.50 | $15.00 | $840.00 | **$1,129.33** |
```

### Paired 837P ↔ 835 Deterministic Join Keys + JSON Output

```bash
# Share a session-only --salt locally to preserve 1:1 HMAC-SHA256 CLM01<->CLP01 & REF*6R join keys
python3 nsa_safe_harbor.py --input claims_837p.edi --output safe_837p.edi --salt "$SESSION_SALT"
python3 nsa_safe_harbor.py --input remits_835.edi  --output safe_835.edi  --salt "$SESSION_SALT" --format json
```

---

## HIPAA 45 CFR §164.514(b)(2) Coverage Matrix

| Safe Harbor Requirement | How `nsa_safe_harbor.py` Enforces It | Preserved Non-PHI RCM Signals |
|---|---|---|
| **1. Patient / Subscriber Names** | `NM1`/`N1` (`QC/IL/74/QD/GB/S1`) -> HMAC-SHA256 `SH_PAT_*`/`SH_SUB_*`; `PER` contact -> `REDACTED` | Provider `NM1*85`/`N1*PE` Name, **NPI (`XX`)**, **TIN (`REF*TJ`)**, Payer Name & ID |
| **2. Geographic Subdivisions < State** | `N3` street -> `REDACTED`; `N4` city -> stripped; `N4` ZIP -> 3-digit prefix with **all 17 Census `<20,000`-pop ZIP3s** (`036, 059, 063, 102, 203, 556, 692, 790, 821, 823, 830, 831, 878, 879, 884, 890, 893`) mapped to **`000`** | Provider State (`N402`) for ERISA/State-IDR & fee-splitting compliance routing |
| **3. Individual Dates & Age > 89** | `DMG` DOB -> `YYYY` (**`AGE90PLUS`** if age `>89`); `DTM`/`DTP` service/admit/discharge dates -> `year_only` (`YYYY`) or secret-shifted `relative_offset` (`Y2026_D+0014`) | Relative day deltas across paired 837P/835 for 30-business-day batching math |
| **4–10. Telecom, SSN, MRN, Member/Account IDs** | `PER` phones/faxes/emails -> `REDACTED`; `REF*SY` SSN -> `REF*ZZ*SH_SSN_*`; `REF*EA/MR` -> `SH_MRN_*`; `CLM01`/`CLP01` -> `SH_CLM_*`; `REF*6R` -> `SH_LN_*`; `BPR09/15` bank accts -> `SH_BANK_*` | Deterministic 1:1 HMAC-SHA256 claim/line join keys (`SH_CLM_*`, `SH_LN_*`) + non-PHI `PLAN_ERISA_ASO_*` / `PLAN_STATE_FULLY_INSURED_*` funding flags |
| **11–18. Licenses, URLs, IPs, Free-Text Notes** | `REF` (`D9/F8/9F/G1/Q4/Y4/0B/ZH`) hashed; `NTE` free text scrubbed of URLs, IPv4s, SSNs, emails, phones, dates | **CPT + `26/TC/AA/QK/QX/QZ` modifiers**, **CARC `45/253`**, **NSA RARCs `N830–N872`**, **QPA (`AMT*QPA`/`AMT*B6`)**, **billed/paid/PR amounts** |

---

## Automatic State Fee-Splitting Compliance Indicator

Percentage-of-recovery contingency billing with medical billing / RCM vendors is statutorily restricted in six major states. `nsa-safe-harbor` inspects the Payee State (`N402`, or `--state`) and automatically flags:

| State | Statutory Authority | Compliant Pricing Mode |
|---|---|---|
| **`NY`** | `N.Y. Educ. Law § 6530(19)` & `8 NYCRR § 29.1(b)(4)` | `FIXED_TIERED_BATCH_FEE` (`$250` / `$450` / `$750` by line count, `0%` contingency) |
| **`CA`** | `Cal. Bus. & Prof. Code § 650` | `FIXED_TIERED_BATCH_FEE` |
| **`FL`** | `Fla. Stat. § 456.054` & `§ 817.505` | `FIXED_TIERED_BATCH_FEE` |
| **`IL`** | `225 ILCS 60/22.2` | `FIXED_TIERED_BATCH_FEE` |
| **`NJ`** | `N.J.A.C. 13:35-6.17` | `FIXED_TIERED_BATCH_FEE` |
| **`MI`** | `MCL 333.16221(d)(ii)` | `FIXED_TIERED_BATCH_FEE` |

---

## Interactive Offline Browser Tool (`docs/index.html`)

Open [`docs/index.html`](./docs/index.html) directly in Chrome/Safari/Firefox (zero external scripts, zero fonts, zero network requests — works offline via `file://` or GitHub Pages):
1. **X12 835/837P Safe Harbor Scrubber Preview**: Load the synthetic NY ER/Anesthesia sample (including restricted ZIP `03601` and age `>89` DOB `19300511`) or drop a local `.edi` file, inspect highlighted HMAC/redacted tokens, and download the scrubbed file.
2. **Post-June-2026 `$15` / 50-Item Micro-Batch ROI Calculator**: Compare legacy `$115` single-claim EV vs post-June-2026 `$15` 50-item batched EV live.
3. **State Fee-Splitting Compliance Checker**: Auto-highlights `NY / CA / FL / IL / NJ / MI` with exact statutory citations and fixed-tier batch quotes.

---

## Run Standalone Tests

```bash
python3 -W error::ResourceWarning -m unittest test_standalone.py -v
```

---

## Enterprise White-Label 50-Item Cooling-Off & CMS Bulk CSV Edition

`nsa-safe-harbor` de-identifies X12 files and gives an instant rough backlog estimate. When your RCM organization is ready to operationalize high-volume post-June-2026 micro-batch filings without tripping CMS's 90-day lockout traps, our **Enterprise White-Label Edition** adds:

1. **Full `837P ↔ 835` Service-Line Correlator & ERISA vs State-IDR Jurisdiction Router**: Separates self-funded ERISA and federal-fallback claims from Specified State Law (SSL) fully-insured plans (`N860`) and public payers.
2. **90-Day Cooling-Off State Machine (`HOLD_COOLING` vs `READY_TO_FILE`)**: Prevents accidentally firing tiny low-EV batches that lock out a `(TIN, Payer, CPT+Modifier)` lane for 90 days, while prioritizing claims approaching their 30-business-day Open Negotiation deadline.
3. **Actionable CMS Filing Emitters**: Automated `45 CFR §149.510(b)(1)` 30-business-day Open Negotiation notices and RFC-4180 **`nsa-idr.cms.gov` Bulk Import CSV** (`READY_TO_FILE` batches strictly capped at `<= 50` items).
4. **Post-Award 30-Day Delinquency Escalation Letters**: Automated State DOI & CMS/DOL EBSA non-payment complaint packets for won IDR determinations unpaid past day 30.
5. **Ed25519 Signed Audit Dossier**: Cryptographically signed executive recovery briefing for hospital CFOs and RCM partners.

**Request an Enterprise White-Label RCM demo or zero-BAA backlog sizing engagement:**
- Open an inquiry at [github.com/pjrpjr/nsa-safe-harbor/issues](https://github.com/pjrpjr/nsa-safe-harbor/issues) (label: `enterprise-rcm-edition`), or reach out via [@pjrpjr](https://github.com/pjrpjr).

---

## Disclaimer & License

> Technical de-identification and actuarial estimation tool only; not legal advice. Confirm institutional HIPAA Safe Harbor policies and state fee-splitting statutes with qualified healthcare counsel.

MIT License — see [LICENSE](./LICENSE).
