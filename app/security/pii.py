"""Hybrid PII column detection, local value assessment, masking, and denial policy.

Combines three complementary local detection signals without exposing raw sample
values to any external AI model and without hardcoding dataset-specific schemas:
1. Column-name classification (including policy overrides and safe token normalization).
2. Local sampled value-pattern detection (emails, phones, government IDs with
   format/checksum validation, financial secrets with Luhn/MOD-97 checks,
   credentials, and street addresses).
3. Context-based reasoning combining column-name semantics, SQL data types, and
   sampled-value distributions while suppressing common false positives.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from typing import Any, Literal, Sequence

import sqlglot
from sqlglot import exp

from app.security.errors import AuthorizationError

PiiMode = Literal["mask", "deny", "allow"]
ConfidenceLevel = Literal["high", "medium", "low", "none"]
DetectionMethod = Literal[
    "policy_override",
    "column_name",
    "data_pattern",
    "context",
    "hybrid",
    "none",
]

PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"(^|_)(e?mail|email_addr(ess)?)(_|$)", re.IGNORECASE)),
    ("phone", re.compile(r"(^|_)(phone|phone_num(ber)?|mobile|cell_phone|telephone|tel|fax)(_|$)", re.IGNORECASE)),
    ("gov_id", re.compile(r"(^|_)(ssn|social_security|national_id|passport|tax_id|aadhaar|aadhar|pan_number|driver_licen[cs]e)(_|$)", re.IGNORECASE)),
    ("financial_secret", re.compile(r"(^|_)(card_number|credit_card|debit_card|cvv|cvc|iban|bank_account|routing_number|account_number)(_|$)", re.IGNORECASE)),
    ("credential", re.compile(r"(^|_)(password|passwd|secret|api_key|private_key|access_token)(_|$)", re.IGNORECASE)),
    ("dob_address", re.compile(r"(^|_)(dob|date_of_birth|birth_date|street_address|home_address|mailing_address|residential_address)(_|$)", re.IGNORECASE)),
]

# Contextual name clues that require corroborating context/data or indicate personal payloads.
_DIRECT_PERSONAL_CONTEXT_RE = re.compile(
    r"(^|_)(personal_info|pii_data|pii_info|sensitive_info|private_info)(_|$)",
    re.IGNORECASE,
)
_SENSITIVE_CONTEXT_RE = re.compile(
    r"(^|_)(personal|private|sensitive|pii|contact|contact_info|contact_details|identity|kyc|applicant|patient|payer|beneficiary)(_|$)",
    re.IGNORECASE,
)
_BIRTH_CONTEXT_RE = re.compile(
    r"(^|_)(birth|born|bday|dob)(_|$)",
    re.IGNORECASE,
)
_ADDRESS_CONTEXT_RE = re.compile(
    r"(^|_)(address|addr|street)(_|$)",
    re.IGNORECASE,
)
_FINANCIAL_CONTEXT_RE = re.compile(
    r"(^|_)(iban|card|cvv|cvc|bank|routing|account)(_|$)",
    re.IGNORECASE,
)
_GOV_CONTEXT_RE = re.compile(
    r"(^|_)(ssn|aadhaar|aadhar|passport|tax|national|gov|govt|uid)(_|$)",
    re.IGNORECASE,
)
_CONTACT_CONTEXT_RE = re.compile(
    r"(^|_)(email|mail|phone|mobile|tel|fax|contact)(_|$)",
    re.IGNORECASE,
)

# Non-PII structural suffixes/prefixes that frequently wrap PII keywords (e.g. has_email, address_id).
_BOOLEAN_WRAPPER_RE = re.compile(
    r"^(is|has|allow|can|enable|opt)_|_(flag|verified|enabled|active|opt_in|consent|type|status|count|cnt)$",
    re.IGNORECASE,
)
_BENIGN_BUSINESS_NAME_RE = re.compile(
    r"(^|_)(amount|total|price|cost|qty|quantity|count|cnt|rate|pct|percent|score|balance|revenue|sku|tracking|warehouse|product|order|invoice|shipment|status|tier|segment|category|zip|postal)(_|$)",
    re.IGNORECASE,
)
_SAFE_DATE_NAME_RE = re.compile(
    r"(^|_)(order|ship|shipped|delivery|promised|received|expected|hire|termination|retired|opened|created|updated|modified|transaction|effective|in_service|discontinued)_date$",
    re.IGNORECASE,
)

# Local value regexes (ordered/structured to suppress random numeric/text false positives).
_EMAIL_FULL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}$")
_EMAIL_EMBEDDED_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}(?![A-Za-z0-9.-])")

# Structured phone patterns (require separators or '+' prefix so plain IDs/amounts never match).
_PHONE_INTL_FULL_RE = re.compile(
    r"^\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)|\d{1,4})(?:[\s.-]?\d{2,5}){2,4}(?:\s?(?:ext|x)\.?\s?\d{1,5})?$",
    re.IGNORECASE,
)
_PHONE_PAREN_FULL_RE = re.compile(
    r"^\(\d{3}\)[\s.-]?\d{3}[\s.-]\d{4}(?:\s?(?:ext|x)\.?\s?\d{1,5})?$",
    re.IGNORECASE,
)
_PHONE_SEP_FULL_RE = re.compile(
    r"^(?:\d{3}[-.\s]\d{3}[-.\s]\d{4}|\d{5}[-.\s]\d{5})(?:\s?(?:ext|x)\.?\s?\d{1,5})?$",
    re.IGNORECASE,
)
_PHONE_EMBEDDED_RE = re.compile(
    r"(?<!\d)(?:\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\(\d{3}\)[\s.-]?\d{3}[\s.-]\d{4}|\b\d{3}[-.]\d{3}[-.]\d{4})(?!\d)"
)

_SSN_FULL_RE = re.compile(r"^(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}$")
_SSN_EMBEDDED_RE = re.compile(r"(?<!\d)(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")
_AADHAAR_SEP_RE = re.compile(r"^[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}$")
_AADHAAR_PLAIN_RE = re.compile(r"^[2-9]\d{11}$")
_PAN_FULL_RE = re.compile(r"^[A-Z]{5}\d{4}[A-Z]$")

_CARD_FORMATTED_RE = re.compile(r"^(?:\d[ -]?){13,19}$")
_IBAN_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")

_CREDENTIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{20,}$"),
    re.compile(r"^(?:pbkdf2_sha\d+|argon2id?)\$"),
)

_STREET_ADDRESS_RE = re.compile(
    r"(?:\b\d{1,6}[A-Za-z]?\s+[A-Za-z0-9.'-]{2,}(?:\s+[A-Za-z0-9.'-]{1,}){0,5}\s+"
    r"(?:st|street|ave|avenue|rd|road|blvd|boulevard|ln|lane|dr|drive|ct|court|terrace|pkwy|parkway|pl|place|cir|circle|way)\b"
    r"|\bP\.?\s*O\.?\s*Box\s+\d+\b)",
    re.IGNORECASE,
)
_DATE_LIKE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T\s].*)?$")

_PLACEHOLDER_STRINGS = {"", "none", "null", "na", "n/a", "-", "--", "unknown"}

# Verhoeff lookup tables for UIDAI 12-digit Aadhaar checksum validation.
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _normalize_column_name(column_name: str) -> str:
    text = str(column_name).strip()
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    snake = re.sub(r"[^A-Za-z0-9]+", "_", snake)
    return snake.strip("_").lower()


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = ord(ch) - 48
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _iban_checksum_valid(candidate: str) -> bool:
    cleaned = re.sub(r"\s+", "", candidate).upper()
    if not _IBAN_RE.fullmatch(cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    remainder = 0
    for ch in expanded:
        remainder = (remainder * 10 + (ord(ch) - 48)) % 97
    return remainder == 1


def _verhoeff_valid(digits: str) -> bool:
    if not digits.isdigit():
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][ord(ch) - 48]]
    return c == 0


def _dtype_flags(data_type: str | None) -> tuple[bool, bool, bool, bool]:
    dtype = (data_type or "").upper()
    is_bool = "BOOL" in dtype
    is_float = any(tok in dtype for tok in ("FLOAT", "REAL", "DOUBLE", "NUMERIC", "DECIMAL"))
    is_int = any(tok in dtype for tok in ("INT", "SERIAL", "BIGINT", "SMALLINT"))
    is_date = any(tok in dtype for tok in ("DATE", "TIME"))
    return is_bool, is_int, is_float, is_date


def _match_value_categories(
    raw_value: Any,
    *,
    normalized_col: str,
    is_int: bool,
    is_float: bool,
    is_date: bool,
) -> list[tuple[str, bool]]:
    """Return list of (category, is_exact_full_match) detected for one local sample."""

    if raw_value is None or isinstance(raw_value, bool):
        return []
    if is_float or isinstance(raw_value, float):
        return []

    text = str(raw_value).strip()
    if not text or text.lower() in _PLACEHOLDER_STRINGS:
        return []

    hits: list[tuple[str, bool]] = []

    if is_date:
        return []

    # 1. Credentials (check before generic patterns).
    if any(pat.search(text) for pat in _CREDENTIAL_PATTERNS):
        hits.append(("credential", True))

    # 2. Email (full or embedded inside mixed text).
    if not is_int:
        if _EMAIL_FULL_RE.fullmatch(text):
            hits.append(("email", True))
        elif _EMAIL_EMBEDDED_RE.search(text):
            hits.append(("email", False))

    # 3. Financial secrets (Luhn-validated card PANs & MOD-97 IBANs).
    iban_compact = re.sub(r"\s+", "", text).upper()
    if not is_int and _iban_checksum_valid(iban_compact):
        hits.append(("financial_secret", True))
    elif not _DATE_LIKE_RE.fullmatch(text):
        digits_only = re.sub(r"[ -]", "", text)
        if _CARD_FORMATTED_RE.fullmatch(text) and _luhn_valid(digits_only):
            hits.append(("financial_secret", True))

    # 4. Government IDs (formatted SSN, Aadhaar, PAN).
    if _SSN_FULL_RE.fullmatch(text):
        hits.append(("gov_id", True))
    elif not is_int and _SSN_EMBEDDED_RE.search(text):
        hits.append(("gov_id", False))
    elif _AADHAAR_SEP_RE.fullmatch(text):
        digits_12 = re.sub(r"[\s-]", "", text)
        # Treat formatted 4-4-4 digits as Aadhaar when Verhoeff passes or column isn't numeric business ID.
        if _verhoeff_valid(digits_12) or not _BENIGN_BUSINESS_NAME_RE.search(normalized_col):
            hits.append(("gov_id", _verhoeff_valid(digits_12)))
    elif _AADHAAR_PLAIN_RE.fullmatch(text):
        if _verhoeff_valid(text) and (_GOV_CONTEXT_RE.search(normalized_col) or _SENSITIVE_CONTEXT_RE.search(normalized_col)):
            hits.append(("gov_id", True))
    elif not is_int and _PAN_FULL_RE.fullmatch(text):
        hits.append(("gov_id", True))

    # 5. Phone numbers (require formatting or + prefix; avoid plain integer IDs & ISO dates).
    if not _DATE_LIKE_RE.fullmatch(text) and not is_int:
        digits_count = sum(ch.isdigit() for ch in text)
        if 8 <= digits_count <= 15 and (
            _PHONE_INTL_FULL_RE.fullmatch(text)
            or _PHONE_PAREN_FULL_RE.fullmatch(text)
            or _PHONE_SEP_FULL_RE.fullmatch(text)
        ):
            hits.append(("phone", True))
        elif _PHONE_EMBEDDED_RE.search(text):
            hits.append(("phone", False))

    # 6. Street addresses (never numeric).
    if not is_int and _STREET_ADDRESS_RE.search(text):
        exact_addr = bool(_STREET_ADDRESS_RE.fullmatch(text.strip()))
        hits.append(("dob_address", exact_addr))

    return hits


def _detect_name_signal(
    normalized_col: str,
    *,
    is_bool: bool,
    is_float: bool,
) -> tuple[str | None, float, str]:
    """Evaluate column-name signal cleanly, avoiding wrapper/flag false positives."""

    if _BOOLEAN_WRAPPER_RE.search(normalized_col) or is_bool:
        return None, 0.0, ""

    for category, pattern in PII_PATTERNS:
        if pattern.search(normalized_col):
            if is_float and category in ("email", "phone", "gov_id", "dob_address"):
                return None, 0.0, ""
            return category, 0.92, f"Column name matches known {category} naming pattern"

    return None, 0.0, ""


def assess_pii_column(
    column_name: str | None,
    extra_pii_columns: dict[str, str] | set[str] | list[str] | None = None,
    *,
    data_type: str | None = None,
    sample_values: Sequence[Any] | None = None,
) -> dict[str, Any]:
    """Assess a column for PII using policy, column-name, data-pattern, and context signals.

    All inspection executes strictly locally and never embeds raw sample values
    in the returned reason metadata.
    """

    col_display = str(column_name or "").strip()
    if not col_display:
        return {
            "column_name": column_name,
            "pii_category": None,
            "candidate_category": None,
            "is_pii": False,
            "detection_method": "none",
            "confidence_level": "none",
            "confidence_score": 0.0,
            "reason": "Empty or missing column name.",
        }

    normalized = _normalize_column_name(col_display)
    raw_lower = col_display.lower()

    # 0. Explicit configured policy override.
    if isinstance(extra_pii_columns, dict):
        for key, category in extra_pii_columns.items():
            if raw_lower == str(key).strip().lower() or normalized == _normalize_column_name(str(key)):
                return {
                    "column_name": column_name,
                    "pii_category": str(category),
                    "candidate_category": str(category),
                    "is_pii": True,
                    "detection_method": "policy_override",
                    "confidence_level": "high",
                    "confidence_score": 1.0,
                    "reason": f"Column '{col_display}' explicitly classified as '{category}' by policy.",
                }
    elif extra_pii_columns:
        configured = {str(c).strip().lower() for c in extra_pii_columns}
        if raw_lower in configured or normalized in configured:
            return {
                "column_name": column_name,
                "pii_category": "configured_pii",
                "candidate_category": "configured_pii",
                "is_pii": True,
                "detection_method": "policy_override",
                "confidence_level": "high",
                "confidence_score": 1.0,
                "reason": f"Column '{col_display}' explicitly listed in policy PII configuration.",
            }

    is_bool, is_int, is_float, is_date = _dtype_flags(data_type)

    # Boolean columns are never PII unless policy-overridden above.
    if is_bool:
        return {
            "column_name": column_name,
            "pii_category": None,
            "candidate_category": None,
            "is_pii": False,
            "detection_method": "none",
            "confidence_level": "none",
            "confidence_score": 0.0,
            "reason": f"Column '{col_display}' has boolean data type.",
        }

    # 1. Column-name signal.
    name_cat, name_score, name_reason = _detect_name_signal(
        normalized, is_bool=is_bool, is_float=is_float
    )

    # 2. Local data-pattern signal across non-null, non-placeholder sampled values.
    sampled = list(sample_values or [])[:100]
    non_empty = [
        v for v in sampled
        if v is not None and not isinstance(v, bool) and str(v).strip().lower() not in _PLACEHOLDER_STRINGS
    ]
    row_hit_count = 0
    exact_hit_count = 0
    cat_counts: Counter[str] = Counter()

    if non_empty:
        for val in non_empty:
            hits = _match_value_categories(
                val,
                normalized_col=normalized,
                is_int=is_int,
                is_float=is_float,
                is_date=is_date,
            )
            if hits:
                row_hit_count += 1
                if any(is_exact for _, is_exact in hits):
                    exact_hit_count += 1
                for cat, _ in dict.fromkeys((c, None) for c, _ in hits):
                    cat_counts[cat] += 1

    non_empty_n = len(non_empty)
    match_ratio = (row_hit_count / non_empty_n) if non_empty_n else 0.0
    dominant_data_cat: str | None = None
    if len(cat_counts) == 1:
        dominant_data_cat = next(iter(cat_counts))
    elif len(cat_counts) > 1:
        top_cat, top_cnt = cat_counts.most_common(1)[0]
        if top_cnt >= 0.7 * row_hit_count:
            dominant_data_cat = top_cat
        else:
            dominant_data_cat = "mixed_pii"

    # 3. Context-based signal (column semantics + data type + patterns).
    has_sensitive_ctx = bool(
        _SENSITIVE_CONTEXT_RE.search(normalized)
        or _CONTACT_CONTEXT_RE.search(normalized)
        or _GOV_CONTEXT_RE.search(normalized)
        or _FINANCIAL_CONTEXT_RE.search(normalized)
    )
    has_direct_personal_ctx = bool(_DIRECT_PERSONAL_CONTEXT_RE.search(normalized))
    has_benign_ctx = bool(_BENIGN_BUSINESS_NAME_RE.search(normalized) or _SAFE_DATE_NAME_RE.search(normalized))

    # Date-of-birth context: only classify dates as dob_address with birth context.
    dob_ctx_cat: str | None = None
    if _BIRTH_CONTEXT_RE.search(normalized) and not _SAFE_DATE_NAME_RE.search(normalized):
        if is_date or not non_empty or any(_DATE_LIKE_RE.fullmatch(str(v).strip()) for v in non_empty[:10]):
            dob_ctx_cat = "dob_address"

    # Combine all three methods carefully to assign category, method, confidence, and reason.
    if name_cat:
        if row_hit_count > 0 and dominant_data_cat:
            final_cat = name_cat if dominant_data_cat == name_cat or name_cat != "dob_address" else dominant_data_cat
            if dominant_data_cat == "mixed_pii":
                final_cat = "mixed_pii"
            return {
                "column_name": column_name,
                "pii_category": final_cat,
                "candidate_category": final_cat,
                "is_pii": True,
                "detection_method": "hybrid",
                "confidence_level": "high",
                "confidence_score": 0.98,
                "reason": (
                    f"{name_reason}, corroborated by PII patterns in "
                    f"{row_hit_count}/{non_empty_n} sampled values."
                ),
            }
        # Column name alone with missing/null/opaque values (e.g., hashed tokens or SQL AST-only checks).
        return {
            "column_name": column_name,
            "pii_category": name_cat,
            "candidate_category": name_cat,
            "is_pii": True,
            "detection_method": "column_name",
            "confidence_level": "high" if name_score >= 0.9 else "medium",
            "confidence_score": round(name_score, 2),
            "reason": f"{name_reason}.",
        }

    if dob_ctx_cat:
        method: DetectionMethod = "hybrid" if non_empty else "context"
        return {
            "column_name": column_name,
            "pii_category": dob_ctx_cat,
            "candidate_category": dob_ctx_cat,
            "is_pii": True,
            "detection_method": method,
            "confidence_level": "high" if non_empty else "medium",
            "confidence_score": 0.9 if non_empty else 0.78,
            "reason": "Birth-date column semantics combined with date type/format.",
        }

    # Strong or moderate local value patterns on unknown/generic columns (e.g., field_27, customer_reference).
    if row_hit_count > 0 and dominant_data_cat:
        strong_threshold = (
            (row_hit_count >= 2 and match_ratio >= 0.6)
            or (non_empty_n == 1 and exact_hit_count == 1)
            or (match_ratio >= 0.8 and exact_hit_count >= 1)
        )
        moderate_threshold = (
            (match_ratio >= 0.35 and row_hit_count >= 2)
            or (has_sensitive_ctx and row_hit_count >= 1 and match_ratio >= 0.25)
            or (non_empty_n <= 3 and exact_hit_count >= 1)
            or (non_empty_n == 1 and row_hit_count == 1 and dominant_data_cat != "dob_address")
        )
        # Address keyword context + embedded street matches boost confidence.
        if dominant_data_cat == "dob_address" and _ADDRESS_CONTEXT_RE.search(normalized) and match_ratio >= 0.3:
            strong_threshold = True

        if strong_threshold and not (has_benign_ctx and exact_hit_count == 0):
            score = min(0.97, 0.84 + 0.08 * match_ratio + (0.05 if has_sensitive_ctx else 0.0))
            method = "hybrid" if has_sensitive_ctx else "data_pattern"
            return {
                "column_name": column_name,
                "pii_category": dominant_data_cat,
                "candidate_category": dominant_data_cat,
                "is_pii": True,
                "detection_method": method,
                "confidence_level": "high",
                "confidence_score": round(score, 2),
                "reason": (
                    f"Locally detected {dominant_data_cat} pattern in "
                    f"{row_hit_count}/{non_empty_n} ({round(match_ratio * 100)}%) sampled values"
                    + (" with corroborating column context." if has_sensitive_ctx else ".")
                ),
            }

        if moderate_threshold and not (has_benign_ctx and exact_hit_count == 0):
            score = min(0.84, 0.62 + 0.15 * match_ratio + (0.07 if has_sensitive_ctx else 0.0))
            method = "hybrid" if (has_sensitive_ctx or has_direct_personal_ctx) else "data_pattern"
            return {
                "column_name": column_name,
                "pii_category": dominant_data_cat,
                "candidate_category": dominant_data_cat,
                "is_pii": True,
                "detection_method": method,
                "confidence_level": "medium",
                "confidence_score": round(score, 2),
                "reason": (
                    f"Locally detected mixed/partial {dominant_data_cat} pattern in "
                    f"{row_hit_count}/{non_empty_n} ({round(match_ratio * 100)}%) sampled values."
                ),
            }

        # Sparse/ambiguous candidate: do not over-classify text columns as confirmed PII,
        # but expose low-confidence candidate so prompt profilers stay conservative.
        return {
            "column_name": column_name,
            "pii_category": None,
            "candidate_category": dominant_data_cat,
            "is_pii": False,
            "detection_method": "data_pattern",
            "confidence_level": "low",
            "confidence_score": round(min(0.45, 0.25 + 0.2 * match_ratio), 2),
            "reason": (
                f"Low-confidence {dominant_data_cat} candidate in "
                f"{row_hit_count}/{non_empty_n} sampled values; kept conservative."
            ),
        }

    # Explicit personal/PII context columns without clear pattern matches (or empty samples).
    if has_direct_personal_ctx and not is_int and not is_float and not is_date:
        if non_empty_n == 0:
            return {
                "column_name": column_name,
                "pii_category": "mixed_pii",
                "candidate_category": "mixed_pii",
                "is_pii": True,
                "detection_method": "context",
                "confidence_level": "medium",
                "confidence_score": 0.72,
                "reason": f"Column name '{col_display}' indicates personal/PII information and no samples contradict it.",
            }
        # Benign/ambiguous non-matching samples -> flag low-confidence conservative candidate only.
        return {
            "column_name": column_name,
            "pii_category": None,
            "candidate_category": "mixed_pii",
            "is_pii": False,
            "detection_method": "context",
            "confidence_level": "low",
            "confidence_score": 0.4,
            "reason": (
                f"Column name '{col_display}' suggests personal context, but "
                f"{non_empty_n} sampled values do not match structured PII patterns."
            ),
        }

    return {
        "column_name": column_name,
        "pii_category": None,
        "candidate_category": None,
        "is_pii": False,
        "detection_method": "none",
        "confidence_level": "none",
        "confidence_score": 0.0,
        "reason": (
            "No non-null sample values and column name does not indicate PII."
            if non_empty_n == 0
            else f"No PII column-name, context, or data-pattern indicators across {non_empty_n} sampled values."
        ),
    }


def classify_pii_column(
    column_name: str | None,
    extra_pii_columns: dict[str, str] | set[str] | list[str] | None = None,
    *,
    data_type: str | None = None,
    sample_values: Sequence[Any] | None = None,
) -> str | None:
    """Return the detected PII category for a column, or None if not PII."""

    assessment = assess_pii_column(
        column_name,
        extra_pii_columns=extra_pii_columns,
        data_type=data_type,
        sample_values=sample_values,
    )
    return assessment["pii_category"]


def mask_pii_value(value: Any, category: str) -> Any:
    """Deterministically mask a non-null PII value without exposing raw content."""

    if value is None:
        return None
    digest = hashlib.sha256(f"{category}:{value}".encode("utf-8")).hexdigest()[:8]
    return f"[MASKED_{category.upper()}:{digest}]"


def find_pii_references_in_sql(
    sql: str,
    dialect: str,
    table_columns: dict[str, list[str]] | None = None,
    extra_pii_columns: dict[str, str] | set[str] | list[str] | None = None,
    table_profiles: dict[str, dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Inspect SQL AST for explicit PII column usage or star projections over PII tables."""

    try:
        ast = sqlglot.parse_one(sql, read=dialect)
    except Exception:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    table_aliases: dict[str, str] = {}
    referenced_tables: list[str] = []
    for table in ast.find_all(exp.Table):
        if table.name:
            tname = table.name.lower()
            referenced_tables.append(tname)
            if table.alias:
                table_aliases[table.alias.lower()] = tname
            table_aliases[tname] = tname

    profile_lookup: dict[tuple[str, str], str] = {}
    if table_profiles:
        for tname, tdata in table_profiles.items():
            cols_meta = tdata.get("columns", {})
            for cname, cmeta in cols_meta.items():
                if cmeta.get("pii_category"):
                    profile_lookup[(tname.lower(), cname.lower())] = str(cmeta["pii_category"])

    def _resolve_col_category(cname: str, table_hint: str | None = None) -> str | None:
        if table_hint and (table_hint.lower(), cname.lower()) in profile_lookup:
            return profile_lookup[(table_hint.lower(), cname.lower())]
        for rt in referenced_tables:
            if (rt, cname.lower()) in profile_lookup:
                return profile_lookup[(rt, cname.lower())]
        return classify_pii_column(cname, extra_pii_columns)

    for col in ast.find_all(exp.Column):
        if isinstance(col.this, exp.Star):
            continue
        cname = col.name
        t_hint = table_aliases.get(col.table.lower(), col.table.lower()) if col.table else None
        category = _resolve_col_category(cname, t_hint)
        if category:
            key = (cname.lower(), category)
            if key not in seen:
                seen.add(key)
                findings.append({"column": cname, "category": category, "source": "sql_ast"})

    if table_columns:
        normalized_table_cols = {
            t.lower(): list(cols) for t, cols in table_columns.items()
        }
        for star in ast.find_all(exp.Star):
            if isinstance(star.parent, exp.Count):
                continue
            parent = star.parent
            if isinstance(parent, exp.Column) and parent.table:
                target_tables = [table_aliases.get(parent.table.lower(), parent.table.lower())]
            else:
                target_tables = list(dict.fromkeys(referenced_tables))
            for tname in target_tables:
                for col_name in normalized_table_cols.get(tname, []):
                    category = _resolve_col_category(col_name, tname)
                    if category:
                        key = (col_name.lower(), category)
                        if key not in seen:
                            seen.add(key)
                            findings.append(
                                {
                                    "column": col_name,
                                    "category": category,
                                    "source": f"star_expansion:{tname}",
                                }
                            )

    return findings


def _projected_pii_indexes(
    sql: str,
    dialect: str,
    columns: list[str],
    extra_pii_columns: dict[str, str] | set[str] | list[str] | None = None,
    rows: Sequence[Sequence[Any]] | None = None,
) -> dict[int, str]:
    """Identify result column indices containing PII via name, AST source, or local values."""

    pii_indexes: dict[int, str] = {}
    for idx, col_name in enumerate(columns):
        col_samples = [r[idx] for r in (rows or ()) if idx < len(r)]
        cat = classify_pii_column(
            col_name,
            extra_pii_columns=extra_pii_columns,
            sample_values=col_samples or None,
        )
        if cat:
            pii_indexes[idx] = cat

    try:
        ast = sqlglot.parse_one(sql, read=dialect)
        if isinstance(ast, exp.Select):
            for idx, expr in enumerate(ast.expressions):
                if idx >= len(columns) or idx in pii_indexes:
                    continue
                base = expr.this if isinstance(expr, exp.Alias) else expr
                if isinstance(base, exp.Column) and not isinstance(base.this, exp.Star):
                    col_samples = [r[idx] for r in (rows or ()) if idx < len(r)]
                    cat = classify_pii_column(
                        base.name,
                        extra_pii_columns=extra_pii_columns,
                        sample_values=col_samples or None,
                    )
                    if cat:
                        pii_indexes[idx] = cat
    except Exception:
        pass

    return pii_indexes


def enforce_pii_policy(
    sql: str,
    dialect: str,
    columns: list[str] | None = None,
    rows: list[list[Any]] | None = None,
    pii_mode: PiiMode = "mask",
    extra_pii_columns: dict[str, str] | set[str] | list[str] | None = None,
    table_columns: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Enforce PII policy ('mask', 'deny', or 'allow') on SQL and query output."""

    if pii_mode not in ("mask", "deny", "allow"):
        raise ValueError(f"Unsupported pii_mode: {pii_mode}")

    if pii_mode == "allow":
        return {
            "rows": rows or [],
            "masked_columns": [],
            "denied": False,
        }

    cols = list(columns or [])
    raw_rows = list(rows or [])

    if pii_mode == "deny":
        sql_hits = find_pii_references_in_sql(
            sql,
            dialect=dialect,
            table_columns=table_columns,
            extra_pii_columns=extra_pii_columns,
        )
        projected = _projected_pii_indexes(
            sql, dialect, cols, extra_pii_columns=extra_pii_columns, rows=raw_rows
        )
        col_hits = [
            {"column": cols[idx], "category": cat}
            for idx, cat in projected.items()
            if idx < len(cols)
        ]
        all_hits = sql_hits or col_hits
        if all_hits:
            cols_str = ", ".join(sorted({h["column"] for h in all_hits}))
            raise AuthorizationError(
                f"Access to PII column(s) denied by policy: {cols_str}"
            )
        return {"rows": raw_rows, "masked_columns": [], "denied": False}

    # pii_mode == "mask"
    pii_map = _projected_pii_indexes(
        sql, dialect, cols, extra_pii_columns=extra_pii_columns, rows=raw_rows
    )
    if not pii_map:
        return {"rows": raw_rows, "masked_columns": [], "denied": False}

    masked_rows = []
    for row in raw_rows:
        new_row = list(row)
        for idx, category in pii_map.items():
            if idx < len(new_row):
                new_row[idx] = mask_pii_value(new_row[idx], category)
        masked_rows.append(new_row)

    masked_cols = sorted({cols[idx] for idx in pii_map if idx < len(cols)})
    return {
        "rows": masked_rows,
        "masked_columns": masked_cols,
        "denied": False,
    }
