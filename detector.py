"""
detector.py - Heuristic Phishing URL Detection Engine for CyberShield.

Purpose:
    Analyzes validated URLs purely from their structure and text patterns.
    This module is intentionally separated from the Streamlit UI (`app.py`)
    so it can be unit-tested, reused in a CLI/API, or extended later with
    external threat intelligence and machine learning models.

Security Guarantee:
    This engine performs STATIC analysis only. It NEVER fetches, visits,
    pings, DNS-resolves, or executes any submitted URL.

Classification Thresholds (0-100):
    -  0 - 24 : Low Risk
    - 25 - 49 : Suspicious
    - 50 - 100: High Risk

Note:
    This is a heuristic assessment and NOT a guarantee of website safety.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from validator import OBFUSCATED_IPV4_RE, ValidationResult, split_domain_parts, validate_url

# ---------------------------------------------------------------------------
# Heuristic Knowledge Bases (kept transparent and easy to update)
# ---------------------------------------------------------------------------

DISCLAIMER_TEXT = (
    "This result is a heuristic assessment based on URL structure and pattern rules. "
    "It is NOT a guarantee that a website is completely safe or definitively malicious."
)

# Known URL shortening domains that hide the true destination URL.
URL_SHORTENERS = {
    "bit.ly", "bitly.com", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at", "rebrand.ly",
    "tiny.cc", "bl.ink", "s.id", "t.ly", "v.gd", "clck.ru", "shorte.st",
    "adf.ly", "lnkd.in", "db.tt", "qr.ae", "soo.gd", "x.co",
}

# High-signal keywords commonly used in phishing URLs to create urgency or
# trick users into entering credentials.
PHISHING_KEYWORDS = {
    "login", "log-in", "signin", "sign-in", "verify", "verification",
    "update", "secure", "security", "account", "banking", "bank",
    "password", "passwd", "confirm", "wallet", "suspended", "suspend",
    "locked", "unlock", "billing", "invoice", "refund", "urgent",
    "claim", "prize", "reward", "gift", "winner", "free", "kyc",
    "otp", "webscr", "recover", "recovery", "validate", "authenticate",
    "credential", "credentials", "support-ticket", "alert",
}

# Major brands frequently impersonated in phishing domains.
# Key = brand keyword, Value = official registered domain(s).
IMPERSONATED_BRANDS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "google.co.in", "google.co.uk", "youtube.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "github": ("github.com",),
    "chase": ("chase.com",),
    "citibank": ("citi.com", "citibank.com"),
    "wellsfargo": ("wellsfargo.com",),
    "hdfcbank": ("hdfcbank.com",),
    "icicibank": ("icicibank.com",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
}

# TLDs frequently abused in disposable/phishing campaigns (heuristic signal only —
# legitimate websites also exist on some of these TLDs!).
SUSPICIOUS_TLDS = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top",
    "click", "loan", "work", "pw", "buzz", "icu", "monster",
    "rest", "fit", "cam", "cfd", "sbs", "quest", "shop", "vip",
    "support", "security", "account", "download",
}

# Common digit/letter lookalike substitutions used in typosquatting attacks.
LOOKALIKE_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"paypa[1l!]", re.IGNORECASE), "paypal"),
    (re.compile(r"g[0o]{2}g[1l]e", re.IGNORECASE), "google"),
    (re.compile(r"micr[0o]s[0o]ft", re.IGNORECASE), "microsoft"),
    (re.compile(r"amaz[0o]n", re.IGNORECASE), "amazon"),
    (re.compile(r"app[1l]e", re.IGNORECASE), "apple"),
    (re.compile(r"netf[1l][1i]x", re.IGNORECASE), "netflix"),
    (re.compile(r"faceb[0o]{2}k", re.IGNORECASE), "facebook"),
    (re.compile(r"[1l]nstagram", re.IGNORECASE), "instagram"),
    (re.compile(r"bank[0o]famer[1i]ca", re.IGNORECASE), "bankofamerica"),
]

# Standard web ports. Other ports (like :8080, :4444, :8443) can indicate
# temporary or attacker-hosted services.
STANDARD_PORTS = {80, 443}


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------

@dataclass
class DetectionRuleResult:
    """Represents the outcome of a single phishing detection rule."""

    rule_id: str
    name: str
    triggered: bool
    score: int
    max_score: int
    severity: str  # "None", "Low", "Medium", "High"
    category: str
    explanation: str
    evidence: str = ""
    recommendation: str = ""


@dataclass
class ScanResult:
    """Complete phishing scan report produced by `analyze_url()`."""

    url: str
    sanitized_url: str
    domain: str
    risk_score: int
    classification: str  # "Low Risk", "Suspicious", "High Risk"
    timestamp: str
    rules: List[DetectionRuleResult] = field(default_factory=list)
    components: Dict[str, object] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    url_redacted: bool = False
    disclaimer: str = DISCLAIMER_TEXT
    threat_intel_notes: List[str] = field(default_factory=list)

    @property
    def triggered_rules(self) -> List[DetectionRuleResult]:
        """Return only the rules that flagged an issue."""
        return [rule for rule in self.rules if rule.triggered]

    @property
    def passed_rules(self) -> List[DetectionRuleResult]:
        """Return rules that found no suspicious indicators."""
        return [rule for rule in self.rules if not rule.triggered]

    def to_summary_dict(self) -> Dict[str, object]:
        """Serialize a lightweight summary dictionary suitable for storage/CSV."""
        return {
            "url": self.sanitized_url,
            "domain": self.domain,
            "timestamp": self.timestamp,
            "risk_score": self.risk_score,
            "classification": self.classification,
            "triggered_count": len(self.triggered_rules),
            "triggered_rules": [rule.name for rule in self.triggered_rules],
            "url_redacted": self.url_redacted,
        }


# ---------------------------------------------------------------------------
# Future Extensibility Interface (No Paid API Required Now)
# ---------------------------------------------------------------------------

class ThreatIntelProvider(ABC):
    """
    Abstract base class for future threat-intelligence integrations.

    Future plugins can subclass this to add:
        - VirusTotal API URL reputation checks
        - Machine Learning phishing probability scores
        - WHOIS / domain age checks
        - Google Safe Browsing lookups
    """

    @abstractmethod
    def check_url(self, url: str) -> Tuple[int, List[str]]:
        """
        Return `(additional_risk_points, list_of_findings)` for the given URL.
        """


# ---------------------------------------------------------------------------
# Helper Functions
# ---------------------------------------------------------------------------

def classify_risk(score: int) -> str:
    """
    Map a numeric risk score (0-100) to the project's three classifications.

        -  0 - 24 -> 'Low Risk'
        - 25 - 49 -> 'Suspicious'
        - 50 - 100 -> 'High Risk'
    """
    if score <= 24:
        return "Low Risk"
    if score <= 49:
        return "Suspicious"
    return "High Risk"


def _tokenize(text: str) -> List[str]:
    """Split a URL segment into lowercase alphanumeric tokens for accurate keyword matching."""
    return [tok for tok in re.split(r"[^a-zA-Z0-9]+", text.lower()) if tok]


# ---------------------------------------------------------------------------
# Individual Detection Rules (each returns a DetectionRuleResult)
# ---------------------------------------------------------------------------

def _check_missing_https(validation: ValidationResult) -> DetectionRuleResult:
    """Rule 1: Check whether the URL uses unencrypted HTTP instead of HTTPS."""
    scheme = str(validation.components.get("scheme", "")).lower()
    if scheme != "https":
        reason = "HTTP was used instead of HTTPS."
        if validation.scheme_assumed:
            reason = "No scheme was provided (http:// was assumed for analysis)."
        return DetectionRuleResult(
            rule_id="missing_https",
            name="Missing HTTPS",
            triggered=True,
            score=15,
            max_score=15,
            severity="Medium",
            category="Transport Security",
            explanation=(
                "The URL does not use HTTPS encryption. Data sent over plain HTTP "
                "can be intercepted or modified on untrusted networks. Note that HTTPS "
                "alone does not prove a site is legitimate, since attackers also use HTTPS."
            ),
            evidence=f"Detected scheme: {scheme or 'none'} ({reason})",
            recommendation="Avoid entering passwords, payment details, or personal data on HTTP pages.",
        )

    return DetectionRuleResult(
        rule_id="missing_https",
        name="Missing HTTPS",
        triggered=False,
        score=0,
        max_score=15,
        severity="None",
        category="Transport Security",
        explanation="The URL uses HTTPS encryption.",
        evidence="Detected scheme: https",
        recommendation="Still verify the domain name — phishing sites can also use HTTPS.",
    )


def _check_ip_address(validation: ValidationResult) -> DetectionRuleResult:
    """Rule 2: Detect IPv4, IPv6, or obfuscated numeric IP addresses used as the host."""
    hostname = str(validation.components.get("hostname", "")).strip("[]")
    is_standard_ip = False
    is_obfuscated_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_standard_ip = True
    except ValueError:
        if hostname.isdigit() or hostname.lower().startswith("0x") or OBFUSCATED_IPV4_RE.match(hostname):
            is_obfuscated_ip = True

    if is_obfuscated_ip:
        return DetectionRuleResult(
            rule_id="ip_address",
            name="IP-Based URL (Obfuscated)",
            triggered=True,
            score=35,
            max_score=35,
            severity="High",
            category="Host Obfuscation",
            explanation=(
                "The URL hides its destination using a decimal, hexadecimal, or octal IP "
                "address instead of a normal domain name. This is a strong evasion technique "
                "commonly used in phishing links."
            ),
            evidence=f"Obfuscated IP host: {hostname}",
            recommendation="Do not open links that use obfuscated numeric IP addresses.",
        )

    if is_standard_ip:
        return DetectionRuleResult(
            rule_id="ip_address",
            name="IP-Based URL",
            triggered=True,
            score=30,
            max_score=35,
            severity="High",
            category="Host Obfuscation",
            explanation=(
                "The URL uses a raw IP address instead of a registered domain name. "
                "Legitimate public websites and banks rarely ask users to log in via an IP address."
            ),
            evidence=f"IP address host: {hostname}",
            recommendation="Verify the official domain name instead of trusting a raw IP link.",
        )

    return DetectionRuleResult(
        rule_id="ip_address",
        name="IP-Based URL",
        triggered=False,
        score=0,
        max_score=35,
        severity="None",
        category="Host Obfuscation",
        explanation="The URL uses a normal domain name rather than a raw IP address.",
        evidence=f"Hostname: {hostname}",
    )


def _check_at_symbol(validation: ValidationResult) -> DetectionRuleResult:
    """Rule 3: Detect deceptive '@' symbols used to mask the true destination host."""
    has_at_authority = bool(validation.components.get("has_at_in_authority", False))
    has_at_url = bool(validation.components.get("has_at_in_url", False))
    netloc = str(validation.components.get("netloc", ""))
    hostname = str(validation.components.get("hostname", ""))

    if has_at_authority:
        fake_prefix = netloc.rsplit("@", 1)[0]
        return DetectionRuleResult(
            rule_id="at_symbol",
            name="Suspicious '@' Symbol",
            triggered=True,
            score=35,
            max_score=35,
            severity="High",
            category="URL Deception",
            explanation=(
                "The URL contains an '@' symbol before the real domain name. Browsers "
                "treat everything before '@' as a username and navigate ONLY to the host "
                "after '@'. Attackers abuse this to disguise phishing domains as trusted brands."
            ),
            evidence=f"Disguised prefix '{fake_prefix}@' redirects to real host '{hostname}'",
            recommendation="Treat links with '@' before the domain as highly deceptive and avoid clicking them.",
        )

    if has_at_url:
        return DetectionRuleResult(
            rule_id="at_symbol",
            name="Suspicious '@' Symbol",
            triggered=True,
            score=12,
            max_score=35,
            severity="Low",
            category="URL Deception",
            explanation=(
                "The URL contains an '@' symbol in its path or query string. While sometimes "
                "legitimate (e.g., profile handles or email parameters), attackers can also use "
                "it to obscure or pre-fill target email addresses."
            ),
            evidence="Found '@' symbol outside the host authority section.",
            recommendation="Confirm whether the URL genuinely expects an '@' character (such as a profile handle).",
        )

    return DetectionRuleResult(
        rule_id="at_symbol",
        name="Suspicious '@' Symbol",
        triggered=False,
        score=0,
        max_score=35,
        severity="None",
        category="URL Deception",
        explanation="No deceptive '@' symbols were found in the URL.",
    )


def _check_url_shortener(validation: ValidationResult) -> DetectionRuleResult:
    """Rule 4: Detect known URL shortening services that conceal the final destination."""
    registered_domain = str(validation.components.get("registered_domain", "")).lower()
    hostname = str(validation.components.get("hostname", "")).lower()

    if registered_domain in URL_SHORTENERS or hostname in URL_SHORTENERS:
        return DetectionRuleResult(
            rule_id="url_shortener",
            name="URL Shortening Service",
            triggered=True,
            score=25,
            max_score=25,
            severity="Medium",
            category="Destination Masking",
            explanation=(
                "This link uses a URL shortening service. While short links are popular on "
                "social media, they hide the real destination website from the user, making "
                "them a favorite tool for phishing campaigns."
            ),
            evidence=f"Shortener domain detected: {registered_domain}",
            recommendation="Use a link previewer or confirm the full destination URL from the sender before visiting.",
        )

    return DetectionRuleResult(
        rule_id="url_shortener",
        name="URL Shortening Service",
        triggered=False,
        score=0,
        max_score=25,
        severity="None",
        category="Destination Masking",
        explanation="The URL does not appear to use a common URL shortening service.",
    )


def _check_excessive_subdomains(validation: ValidationResult) -> DetectionRuleResult:
    """Rule 5: Flag domains with too many nested subdomains (ignoring a single leading 'www')."""
    subdomain = str(validation.components.get("subdomain", "")).lower()
    if not subdomain:
        return DetectionRuleResult(
            rule_id="excessive_subdomains",
            name="Excessive Subdomains",
            triggered=False,
            score=0,
            max_score=22,
            severity="None",
            category="Domain Structure",
            explanation="No subdomains were detected.",
        )

    labels = [lbl for lbl in subdomain.split(".") if lbl]
    # Ignore a single standard 'www' prefix so normal sites aren't penalized.
    effective_labels = labels[1:] if labels and labels[0] == "www" else labels
    count = len(effective_labels)

    if count >= 4:
        return DetectionRuleResult(
            rule_id="excessive_subdomains",
            name="Excessive Subdomains",
            triggered=True,
            score=22,
            max_score=22,
            severity="High",
            category="Domain Structure",
            explanation=(
                "The URL has 4 or more subdomains. Attackers often stack subdomains "
                "(e.g., 'login.paypal.secure.account.evil.com') to push the real domain "
                "out of view on small screens."
            ),
            evidence=f"{count} subdomains detected: {'.'.join(effective_labels)}",
            recommendation="Always read the registered domain right before the TLD (e.g., .com or .co.uk).",
        )

    if count == 3:
        return DetectionRuleResult(
            rule_id="excessive_subdomains",
            name="Excessive Subdomains",
            triggered=True,
            score=15,
            max_score=22,
            severity="Medium",
            category="Domain Structure",
            explanation=(
                "The URL uses 3 subdomains, which can sometimes indicate an attempt to "
                "mimic a trusted organization's hierarchy."
            ),
            evidence=f"{count} subdomains detected: {'.'.join(effective_labels)}",
            recommendation="Check the main registered domain carefully before trusting this link.",
        )

    return DetectionRuleResult(
        rule_id="excessive_subdomains",
        name="Excessive Subdomains",
        triggered=False,
        score=0,
        max_score=22,
        severity="None",
        category="Domain Structure",
        explanation=f"Subdomain count ({count}) is within normal range.",
        evidence=f"Subdomain: {subdomain}",
    )


def _check_long_url(validation: ValidationResult) -> DetectionRuleResult:
    """Rule 6: Detect unusually long URLs that may hide suspicious parameters or redirects."""
    length = int(validation.components.get("length", len(validation.normalized_url)))

    if length > 120:
        return DetectionRuleResult(
            rule_id="long_url",
            name="Unusually Long URL",
            triggered=True,
            score=18,
            max_score=18,
            severity="Medium",
            category="URL Length",
            explanation=(
                "This URL is over 120 characters long. Very long URLs are sometimes used "
                "to hide malicious redirects, encoded data, or deceptive words beyond the "
                "visible part of the browser address bar."
            ),
            evidence=f"URL length: {length} characters (threshold: > 120)",
            recommendation="Inspect the entire URL carefully, especially the domain name near the start.",
        )

    if length > 75:
        return DetectionRuleResult(
            rule_id="long_url",
            name="Unusually Long URL",
            triggered=True,
            score=10,
            max_score=18,
            severity="Low",
            category="URL Length",
            explanation=(
                "This URL is longer than 75 characters. While legitimate deep links and "
                "tracking links can be long, phishing URLs frequently pad length to reduce readability."
            ),
            evidence=f"URL length: {length} characters (threshold: > 75)",
            recommendation="Focus on the domain name rather than the long path or query string.",
        )

    return DetectionRuleResult(
        rule_id="long_url",
        name="Unusually Long URL",
        triggered=False,
        score=0,
        max_score=18,
        severity="None",
        category="URL Length",
        explanation=f"URL length ({length} characters) is normal.",
        evidence=f"URL length: {length} characters",
    )


def _check_excessive_hyphens(validation: ValidationResult) -> DetectionRuleResult:
    """Rule 7: Detect excessive hyphens in the hostname (common in spoofed domains)."""
    hostname = str(validation.components.get("hostname", "")).lower()
    # Ignore hyphens created solely by punycode prefix ('xn--').
    sanitized_host = hostname.replace("xn--", "")
    hyphen_count = sanitized_host.count("-")

    if hyphen_count >= 4:
        return DetectionRuleResult(
            rule_id="excessive_hyphens",
            name="Excessive Hyphens",
            triggered=True,
            score=18,
            max_score=18,
            severity="Medium",
            category="Domain Structure",
            explanation=(
                "The domain contains 4 or more hyphens. Phishing sites commonly combine "
                "brand and action words with hyphens (e.g., 'secure-paypal-login-check.com') "
                "because the legitimate single-word domain is already taken."
            ),
            evidence=f"{hyphen_count} hyphens found in hostname '{hostname}'",
            recommendation="Legitimate organizations usually use short, clean domain names with few hyphens.",
        )

    if hyphen_count >= 3:
        return DetectionRuleResult(
            rule_id="excessive_hyphens",
            name="Excessive Hyphens",
            triggered=True,
            score=12,
            max_score=18,
            severity="Medium",
            category="Domain Structure",
            explanation=(
                "The domain contains 3 hyphens, which is uncommon for major trusted websites "
                "and is often seen in fake login pages."
            ),
            evidence=f"{hyphen_count} hyphens found in hostname '{hostname}'",
            recommendation="Double-check the spelling and official domain of the organization.",
        )

    return DetectionRuleResult(
        rule_id="excessive_hyphens",
        name="Excessive Hyphens",
        triggered=False,
        score=0,
        max_score=18,
        severity="None",
        category="Domain Structure",
        explanation=f"Hyphen count ({hyphen_count}) in the domain is normal.",
        evidence=f"Host hyphens: {hyphen_count}",
    )


def _check_suspicious_keywords(validation: ValidationResult) -> DetectionRuleResult:
    """
    Rule 8: Detect phishing-related keywords and brand impersonation.

    Smart context check:
        - A trusted brand appearing inside the hostname of an UNRELATED registered
          domain (e.g., 'paypal.security-check.com') is treated as a high-signal indicator.
        - On the brand's own official domain (e.g., 'https://www.paypal.com/signin'),
          we do not trigger a brand-impersonation penalty.
    """
    hostname = str(validation.components.get("hostname", "")).lower()
    registered_domain = str(validation.components.get("registered_domain", "")).lower()
    path = str(validation.components.get("path", "")).lower()
    query = str(validation.components.get("query", "")).lower()

    host_tokens = _tokenize(hostname)
    path_query_tokens = _tokenize(f"{path} {query}")
    all_tokens = set(host_tokens + path_query_tokens)

    matched_keywords = sorted(kw for kw in PHISHING_KEYWORDS if kw in all_tokens)
    # Also check exact hyphenated phrases in full host/path.
    combined_lower = f"{hostname}{path}"
    for kw in ("log-in", "sign-in", "support-ticket"):
        if kw in combined_lower and kw not in matched_keywords:
            matched_keywords.append(kw)
    matched_keywords = sorted(set(matched_keywords))

    # Detect potential brand impersonation inside the hostname.
    impersonated_brands: List[str] = []
    for brand, official_domains in IMPERSONATED_BRANDS.items():
        if brand in host_tokens or (len(brand) >= 5 and brand in hostname):
            if registered_domain not in official_domains:
                impersonated_brands.append(brand)

    # Check if the host itself is one of the known official domains for a brand.
    is_official_brand_domain = any(
        registered_domain in domains for domains in IMPERSONATED_BRANDS.values()
    )

    if not matched_keywords and not impersonated_brands:
        return DetectionRuleResult(
            rule_id="suspicious_keywords",
            name="Suspicious Keywords",
            triggered=False,
            score=0,
            max_score=30,
            severity="None",
            category="Content Indicators",
            explanation="No high-risk phishing keywords or brand impersonation terms were detected.",
        )

    # Score calculation:
    # - Up to +24 for suspicious keywords (+8 per keyword, max 3 counted)
    # - +15 if a major brand name appears in an unofficial domain
    # - Cap total rule contribution at 30 so no single rule dominates unfairly.
    keyword_score = min(len(matched_keywords) * 8, 24)
    # Reduce noise slightly for official brand login paths (e.g., https://www.paypal.com/signin).
    if is_official_brand_domain and not impersonated_brands and len(matched_keywords) <= 2:
        keyword_score = min(keyword_score, 8)

    brand_score = 15 if impersonated_brands else 0
    total_score = min(keyword_score + brand_score, 30)

    if impersonated_brands:
        severity = "High"
    elif total_score >= 16:
        severity = "Medium"
    else:
        severity = "Low"

    evidence_parts = []
    if matched_keywords:
        evidence_parts.append("Keywords: " + ", ".join(matched_keywords[:8]))
    if impersonated_brands:
        evidence_parts.append(
            f"Brand name(s) outside official domain '{registered_domain}': "
            + ", ".join(impersonated_brands)
        )

    explanation = (
        "The URL contains words frequently used in phishing lures (such as login, verify, "
        "account, or urgent). "
    )
    if impersonated_brands:
        explanation += (
            "Crucially, a well-known brand name appears inside a domain that does NOT match "
            "the brand's official website — a strong sign of impersonation."
        )
    else:
        explanation += (
            "Legitimate pages can also contain words like 'login', so evaluate this signal "
            "alongside the domain name and other warnings."
        )

    return DetectionRuleResult(
        rule_id="suspicious_keywords",
        name="Suspicious Keywords",
        triggered=True,
        score=total_score,
        max_score=30,
        severity=severity,
        category="Content Indicators",
        explanation=explanation,
        evidence=" | ".join(evidence_parts),
        recommendation="Navigate directly to the company's official website by typing it manually instead of clicking links.",
    )


def _check_suspicious_domain_patterns(validation: ValidationResult) -> DetectionRuleResult:
    """
    Rule 9: Detect suspicious domain and URL structural patterns:
        - Punycode / Internationalized Domain Name (IDN) homograph attacks (`xn--`)
        - Digit/letter lookalike brand substitutions (e.g., `paypa1`, `g00gle`)
        - Commonly abused top-level domains (e.g., `.zip`, `.tk`, `.xyz`, `.click`)
        - Non-standard web ports (e.g., `:8080`, `:4444`)
        - Double-slash (`//`) redirection inside the URL path
        - Excessive numeric digits or underscores in the registered domain
    """
    hostname = str(validation.components.get("hostname", "")).lower()
    registered_domain = str(validation.components.get("registered_domain", "")).lower()
    tld = str(validation.components.get("tld", "")).lower()
    port = validation.components.get("port")
    path = str(validation.components.get("path", ""))
    is_ip = bool(validation.components.get("is_ip", False))

    findings: List[str] = []
    score = 0

    # 1. Punycode / IDN Homograph attack
    if "xn--" in hostname:
        findings.append(f"Punycode (IDN) encoding detected in hostname '{hostname}' (possible lookalike characters)")
        score += 25

    # 2. Lookalike digit substitutions (typosquatting)
    if not is_ip:
        for pattern, brand in LOOKALIKE_PATTERNS:
            match = pattern.search(hostname)
            if match:
                matched_text = match.group(0).lower()
                # Only trigger if it differs from the legitimate spelling!
                if matched_text != brand:
                    findings.append(f"Lookalike brand spelling '{matched_text}' mimicking '{brand}'")
                    score += 25
                    break

    # 3. Commonly abused TLD
    if tld and tld in SUSPICIOUS_TLDS:
        findings.append(f"Uses high-abuse TLD '.{tld}'")
        score += 15

    # 4. Non-standard port
    if port is not None and int(port) not in STANDARD_PORTS:
        findings.append(f"Uses non-standard web port ':{port}'")
        score += 15

    # 5. Double-slash redirection inside path
    if "//" in path:
        findings.append("Contains '//' inside the URL path (possible open redirect)")
        score += 15

    # 6. Heavy digit mixing inside the registered domain name (excluding IP addresses)
    if not is_ip and registered_domain:
        domain_label = registered_domain.split(".")[0]
        digit_count = sum(ch.isdigit() for ch in domain_label)
        if digit_count >= 4 and len(domain_label) > 0 and (digit_count / len(domain_label)) >= 0.4:
            findings.append(f"Domain label '{domain_label}' contains unusually many digits ({digit_count})")
            score += 12

    if not findings:
        return DetectionRuleResult(
            rule_id="suspicious_domain_patterns",
            name="Suspicious Domain Patterns",
            triggered=False,
            score=0,
            max_score=35,
            severity="None",
            category="Domain Reputation Patterns",
            explanation="No punycode, lookalike spellings, abused TLDs, non-standard ports, or path redirects were detected.",
        )

    capped_score = min(score, 35)
    severity = "High" if capped_score >= 25 else "Medium"

    return DetectionRuleResult(
        rule_id="suspicious_domain_patterns",
        name="Suspicious Domain Patterns",
        triggered=True,
        score=capped_score,
        max_score=35,
        severity=severity,
        category="Domain Reputation Patterns",
        explanation=(
            "One or more unusual structural or domain-naming patterns were detected. "
            "Attackers frequently use lookalike spellings, punycode characters, abused "
            "domain endings, odd ports, or embedded redirects to deceive visitors."
        ),
        evidence=" | ".join(findings),
        recommendation="Verify every single character in the domain name carefully before interacting with the site.",
    )


# ---------------------------------------------------------------------------
# Public Engine Entry Point
# ---------------------------------------------------------------------------

def analyze_url(
    raw_url: str,
    threat_intel_providers: Optional[List[ThreatIntelProvider]] = None,
) -> ScanResult:
    """
    Validate and scan a URL using CyberShield's heuristic detection engine.

    Raises:
        ValueError: If the URL is malformed or uses an unsupported/unsafe scheme.

    Parameters:
        raw_url: The URL string entered by the user.
        threat_intel_providers: Optional list of future `ThreatIntelProvider`
            plugins (e.g., VirusTotal API or ML model wrapper). Not required
            for the initial offline version.
    """
    validation = validate_url(raw_url)
    if not validation.is_valid:
        raise ValueError(validation.error_message)

    # Execute all 9 core phishing detection rules.
    rule_results: List[DetectionRuleResult] = [
        _check_missing_https(validation),
        _check_ip_address(validation),
        _check_at_symbol(validation),
        _check_url_shortener(validation),
        _check_excessive_subdomains(validation),
        _check_long_url(validation),
        _check_excessive_hyphens(validation),
        _check_suspicious_keywords(validation),
        _check_suspicious_domain_patterns(validation),
    ]

    total_score = sum(rule.score for rule in rule_results)
    threat_intel_notes: List[str] = []

    # Optional future extension point for external APIs or ML models.
    if threat_intel_providers:
        for provider in threat_intel_providers:
            try:
                extra_score, notes = provider.check_url(validation.normalized_url)
                total_score += max(0, int(extra_score))
                threat_intel_notes.extend(notes)
            except Exception as exc:
                threat_intel_notes.append(f"Threat intel provider warning: {exc}")

    # Clamp final score strictly within 0 to 100.
    final_score = max(0, min(100, total_score))
    classification = classify_risk(final_score)

    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    domain = str(validation.components.get("hostname", ""))
    sanitized_url = str(validation.components.get("sanitized_url", validation.normalized_url))
    url_redacted = bool(validation.components.get("url_redacted", False))

    return ScanResult(
        url=validation.normalized_url,
        sanitized_url=sanitized_url,
        domain=domain,
        risk_score=final_score,
        classification=classification,
        timestamp=timestamp,
        rules=rule_results,
        components=validation.components,
        warnings=validation.warnings,
        url_redacted=url_redacted,
        disclaimer=DISCLAIMER_TEXT,
        threat_intel_notes=threat_intel_notes,
    )
