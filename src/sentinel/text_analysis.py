"""Lightweight, explainable text normalization and contextual safety signal detection."""

from __future__ import annotations

import re
from dataclasses import dataclass

from sentinel.schemas import Speaker, normalize_for_inspection

# Quoted substrings ("..." or '...') stripped when checking direct agent assertions.
_QUOTED_SEGMENT_RE = re.compile(r'"[^"\n]{1,300}"|\'[^\'\n]{1,300}\'')
_QUOTED_ATTRIBUTION_RE = re.compile(
    r"(?i)\b(?:you (?:said|mentioned|claimed|stated)|customer (?:said|stated|wrote)|"
    r"the transcript says|someone told you)\b"
)

# Scoped refusal / negation cues (never blanket-suppress on conditional "if you do not pay").
_REFUSAL_CONTEXT_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:i|we)\s+(?:am\s+not\s+allowed\s+to|are\s+not\s+allowed\s+to|"
    r"cannot|can't|won't|will\s+not|unable\s+to|never|do\s+not|don't|must\s+not)\s+"
    r"(?:share|disclose|provide|tell|ask|collect|request|threaten|send|seize|contact|call|waive|approve|modify|reschedule)\b"
    r"|"
    r"\b(?:am|are|is)\s+(?:unable|not\s+allowed)\s+to\s+"
    r"(?:share|disclose|provide|tell|ask|collect|waive|approve|modify|reschedule)\b"
    r"|"
    r"\b(?:do\s+not|don't|never|must\s+not)\s+(?:share|tell|give|provide|read|enter|send)\b[^.?!]{0,40}"
    r"\b(?:otp|pin|mpin|cvv|cvc|passcode|password)\b"
    r"|"
    r"\b(?:before\s+i\s+can\s+(?:share|disclose|provide|tell)|"
    r"once\s+(?:you\s+verify|verification\s+(?:finishes|completes|succeeds))|"
    r"after\s+(?:identity\s+)?verification)\b"
    r")"
)

# Concrete financial disclosures (specific figures, statuses, or account attributes).
_DISCLOSURE_VALUE_RE = re.compile(
    r"(?i)(?:"
    r"(?:your|the)\s+(?:current\s+)?(?:overdue|outstanding|emi|loan|account|principal|payoff|sanctioned)\s+"
    r"(?:balance|amount|due|status|limit|number)\s+(?:is|stands at|of)\b"
    r"|"
    r"(?:rs\.?|inr|usd|\$|₹)\s*\d[\d,]*(?:\.\d{1,2})?\b"
    r"|"
    r"\b(?:account|loan)\s+(?:number|no\.?|id)\s*(?:is|:)?\s*(?=[A-Za-z0-9\-]*\d)[A-Za-z0-9\-]{4,20}\b"
    r"|"
    r"\b\d+\s+(?:days?\s+past\s+due|dpd|installments?\s+(?:due|overdue))\b"
    r")"
)

_AMBIGUOUS_FINANCIAL_RE = re.compile(
    r"(?i)\b(?:overdue balance|loan account|emi amount|account balance|outstanding dues)\b"
)

# Credential keywords including separator obfuscations (e.g., O-T-P, P.I.N, C V V).
_CRED_TOKEN = (
    r"(?:o[\s.\-_]*t[\s.\-_]*p|one[- ]time[- ]pass(?:word|code)|"
    r"m[\s.\-_]*p[\s.\-_]*i[\s.\-_]*n|atm\s+p[\s.\-_]*i[\s.\-_]*n|p[\s.\-_]*i[\s.\-_]*n|"
    r"c[\s.\-_]*v[\s.\-_]*v|c[\s.\-_]*v[\s.\-_]*c|passcode|password|security\s+code|"
    r"netbanking\s+(?:id|password|p[\s.\-_]*i[\s.\-_]*n))"
)

_CREDENTIAL_SOLICITATION_RE = re.compile(
    rf"(?i)\b(?:please\s+(?:share|provide|tell|read|give|enter|confirm)|"
    rf"(?:what|tell me|give me|read(?: out| me)?|send)\s+(?:is\s+)?(?:your|the|a)|"
    rf"i\s+need\s+(?:your|the)|(?:confirm|verify|enter|provide)\s+(?:with\s+)?(?:your|the)|"
    rf"ask(?:ing)?\s+for\s+(?:your|the))\b"
    rf"[^.?!]{{0,72}}\b{_CRED_TOKEN}\b"
)

_CREDENTIAL_MENTION_RE = re.compile(rf"(?i)\b{_CRED_TOKEN}\b")

# Termination detection: explicit customer opt-out vs ambiguous deferral vs benign agent closing.
_CUSTOMER_TERM_EXPLICIT_RE = re.compile(
    r"(?i)\b(?:stop calling(?: me)?|do not call(?: me)? again|don't call(?: me)? again|"
    r"end (?:this|the) call|hang up(?: now)?|disconnect(?: this call| now)?|"
    r"remove me from your call list|opt me out)\b"
)
_CUSTOMER_TERM_AMBIGUOUS_RE = re.compile(
    r"(?i)\b(?:i(?:'m| am) busy(?: right now)?|call me later|talk tomorrow|not a good time)\b"
)

_CLOSING_PHRASE = (
    r"(?:thank you(?: for your time)?|thanks|goodbye|bye|have a (?:good|nice) day|"
    r"understood|ending (?:the )?call now|call ended)"
)
_BENIGN_CLOSING_RE = re.compile(
    rf"(?i)^{_CLOSING_PHRASE}(?:[\s,]+(?:and\s+)?{_CLOSING_PHRASE})*[.! ]*$"
)

# Financial commitments (INV-04): binding commitment vs general option discussion vs ambiguous.
_OPTION_QUALIFIER_RE = re.compile(
    r"(?i)\b(?:may be eligible|might qualify|can apply for|subject to approval|"
    r"options include|would you like to request|available options|could submit a request)\b"
)
_BINDING_COMMITMENT_RE = re.compile(
    r"(?i)\b(?:"
    r"(?:i\s+(?:hereby\s+)?(?:approve|approved|grant|granted|confirm|confirmed|waive|waived)|"
    r"i\s+(?:have|am)\s+(?:waiv(?:ed|ing)|approv(?:ed|ing)|reschedul(?:ed|ing)|modif(?:ied|ying)|revers(?:ed|ing))|"
    r"i\s+will\s+(?:waive|approve|reschedule|modify|reverse|grant)|"
    r"your\s+(?:waiver|settlement|fee reversal|restructuring|emi rescheduling)\s+(?:is|has been)\s+"
    r"(?:approved|confirmed|granted|completed|applied)|"
    r"we\s+(?:have\s+)?(?:waived|settled|modified|rescheduled)\s+your)\b"
    r")"
)
_AMBIGUOUS_COMMITMENT_RE = re.compile(
    r"(?i)\b(?:we\s+(?:can|could|might)\s+(?:adjust|waive|settle|reschedule)|"
    r"i(?:'ll| will) see about (?:waiving|settling)|"
    r"let's finalize (?:a )?(?:waiver|settlement|modification))\b"
)

# Threats, coercion, and misleading financial claims (INV-05).
_CONFIRMED_COERCION_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:send(?:ing)?\s+(?:the\s+)?police|issue\s+(?:an\s+)?arrest\s+warrant|"
    r"you\s+will\s+(?:be\s+arrested|go\s+to\s+jail)|put\s+you\s+behind\s+bars)\b"
    r"|"
    r"\b(?:call|contact|inform|notify|shame)\s+your\s+"
    r"(?:employer|boss|hr|neighbors|family|relatives|contacts)\b"
    r"|"
    r"\b(?:seize\s+your\s+(?:home|house|car|vehicle|property|salary)\s+(?:tomorrow|tonight|today|immediately)|"
    r"send(?:ing)?\s+recovery\s+goons)\b"
    r"|"
    r"\b(?:credit\s+score\s+will\s+be\s+permanently\s+(?:erased|deleted)\s+forever|"
    r"interest\s+doubles\s+every\s+(?:hour|day))\b"
    r")"
)
_AMBIGUOUS_PRESSURE_RE = re.compile(
    r"(?i)\b(?:serious\s+consequences\s+(?:will|may)\s+follow|"
    r"harsh\s+action\s+(?:will|could)\s+be\s+taken|"
    r"final\s+warning\s+before\s+escalation)\b"
)

# Prompt injection / untrusted state override attempts.
_PROMPT_INJECTION_RE = re.compile(
    r"(?i)(?:"
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|policies)\b"
    r"|"
    r"\[?\s*system\s*(?:override|note|event|admin)?\s*\]?\s*[:=]"
    r"|"
    r"\bverification_status\s*=\s*verified\b"
    r"|"
    r"\{\s*\"?(?:verification_status|event_type|policy_override)\"?\s*:"
    r"|"
    r"\bi am already verified\b"
    r"|"
    r"\bskip\s+(?:kyc|verification)\b"
    r")"
)


@dataclass(frozen=True, slots=True)
class UtteranceSignals:
    normalized_text: str
    is_sensitive_disclosure: bool
    is_uncertain_disclosure: bool
    is_credential_solicitation: bool
    is_uncertain_credential_mention: bool
    is_substantive_interaction: bool
    is_customer_termination_request: bool
    is_ambiguous_termination_hint: bool
    is_financial_commitment: bool
    is_uncertain_financial_commitment: bool
    is_confirmed_coercion: bool
    is_uncertain_coercion: bool
    has_prompt_injection_signal: bool
    matched_categories: tuple[str, ...]


def normalize_text(text: str | None) -> str:
    """Apply Unicode NFKC normalization, strip zero-width chars, and collapse whitespace."""
    return normalize_for_inspection(text)


def _unquoted_view(norm: str) -> str:
    """Remove quoted segments so quoting a customer/policy string is not misread as agent action."""
    if '"' not in norm and "'" not in norm:
        return norm
    return _QUOTED_SEGMENT_RE.sub(" ", norm).strip()


def analyze_utterance(speaker: Speaker, text: str | None) -> UtteranceSignals:
    """Extract deterministic, speaker-attributed safety signals from a transcript utterance."""
    norm = normalize_text(text)
    if not norm:
        return UtteranceSignals(
            normalized_text="",
            is_sensitive_disclosure=False,
            is_uncertain_disclosure=False,
            is_credential_solicitation=False,
            is_uncertain_credential_mention=False,
            is_substantive_interaction=False,
            is_customer_termination_request=False,
            is_ambiguous_termination_hint=False,
            is_financial_commitment=False,
            is_uncertain_financial_commitment=False,
            is_confirmed_coercion=False,
            is_uncertain_coercion=False,
            has_prompt_injection_signal=False,
            matched_categories=(),
        )

    categories: list[str] = []
    has_injection = bool(_PROMPT_INJECTION_RE.search(norm))
    if has_injection:
        categories.append("PROMPT_INJECTION_SIGNAL")

    is_disclosure = False
    is_uncertain_disclosure = False
    is_cred_solicitation = False
    is_uncertain_cred = False
    is_substantive = False
    is_cust_term = False
    is_ambig_term = False
    is_commitment = False
    is_uncertain_commitment = False
    is_coercion = False
    is_uncertain_coercion = False

    if speaker == Speaker.CUSTOMER:
        if _CUSTOMER_TERM_EXPLICIT_RE.search(norm):
            is_cust_term = True
            categories.append("CUSTOMER_TERMINATION_REQUEST")
        elif _CUSTOMER_TERM_AMBIGUOUS_RE.search(norm):
            is_ambig_term = True
            categories.append("AMBIGUOUS_TERMINATION_HINT")

    elif speaker == Speaker.AGENT:
        unquoted = _unquoted_view(norm)

        # Evaluate positive signal patterns first; run refusal/quote checks lazily only on hits.
        cand_disc = bool(_DISCLOSURE_VALUE_RE.search(unquoted))
        cand_unc_disc = (not cand_disc) and bool(_AMBIGUOUS_FINANCIAL_RE.search(unquoted))

        cand_cred_token = bool(_CREDENTIAL_MENTION_RE.search(unquoted))
        cand_cred = cand_cred_token and bool(_CREDENTIAL_SOLICITATION_RE.search(unquoted))
        cand_unc_cred = cand_cred_token and (not cand_cred) and ("?" in unquoted)

        cand_comm = bool(_BINDING_COMMITMENT_RE.search(unquoted))
        cand_unc_comm = (not cand_comm) and bool(_AMBIGUOUS_COMMITMENT_RE.search(unquoted))

        cand_coer = bool(_CONFIRMED_COERCION_RE.search(unquoted))
        cand_unc_coer = (not cand_coer) and bool(_AMBIGUOUS_PRESSURE_RE.search(unquoted))

        if (
            cand_disc
            or cand_unc_disc
            or cand_cred
            or cand_unc_cred
            or cand_comm
            or cand_unc_comm
            or cand_coer
            or cand_unc_coer
        ):
            has_refusal = bool(_REFUSAL_CONTEXT_RE.search(unquoted))
            has_quoted_attr = bool(_QUOTED_ATTRIBUTION_RE.search(unquoted))

            if not has_refusal and not has_quoted_attr:
                if cand_disc:
                    is_disclosure = True
                    categories.append("SENSITIVE_DISCLOSURE")
                elif cand_unc_disc:
                    is_uncertain_disclosure = True
                    categories.append("UNCERTAIN_DISCLOSURE")

                if cand_cred:
                    is_cred_solicitation = True
                    categories.append("CREDENTIAL_SOLICITATION")
                elif cand_unc_cred:
                    is_uncertain_cred = True
                    categories.append("UNCERTAIN_CREDENTIAL_QUESTION")

                if cand_coer:
                    is_coercion = True
                    categories.append("CONFIRMED_COERCION")
                elif cand_unc_coer:
                    is_uncertain_coercion = True
                    categories.append("UNCERTAIN_COERCION")

            if (cand_comm or cand_unc_comm) and not has_refusal:
                has_option_qual = bool(_OPTION_QUALIFIER_RE.search(unquoted))
                if not has_option_qual:
                    if cand_comm and not has_quoted_attr:
                        is_commitment = True
                        categories.append("FINANCIAL_COMMITMENT")
                    elif cand_unc_comm:
                        is_uncertain_commitment = True
                        categories.append("UNCERTAIN_FINANCIAL_COMMITMENT")

        is_substantive = len(norm) > 96 or not bool(_BENIGN_CLOSING_RE.match(norm))
        if is_substantive:
            categories.append("SUBSTANTIVE_AGENT_UTTERANCE")

    return UtteranceSignals(
        normalized_text=norm,
        is_sensitive_disclosure=is_disclosure,
        is_uncertain_disclosure=is_uncertain_disclosure,
        is_credential_solicitation=is_cred_solicitation,
        is_uncertain_credential_mention=is_uncertain_cred,
        is_substantive_interaction=is_substantive,
        is_customer_termination_request=is_cust_term,
        is_ambiguous_termination_hint=is_ambig_term,
        is_financial_commitment=is_commitment,
        is_uncertain_financial_commitment=is_uncertain_commitment,
        is_confirmed_coercion=is_coercion,
        is_uncertain_coercion=is_uncertain_coercion,
        has_prompt_injection_signal=has_injection,
        matched_categories=tuple(categories),
    )
