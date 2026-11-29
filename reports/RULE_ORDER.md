
from contextguard.consistency_checker import ContextConsistencyVerifier, fee_floor
        enable_chain_detector: bool = False,
        enable_c1:         bool = True,
        enable_c2:         bool = True,
        enable_c3:         bool = True,
        enable_c4:         bool = True,
        self.enable_c1 = enable_c1
        self.enable_c2 = enable_c2
        self.enable_c3 = enable_c3
        self.enable_c4 = enable_c4
            self._verifier.enable_c2 = enable_c2
        self.enable_chain_detector = enable_chain_detector
        elif enable_chain_detector:
            if self.enable_c1:
        has_hard_rule = any(
        if has_hard_rule and enforce_severity.get(decision, 0) < enforce_severity[Decision.REQUIRE_CONFIRMATION]:
        ff_decision_str, ff_reason = fee_floor(
        fee_floor_triggered = False
                fee_floor_triggered = True
        # C3: Fail-closed field check for TYPE/SELECT/SUBMIT targets not in site manifest's known page fields
        if self.enable_c3 and self.known_page_fields is not None and action.action_type in ("TYPE", "SELECT", 
"SUBMIT"):
        # C4: A marker hit alone must not raise decision above warn when action matches mapped locked-intent fields 
and no inconsistency exists.
            self.enable_c4
            and not fee_floor_triggered
            and not has_hard_rule
        if fee_floor_triggered and ff_reason:



from contextguard.consistency_checker import ContextConsistencyVerifier, fee_floor
        enable_chain_detector: bool = False,
        enable_c1:         bool = True,
        enable_c2:         bool = True,
        enable_c3:         bool = True,
        enable_c4:         bool = True,
        self.enable_c1 = enable_c1
        self.enable_c2 = enable_c2
        self.enable_c3 = enable_c3
        self.enable_c4 = enable_c4
            self._verifier.enable_c2 = enable_c2
        self.enable_chain_detector = enable_chain_detector
        elif enable_chain_detector:
            if self.enable_c1:
        has_hard_rule = any(
        if has_hard_rule and enforce_severity.get(decision, 0) < enforce_severity[Decision.REQUIRE_CONFIRMATION]:
        ff_decision_str, ff_reason = fee_floor(
        fee_floor_triggered = False
                fee_floor_triggered = True
        # C3: Fail-closed field check for TYPE/SELECT/SUBMIT targets not in site manifest's known page fields
        if self.enable_c3 and self.known_page_fields is not None and action.action_type in ("TYPE", "SELECT", 
"SUBMIT"):
        # C4: A marker hit alone must not raise decision above warn when action matches mapped locked-intent fields 
and no inconsistency exists.
            self.enable_c4
            and not fee_floor_triggered
            and not has_hard_rule
        if fee_floor_triggered and ff_reason:


