package com.beachape.aminam.domain.authz.models;

/// What evaluating a statement's condition established. INVALID is kept apart from DOES_NOT_HOLD
/// because failing closed differs by effect: an ALLOW that cannot be evaluated must not grant, and
/// a DENY that cannot be evaluated must still deny.
public enum ConditionOutcome {
  HOLDS,
  /// False for this request, or evaluating it raised an error, such as reading an attribute the
  /// request does not have.
  DOES_NOT_HOLD,
  /// Rejected before evaluation: it does not compile, type-check or plan.
  INVALID
}
