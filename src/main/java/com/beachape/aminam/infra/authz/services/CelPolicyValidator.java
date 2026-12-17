package com.beachape.aminam.infra.authz.services;

import com.beachape.aminam.domain.authz.models.PolicyDocument;
import com.beachape.aminam.domain.authz.services.PolicyValidator;
import dev.cel.common.CelValidationException;
import dev.cel.compiler.CelCompiler;
import dev.cel.runtime.CelEvaluationException;
import dev.cel.runtime.CelRuntime;
import jakarta.enterprise.context.ApplicationScoped;
import java.util.ArrayList;
import org.jspecify.annotations.Nullable;

/// CEL-backed PolicyValidator: structural checks plus compiling, type-checking and planning each
/// statement's condition against the declared environment. Planning catches what type-checking
/// cannot, such as a regex RE2 does not support. Failures accumulate so one request reports them
/// all.
@ApplicationScoped
class CelPolicyValidator implements PolicyValidator {

  private final CelCompiler compiler = CelPolicyEnvironment.compiler();
  private final CelRuntime runtime = CelPolicyEnvironment.runtime();

  @Override
  public void validate(PolicyDocument document) throws InvalidPolicyException {
    var failures = new ArrayList<InvalidPolicyException.Failure>();
    var statements = document.statements();
    if (statements.isEmpty()) {
      failures.add(new InvalidPolicyException.Failure("statements", "must not be empty"));
    }
    for (int i = 0; i < statements.size(); i++) {
      var statement = statements.get(i);
      var at = "statements[" + i + "]";
      if (statement.actions().isEmpty()) {
        failures.add(new InvalidPolicyException.Failure(at + ".actions", "must not be empty"));
      }
      if (statement.resources().isEmpty()) {
        failures.add(new InvalidPolicyException.Failure(at + ".resources", "must not be empty"));
      }
      var condition = statement.condition();
      if (condition != null) {
        var problem = problemWith(condition);
        if (problem != null) {
          failures.add(new InvalidPolicyException.Failure(at + ".condition", problem));
        }
      }
    }
    if (!failures.isEmpty()) {
      throw new InvalidPolicyException(failures);
    }
  }

  private @Nullable String problemWith(String condition) {
    var compiled = compiler.compile(condition);
    if (compiled.hasError()) {
      return compiled.getErrorString();
    }
    try {
      var _ = runtime.createProgram(compiled.getAst());
      return null;
    } catch (CelValidationException | CelEvaluationException e) {
      return "cannot be evaluated: " + e.getMessage();
    }
  }
}
