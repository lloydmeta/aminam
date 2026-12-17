package com.beachape.aminam.infra.authz.services;

import static com.beachape.aminam.domain.authz.models.ResourceType.DATABASE;
import static com.beachape.aminam.domain.authz.models.Verb.CREATE;
import static com.beachape.aminam.domain.authz.models.Verb.UPDATE;
import static java.util.UUID.randomUUID;
import static org.assertj.core.api.Assertions.assertThat;

import com.beachape.aminam.domain.authc.models.UserId;
import com.beachape.aminam.domain.authz.models.Action;
import com.beachape.aminam.domain.authz.models.AuthzPrincipal;
import com.beachape.aminam.domain.authz.models.ConditionOutcome;
import com.beachape.aminam.domain.authz.models.EvaluationContext;
import com.beachape.aminam.domain.authz.models.ResourceFacts;
import com.beachape.aminam.domain.authz.models.ResourceRef;
import com.beachape.aminam.domain.orgs.models.Membership;
import com.beachape.aminam.domain.orgs.models.MembershipId;
import com.beachape.aminam.domain.orgs.models.OrgId;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

final class CelConditionEvaluatorTest {

  private static final UserId USER = new UserId(randomUUID());
  private static final OrgId ORG = new OrgId(randomUUID());
  private static final UUID DB = randomUUID();

  private final CelConditionEvaluator evaluator = new CelConditionEvaluator();

  // --- resource.name (string functions) ---

  @Test
  void startsWithIsTrueWhenItMatches() {
    assertThat(holds("resource.name.startsWith('report-')", db("report-sales"))).isTrue();
  }

  @Test
  void startsWithIsFalseWhenItDoesNotMatch() {
    assertThat(holds("resource.name.startsWith('report-')", db("ledger"))).isFalse();
  }

  @Test
  void endsWithContainsAndSizeReadResourceName() {
    assertThat(holds("resource.name.endsWith('-prod')", db("db-prod"))).isTrue();
    assertThat(holds("resource.name.contains('mid')", db("a-mid-b"))).isTrue();
    assertThat(holds("size(resource.name) <= 4", db("abcd"))).isTrue();
    assertThat(holds("size(resource.name) <= 4", db("abcde"))).isFalse();
  }

  @Test
  void matchesAppliesARegex() {
    assertThat(holds("resource.name.matches('^[a-z0-9-]+$')", db("ok-1"))).isTrue();
    assertThat(holds("resource.name.matches('^[a-z0-9-]+$')", db("No Good"))).isFalse();
  }

  // --- server-resolved ids ---

  @Test
  void readsResourceTypeAndOrgId() {
    assertThat(holds("resource.type == 'DATABASE'", db("x"))).isTrue();
    assertThat(holds("resource.org_id == '" + ORG.value() + "'", db("x"))).isTrue();
  }

  @Test
  void readsResourceId() {
    assertThat(holds("resource.id == '" + DB + "'", db("x"))).isTrue();
  }

  @Test
  void readsPrincipalIdAndActiveOrg() {
    assertThat(holds("principal.id == '" + USER.value() + "'", db("x"))).isTrue();
    assertThat(holds("resource.org_id == principal.active_org", db("x"))).isTrue();
  }

  @Test
  void readsPrincipalMembershipId() {
    var membership = new MembershipId(randomUUID());
    var ctx =
        new EvaluationContext(
            new AuthzPrincipal(USER, new Membership.UserMembership(membership, ORG)),
            new Action(DATABASE, UPDATE),
            new ResourceRef.Existing(DATABASE, DB),
            new ResourceFacts(ORG, Map.of("name", "x")),
            List.of(),
            List.of());
    assertThat(holds("principal.membership_id == '" + membership.value() + "'", ctx)).isTrue();
  }

  // --- resource.created_by (ownership) ---

  @Test
  void ownershipHoldsForTheCreator() {
    assertThat(holds("resource.created_by == principal.id", ownedBy(USER))).isTrue();
  }

  @Test
  void ownershipDoesNotHoldForAnotherUser() {
    assertThat(holds("resource.created_by == principal.id", ownedBy(new UserId(randomUUID()))))
        .isFalse();
  }

  @Test
  void aToCreateHasNoCreatedByAndFailsClosed() {
    // Why an owner-only policy needs a separate, unconditioned create statement: a ToCreate carries
    // no facts, so an ownership condition can never hold on it.
    var ctx =
        new EvaluationContext(
            new AuthzPrincipal(
                USER, new Membership.UserMembership(new MembershipId(randomUUID()), ORG)),
            new Action(DATABASE, CREATE),
            new ResourceRef.ToCreate(DATABASE, ORG),
            new ResourceFacts(ORG, Map.of()),
            List.of(),
            List.of());
    assertThat(holds("resource.created_by == principal.id", ctx)).isFalse();
  }

  // --- operator families ---

  @Test
  void logicalAndComparisonOperators() {
    assertThat(holds("resource.type == 'DATABASE' && resource.name != 'x'", db("y"))).isTrue();
    assertThat(holds("resource.name == 'a' || resource.name == 'b'", db("b"))).isTrue();
    assertThat(holds("!(resource.name == 'a')", db("b"))).isTrue();
    assertThat(holds("resource.name in ['a', 'b']", db("b"))).isTrue();
    assertThat(holds("resource.name == 'a' ? true : false", db("a"))).isTrue();
  }

  // --- fail-closed cases ---

  @Test
  void anOrgLessPrincipalHasNoActiveOrgKeyAndFailsClosed() {
    var ctx =
        new EvaluationContext(
            new AuthzPrincipal(USER, null),
            new Action(DATABASE, UPDATE),
            new ResourceRef.Existing(DATABASE, DB),
            new ResourceFacts(ORG, Map.of("name", "x")),
            List.of(),
            List.of());
    assertThat(holds("resource.org_id == principal.active_org", ctx)).isFalse();
  }

  @Test
  void aToCreateRefHasNoResourceIdAndFailsClosed() {
    var ctx =
        new EvaluationContext(
            new AuthzPrincipal(
                USER, new Membership.UserMembership(new MembershipId(randomUUID()), ORG)),
            new Action(DATABASE, CREATE),
            new ResourceRef.ToCreate(DATABASE, ORG),
            new ResourceFacts(ORG, Map.of()),
            List.of(),
            List.of());
    assertThat(holds("resource.id == '" + DB + "'", ctx)).isFalse();
  }

  @Test
  void aFactAttributeCannotShadowAServerResolvedKey() {
    // A fact source emitting a reserved key (org_id) must not override the server-resolved value.
    var ctx =
        new EvaluationContext(
            new AuthzPrincipal(
                USER, new Membership.UserMembership(new MembershipId(randomUUID()), ORG)),
            new Action(DATABASE, UPDATE),
            new ResourceRef.Existing(DATABASE, DB),
            new ResourceFacts(ORG, Map.of("org_id", "spoofed", "name", "x")),
            List.of(),
            List.of());
    assertThat(holds("resource.org_id == '" + ORG.value() + "'", ctx)).isTrue();
    assertThat(holds("resource.org_id == 'spoofed'", ctx)).isFalse();
  }

  @Test
  void aMissingAttributeFailsClosed() {
    assertThat(holds("resource.absent == 'x'", db("x"))).isFalse();
  }

  @Test
  void aMalformedConditionFailsClosed() {
    assertThat(holds("resource.name ==", db("x"))).isFalse();
  }

  @Test
  void aNonBooleanConditionFailsClosed() {
    assertThat(holds("resource.name", db("x"))).isFalse();
  }

  // --- conditions that cannot be evaluated at all ---

  @Test
  void aConditionThatDoesNotCompileOrPlanIsInvalid() {
    for (var condition :
        List.of(
            "resource.name ==",
            "resource.name",
            "resource.name.matches('[')",
            "resource.name.matches('a{1000}b{1000}')",
            "resource.name.startsWith('x') || resource.name.matches('^(?!public-).*$')")) {
      assertThat(evaluator.evaluate(condition, db("x")))
          .as(condition)
          .isEqualTo(ConditionOutcome.INVALID);
    }
  }

  @Test
  void aMissingAttributeDoesNotHoldRatherThanBeingInvalid() {
    assertThat(evaluator.evaluate("resource.absent == 'x'", db("x")))
        .isEqualTo(ConditionOutcome.DOES_NOT_HOLD);
  }

  @Test
  void aTooLargeRegexBuiltDuringEvaluationDoesNotHold() {
    // Each would match this name if it were allowed to run.
    for (var pattern : List.of("'x|a{1000}b{' + '1000}'", "'x|((a{1000}){1000}){' + '1000}'")) {
      assertThat(holds("resource.name.matches(" + pattern + ")", db("x"))).as(pattern).isFalse();
    }
  }

  private boolean holds(String condition, EvaluationContext ctx) {
    return evaluator.evaluate(condition, ctx) == ConditionOutcome.HOLDS;
  }

  private static EvaluationContext ownedBy(UserId creator) {
    var member = new Membership.UserMembership(new MembershipId(randomUUID()), ORG);
    return new EvaluationContext(
        new AuthzPrincipal(USER, member),
        new Action(DATABASE, UPDATE),
        new ResourceRef.Existing(DATABASE, DB),
        new ResourceFacts(ORG, Map.of("name", "x", "created_by", creator.value().toString())),
        List.of(),
        List.of());
  }

  private static EvaluationContext db(String databaseName) {
    var member = new Membership.UserMembership(new MembershipId(randomUUID()), ORG);
    return new EvaluationContext(
        new AuthzPrincipal(USER, member),
        new Action(DATABASE, UPDATE),
        new ResourceRef.Existing(DATABASE, DB),
        new ResourceFacts(ORG, Map.of("name", databaseName)),
        List.of(),
        List.of());
  }
}
