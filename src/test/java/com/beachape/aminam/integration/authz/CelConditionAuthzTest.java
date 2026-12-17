package com.beachape.aminam.integration.authz;

import static com.beachape.aminam.domain.authz.models.ResourcePattern.wildcard;
import static com.beachape.aminam.domain.authz.models.ResourceType.DATABASE;
import static com.beachape.aminam.domain.authz.models.Verb.UPDATE;
import static java.util.UUID.randomUUID;

import com.beachape.aminam.app.routes.v1.policies.models.PolicyAction;
import com.beachape.aminam.app.routes.v1.policies.models.PolicyEffect;
import com.beachape.aminam.app.routes.v1.policies.models.PolicyResourcePattern;
import com.beachape.aminam.app.routes.v1.policies.models.PolicyResourceType;
import com.beachape.aminam.app.routes.v1.policies.models.PolicyStatement;
import com.beachape.aminam.app.routes.v1.policies.models.PolicyVerb;
import com.beachape.aminam.domain.authc.models.AccessToken;
import com.beachape.aminam.domain.authz.models.Action;
import com.beachape.aminam.domain.authz.models.Effect;
import com.beachape.aminam.domain.authz.models.Policy;
import com.beachape.aminam.domain.authz.models.PolicyDocument;
import com.beachape.aminam.domain.authz.models.PolicyId;
import com.beachape.aminam.domain.authz.models.PolicyId.CustomPolicyId;
import com.beachape.aminam.domain.authz.models.Statement;
import com.beachape.aminam.domain.authz.repositories.PolicyRepository;
import com.beachape.aminam.domain.authz.services.SystemPolicies;
import com.beachape.aminam.integration.utils.TestHelpers;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

@QuarkusTest
final class CelConditionAuthzTest {

  @Inject PolicyRepository policies;

  @Test
  void aNamePrefixConditionGatesTheGrant() {
    var org = TestHelpers.managedOrg();
    var policyId = updatePolicy(org, "report-editors", "resource.name.startsWith('report-')");
    var reportDb = TestHelpers.createDatabaseIn(org, "report-sales");
    var otherDb = TestHelpers.createDatabaseIn(org, "ledger");
    var member = memberWith(org, policyId);

    TestHelpers.editDatabaseAs(member, reportDb, "edited-" + reportDb.value()).statusCode(200);
    // Readable via system:viewer but the condition is false for this name, so update is 403.
    TestHelpers.editDatabaseAs(member, otherDb, "edited-" + otherDb.value()).statusCode(403);
  }

  @Test
  void aRegexMatchesConditionGatesTheGrant() {
    var org = TestHelpers.managedOrg();
    var policyId = updatePolicy(org, "slug-editors", "resource.name.matches('^[a-z0-9-]+$')");
    var slugDb = TestHelpers.createDatabaseIn(org, "valid-slug-1");
    var spacedDb = TestHelpers.createDatabaseIn(org, "Has Spaces");
    var member = memberWith(org, policyId);

    TestHelpers.editDatabaseAs(member, slugDb, "edited-" + slugDb.value()).statusCode(200);
    TestHelpers.editDatabaseAs(member, spacedDb, "edited-" + spacedDb.value()).statusCode(403);
  }

  @Test
  void aServerResolvedOrgConditionGatesTheGrant() {
    // resource.org_id == principal.active_org is true for an in-org database, so update is allowed.
    var org = TestHelpers.managedOrg();
    var policyId = updatePolicy(org, "own-org-editors", "resource.org_id == principal.active_org");
    var db = TestHelpers.createDatabaseIn(org, "anything");
    var member = memberWith(org, policyId);

    TestHelpers.editDatabaseAs(member, db, "edited-" + db.value()).statusCode(200);
  }

  @Test
  void anAlwaysFalseConditionNeverGrants() {
    var org = TestHelpers.managedOrg();
    var policyId =
        updatePolicy(org, "never-editors", "resource.name == 'this' && resource.name == 'that'");
    var db = TestHelpers.createDatabaseIn(org, "report-x");
    var member = memberWith(org, policyId);

    TestHelpers.editDatabaseAs(member, db, "edited-" + db.value()).statusCode(403);
  }

  @Test
  void aStoredDenyWhoseConditionIsNoLongerValidStillDenies() {
    // Written through the repository: the API rejects this condition, but a policy stored before
    // conditions were planned can still carry it.
    var org = TestHelpers.managedOrg();
    var deny =
        policies.create(
            new Policy(
                new CustomPolicyId(randomUUID()),
                org.id(),
                "protect-secrets",
                new PolicyDocument(
                    List.of(
                        new Statement(
                            Effect.DENY,
                            Set.of(),
                            Set.of(new Action(DATABASE, UPDATE)),
                            Set.of(wildcard(DATABASE)),
                            "resource.name.startsWith('secret-')"
                                + " || resource.name.matches('^(?!public-).*$')"))),
                Instant.EPOCH));
    var db = TestHelpers.createDatabaseIn(org, "secret-ledger");
    var admin = TestHelpers.createNewUserAsMemberIn(org, List.of(SystemPolicies.ADMIN));
    var deniedAdmin =
        TestHelpers.createNewUserAsMemberIn(org, List.of(SystemPolicies.ADMIN, deny.id()));

    TestHelpers.editDatabaseAs(deniedAdmin, db, "secret-edited").statusCode(403);
    TestHelpers.editDatabaseAs(admin, db, "secret-edited").statusCode(200);
  }

  private static AccessToken memberWith(TestHelpers.OrgSession org, PolicyId policyId) {
    var member = TestHelpers.newAccount();
    TestHelpers.addMemberToOrg(org, member.username(), List.of(SystemPolicies.VIEWER, policyId));
    return TestHelpers.switchOrgAs(member.token(), org.id()).token();
  }

  private static PolicyId updatePolicy(TestHelpers.OrgSession org, String name, String condition) {
    var statement =
        new PolicyStatement(
            PolicyEffect.ALLOW,
            null,
            List.of(new PolicyAction(PolicyResourceType.DATABASE, PolicyVerb.UPDATE)),
            List.of(new PolicyResourcePattern(PolicyResourceType.DATABASE, null)),
            condition);
    return TestHelpers.createPolicyIn(org, name, List.of(statement));
  }
}
