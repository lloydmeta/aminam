package com.beachape.aminam.infra.authz.repositories.entities;

import static com.beachape.aminam.domain.authz.models.ResourcePattern.wildcard;
import static com.beachape.aminam.domain.authz.models.ResourceType.DATABASE;
import static com.beachape.aminam.domain.authz.models.Verb.UPDATE;
import static java.util.UUID.randomUUID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import com.beachape.aminam.domain.authz.models.Action;
import com.beachape.aminam.domain.authz.models.Effect;
import com.beachape.aminam.domain.authz.models.Policy;
import com.beachape.aminam.domain.authz.models.PolicyDocument;
import com.beachape.aminam.domain.authz.models.PolicyId.CustomPolicyId;
import com.beachape.aminam.domain.authz.models.Statement;
import com.beachape.aminam.domain.orgs.models.OrgId;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

final class PolicyEntityMapperTest {

  @Test
  void roundTripsAPolicyThroughTheStoredDocument() {
    var policy = policy();

    assertThat(PolicyEntity.Mapper.toDomain(PolicyEntity.Mapper.toEntity(policy)))
        .isEqualTo(policy);
  }

  @Test
  void aStoredRestrictionThisVersionDoesNotKnowFailsToLoad() {
    var entity = PolicyEntity.Mapper.toEntity(policy());
    entity.document =
        entity.document.replace("\"effect\":", "\"onlyDuring\":\"office-hours\",\"effect\":");
    assertThat(entity.document).contains("onlyDuring");

    assertThatExceptionOfType(IllegalStateException.class)
        .isThrownBy(() -> PolicyEntity.Mapper.toDomain(entity));
  }

  private static Policy policy() {
    return new Policy(
        new CustomPolicyId(randomUUID()),
        new OrgId(randomUUID()),
        "report-editors",
        new PolicyDocument(
            List.of(
                new Statement(
                    Effect.ALLOW,
                    Set.of(),
                    Set.of(new Action(DATABASE, UPDATE)),
                    Set.of(wildcard(DATABASE)),
                    "resource.name.startsWith('report-')"))),
        Instant.EPOCH);
  }
}
