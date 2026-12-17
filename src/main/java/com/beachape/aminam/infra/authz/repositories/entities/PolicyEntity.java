package com.beachape.aminam.infra.authz.repositories.entities;

import static tools.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES;

import com.beachape.aminam.domain.authz.models.Policy;
import com.beachape.aminam.domain.authz.models.PolicyDocument;
import com.beachape.aminam.domain.authz.models.PolicyId.CustomPolicyId;
import com.beachape.aminam.domain.orgs.models.OrgId;
import com.beachape.aminam.infra.authz.repositories.json.PolicyDocumentJson;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.UUID;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

@Entity
@Table(name = "policies")
public class PolicyEntity {

  @Id
  @Column(name = "id", nullable = false)
  UUID id;

  @Column(name = "org_id", nullable = false)
  UUID orgId;

  @Column(name = "name", nullable = false)
  String name;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "document", nullable = false)
  String document;

  @Column(name = "created_at", nullable = false)
  Instant createdAt;

  public static final class Mapper {

    // Jackson 3 ignores unknown properties by default. A stored policy carrying a restriction this
    // version does not understand must fail to load, not load as a broader grant.
    private static final JsonMapper JSON =
        JsonMapper.builder().enable(FAIL_ON_UNKNOWN_PROPERTIES).build();

    private Mapper() {}

    public static Policy toDomain(PolicyEntity entity) {
      return new Policy(
          new CustomPolicyId(entity.id),
          new OrgId(entity.orgId),
          entity.name,
          readDocument(entity.document),
          entity.createdAt);
    }

    public static PolicyEntity toEntity(Policy policy) {
      var entity = new PolicyEntity();
      entity.id = policy.id().value();
      entity.orgId = policy.orgId().value();
      entity.name = policy.name();
      entity.document = writeDocument(policy.document());
      entity.createdAt = policy.createdAt();
      return entity;
    }

    public static void applyChanges(PolicyEntity entity, Policy policy) {
      // id, orgId and createdAt are immutable; name and document are the editable fields.
      entity.name = policy.name();
      entity.document = writeDocument(policy.document());
    }

    private static String writeDocument(PolicyDocument document) {
      try {
        return JSON.writeValueAsString(PolicyDocumentJson.Mapper.fromDomain(document));
      } catch (JacksonException e) {
        throw new IllegalStateException("serialising policy document", e);
      }
    }

    private static PolicyDocument readDocument(String json) {
      try {
        return PolicyDocumentJson.Mapper.toDomain(JSON.readValue(json, PolicyDocumentJson.class));
      } catch (JacksonException e) {
        throw new IllegalStateException("parsing policy document", e);
      }
    }
  }
}
