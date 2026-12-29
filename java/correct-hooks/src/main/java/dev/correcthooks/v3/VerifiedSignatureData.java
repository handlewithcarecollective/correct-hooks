package dev.correcthooks.v3;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.UUID;

/** Validated request data. */
public final class VerifiedSignatureData {
  /**
   * The validated {@code webhookId} for the request. These ids can be put in a shared cache by the
   * webhook consumer and checked against for the highest level of replay protection.
   */
  public final UUID webhookId;

  @JsonCreator
  public VerifiedSignatureData(@JsonProperty(value = "webhookId", required = true) UUID webhookId) {
    this.webhookId = webhookId;
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof VerifiedSignatureData
        && webhookId.equals(((VerifiedSignatureData) o).webhookId);
  }

  @Override
  public int hashCode() {
    return webhookId.hashCode();
  }
}
