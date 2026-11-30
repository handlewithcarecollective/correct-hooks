package dev.correcthooks.v2;

import java.util.UUID;

final class SignatureHeaderComponents {
  public final UUID webhookId;
  public final UUID keyId;
  public final long signedAt;
  public final byte[] signature;

  SignatureHeaderComponents(UUID webhookId, UUID keyId, long signedAt, byte[] signature) {
    this.webhookId = webhookId;
    this.keyId = keyId;
    this.signedAt = signedAt;
    this.signature = signature;
  }
}
