package dev.correcthooks.v2;

import java.util.UUID;

final class SignatureMessageComponents {
  final UUID webhookId;
  final UUID keyId;
  final long signedAt;
  final UUID targetId;
  final String method;
  final byte[] requestBody;

  SignatureMessageComponents(
      UUID webhookId, UUID keyId, long signedAt, UUID targetId, String method, byte[] requestBody) {
    this.webhookId = webhookId;
    this.keyId = keyId;
    this.signedAt = signedAt;
    this.targetId = targetId;
    this.method = method;
    this.requestBody = requestBody;
  }
}
