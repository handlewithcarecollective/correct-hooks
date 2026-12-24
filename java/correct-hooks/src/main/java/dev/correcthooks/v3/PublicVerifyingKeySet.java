package dev.correcthooks.v3;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/** A set of public keys used to verify signed requests. */
public final class PublicVerifyingKeySet {
  final List<PublicVerifyingKey> keys;

  PublicVerifyingKeySet(List<PublicVerifyingKey> keys) {
    this.keys = keys;
  }

  @JsonValue
  private JsonNode toJson() {
    List<PublicVerifyingJwk> jwks = new ArrayList<>();
    for (PublicVerifyingKey key : keys) {
      jwks.add(key.toJwk());
    }
    return CorrectHooks.JSON_MAPPER.valueToTree(new PublicVerifyingJwks(jwks));
  }

  @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
  private static PublicVerifyingKeySet fromJson(JsonNode json)
      throws ParsePublicVerifyingKeySetException {
    if (!json.isObject() || json.size() != 1 || !json.has("keys") || !json.get("keys").isArray()) {
      throw new ParsePublicVerifyingKeySetException(
          ParsePublicVerifyingKeySetException.Kind.INVALID_KEY_SET);
    }

    // Keys that have fields not in PublicVerifyingJwk or that are otherwise unsupported give
    // an error and are excluded.
    List<PublicVerifyingKey> parsedKeys = new ArrayList<>();
    for (JsonNode key : json.get("keys")) {
      try {
        parsedKeys.add(PublicVerifyingKey.fromJwk(key));
      } catch (ParsePublicVerifyingKeyException e) {
        continue;
      }
    }

    // Duplicate key ids in a key set are not allowed
    Set<UUID> keyIds = new HashSet<>();
    for (PublicVerifyingKey key : parsedKeys) {
      if (!keyIds.add(key.kid)) {
        throw new ParsePublicVerifyingKeySetException(
            ParsePublicVerifyingKeySetException.Kind.DUPLICATE_KEY_ID);
      }
    }

    return new PublicVerifyingKeySet(parsedKeys);
  }
}
