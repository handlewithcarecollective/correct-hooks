package dev.correcthooks.v3;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.core.JsonProcessingException;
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

  public String toJson() {
    List<PublicVerifyingJwk> jwks = new ArrayList<>();
    for (PublicVerifyingKey key : keys) {
      jwks.add(key.toJwk());
    }
    try {
      return CorrectHooks.JSON_MAPPER.writeValueAsString(new PublicVerifyingJwks(jwks));
    } catch (JsonProcessingException e) {
      throw new IllegalStateException(e);
    }
  }

  public static PublicVerifyingKeySet fromJson(String json)
      throws ParsePublicVerifyingKeySetException {
    JsonNode partiallyParsedKeySet;
    try {
      partiallyParsedKeySet = CorrectHooks.JSON_MAPPER.readTree(json);
    } catch (JsonProcessingException e) {
      throw new ParsePublicVerifyingKeySetException(
          ParsePublicVerifyingKeySetException.Kind.INVALID_KEY_SET, e);
    }
    if (!partiallyParsedKeySet.isObject()
        || partiallyParsedKeySet.size() != 1
        || !partiallyParsedKeySet.has("keys")
        || !partiallyParsedKeySet.get("keys").isArray()) {
      throw new ParsePublicVerifyingKeySetException(
          ParsePublicVerifyingKeySetException.Kind.INVALID_KEY_SET);
    }

    // Keys that have fields not in PublicVerifyingJwk or that are otherwise unsupported give
    // an error and are excluded.
    List<PublicVerifyingKey> parsedKeys = new ArrayList<>();
    for (JsonNode key : partiallyParsedKeySet.get("keys")) {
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

  @JsonValue
  private JsonNode toJsonNode() throws JsonProcessingException {
    return CorrectHooks.JSON_MAPPER.readTree(toJson());
  }

  @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
  private static PublicVerifyingKeySet fromJsonNode(JsonNode value)
      throws ParsePublicVerifyingKeySetException {
    return fromJson(value.toString());
  }
}
