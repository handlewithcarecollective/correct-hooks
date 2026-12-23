package dev.correcthooks.v3;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.UUID;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;

/**
 * A key used to sign requests.
 *
 * <p>Must be kept secret and should only be held by the signer.
 */
public final class SecretSigningKey {
  private static final int ED25519_SECRET_KEY_LENGTH = 32;
  private static final int ML_DSA_SEED_LENGTH = 32;

  final UUID kid;
  final SigningKeyMulti key;

  SecretSigningKey(UUID kid, SigningKeyMulti key) {
    this.kid = kid;
    this.key = key;
  }

  public String toJson() {
    String kty;
    String crv = null;
    String alg = null;
    String x = null;
    String d = null;
    String publicKey = null;
    String privateKey = null;
    if (key instanceof SigningKeyMulti.Ed25519) {
      Ed25519PrivateKeyParameters signingKey = ((SigningKeyMulti.Ed25519) key).key;
      kty = "OKP";
      crv = "Ed25519";
      x = CorrectHooks.encodeBase64(signingKey.generatePublicKey().getEncoded());
      d = CorrectHooks.encodeBase64(signingKey.getEncoded());
    } else {
      MLDSAPrivateKeyParameters signingKey = ((SigningKeyMulti.MlDsa44) key).key;
      kty = "AKP";
      alg = "ML-DSA-44";
      publicKey = CorrectHooks.encodeBase64(signingKey.getPublicKey());
      privateKey = CorrectHooks.encodeBase64(signingKey.getSeed());
    }

    try {
      return CorrectHooks.JSON_MAPPER.writeValueAsString(
          new SecretSigningJwk(kid, kty, crv, alg, x, null, d, publicKey, privateKey));
    } catch (JsonProcessingException e) {
      throw new IllegalStateException(e);
    }
  }

  public static SecretSigningKey fromJson(String json) throws ParseSecretSigningKeyException {
    SecretSigningJwk jwk;
    try {
      jwk = CorrectHooks.JSON_MAPPER.readValue(json, SecretSigningJwk.class);
    } catch (JsonProcessingException e) {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyException.Kind.INVALID_JSON, e);
    }
    if (jwk == null || jwk.kid == null || jwk.kty == null) {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyException.Kind.INVALID_JSON);
    }

    PublicVerifyingKey claimedVerifyingKey;
    try {
      claimedVerifyingKey =
          PublicVerifyingKey.fromJwk(
              CorrectHooks.JSON_MAPPER.valueToTree(
                  new PublicVerifyingJwk(
                      jwk.kid, jwk.kty, jwk.crv, jwk.alg, jwk.x, jwk.y, jwk.publicKey)));
    } catch (ParsePublicVerifyingKeyException e) {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyException.Kind.INVALID_KEY, e);
    }

    String kty = jwk.kty;
    String crv = jwk.crv;
    String alg = jwk.alg;

    SigningKeyMulti key;
    VerifyingKeyMulti verifyingKey;
    if (kty.equals("OKP") && "Ed25519".equals(crv) && alg == null) {
      Ed25519PrivateKeyParameters signingKey =
          new Ed25519PrivateKeyParameters(decode(jwk.d, ED25519_SECRET_KEY_LENGTH), 0);
      key = new SigningKeyMulti.Ed25519(signingKey);
      verifyingKey = new VerifyingKeyMulti.Ed25519(signingKey.generatePublicKey());
    } else if (kty.equals("AKP") && crv == null && "ML-DSA-44".equals(alg)) {
      MLDSAPrivateKeyParameters signingKey =
          new MLDSAPrivateKeyParameters(
              MLDSAParameters.ml_dsa_44, decode(jwk.privateKey, ML_DSA_SEED_LENGTH));
      key = new SigningKeyMulti.MlDsa44(signingKey);
      verifyingKey = new VerifyingKeyMulti.MlDsa44(signingKey.getPublicKeyParameters());
    } else {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyException.Kind.INVALID_KEY);
    }
    if (!verifyingKey.equals(claimedVerifyingKey.key)) {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyException.Kind.INVALID_KEY);
    }

    return new SecretSigningKey(jwk.kid, key);
  }

  PublicVerifyingKey publicVerifyingKey() {
    VerifyingKeyMulti verifyingKey;
    if (key instanceof SigningKeyMulti.Ed25519) {
      verifyingKey =
          new VerifyingKeyMulti.Ed25519(((SigningKeyMulti.Ed25519) key).key.generatePublicKey());
    } else {
      verifyingKey =
          new VerifyingKeyMulti.MlDsa44(
              ((SigningKeyMulti.MlDsa44) key).key.getPublicKeyParameters());
    }
    return new PublicVerifyingKey(kid, verifyingKey);
  }

  @JsonValue
  private JsonNode toJsonNode() throws JsonProcessingException {
    return CorrectHooks.JSON_MAPPER.readTree(toJson());
  }

  @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
  private static SecretSigningKey fromJsonNode(JsonNode value)
      throws ParseSecretSigningKeyException {
    return fromJson(value.toString());
  }

  private static byte[] decode(String field, int length) throws ParseSecretSigningKeyException {
    if (field == null) {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyException.Kind.INVALID_KEY);
    }
    byte[] data;
    try {
      data = CorrectHooks.decodeBase64(field);
    } catch (IllegalArgumentException e) {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyException.Kind.INVALID_KEY, e);
    }
    if (data.length != length) {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyException.Kind.INVALID_KEY);
    }
    return data;
  }
}
