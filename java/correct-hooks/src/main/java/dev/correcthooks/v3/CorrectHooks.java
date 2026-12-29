package dev.correcthooks.v3;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.cfg.CoercionAction;
import com.fasterxml.jackson.databind.cfg.CoercionInputShape;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.type.LogicalType;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Signer;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.Ed448Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;

/** Signing, verification, and key management functions for Correct Hooks signature version v3. */
public final class CorrectHooks {
  private CorrectHooks() {}

  /** The signature version produced by this version of the library. */
  public static final String SIGNATURE_VERSION = "v3";

  private static final String V1_SIGNATURE_VERSION = "v1";
  private static final String V2_SIGNATURE_VERSION =
      dev.correcthooks.v2.CorrectHooks.SIGNATURE_VERSION;

  static final long DEFAULT_SIGNATURE_TTL_SECONDS = 300;
  static final long DEFAULT_PUBLIC_VERIFYING_KEY_SET_TTL_SECONDS = 300;
  static final int PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS = 5;

  private static final int ML_DSA_SEED_LENGTH = 32;
  private static final int ED25519_SIGNATURE_LENGTH = 64;
  private static final int ED448_SIGNATURE_LENGTH = 114;
  private static final int P384_SCALAR_LENGTH = 48;
  private static final int P521_SCALAR_LENGTH = 66;

  static final ObjectMapper JSON_MAPPER =
      JsonMapper.builder()
          .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
          .disable(MapperFeature.ALLOW_COERCION_OF_SCALARS)
          .withCoercionConfig(
              LogicalType.Textual,
              config ->
                  config
                      .setCoercion(CoercionInputShape.Integer, CoercionAction.Fail)
                      .setCoercion(CoercionInputShape.Float, CoercionAction.Fail)
                      .setCoercion(CoercionInputShape.Boolean, CoercionAction.Fail))
          .build();

  private static final Set<String> VALID_HTTP_METHODS =
      new HashSet<>(
          Arrays.asList(
              "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"));

  /** Generate a new {@link SecretSigningKey}. */
  public static SecretSigningKey generateSecretSigningKey() {
    return generateSecretSigningKey(null);
  }

  /**
   * Generate a new {@link SecretSigningKey}.
   *
   * @param algorithm The type of signing key to generate. Defaults to Ed25519 if {@code algorithm}
   *     is {@code null}.
   */
  public static SecretSigningKey generateSecretSigningKey(Algorithm algorithm) {
    UUID kid = UUID.randomUUID();
    SecureRandom rng = new SecureRandom();
    SigningKeyMulti key;
    if (algorithm == Algorithm.ML_DSA_44) {
      byte[] seed = new byte[ML_DSA_SEED_LENGTH];
      rng.nextBytes(seed);
      key =
          new SigningKeyMulti.MlDsa44(
              new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, seed));
    } else {
      key = new SigningKeyMulti.Ed25519(new Ed25519PrivateKeyParameters(rng));
    }

    return new SecretSigningKey(kid, key);
  }

  /**
   * Creates a {@link PublicVerifyingKeySet} from a list of {@link SecretSigningKey}.
   *
   * <p>The returned {@link PublicVerifyingKeySet} can be used to verify requests signed by any of
   * the {@code secretSigningKeys}.
   *
   * @throws CreatePublicVerifyingKeySetException if more than one key has the same id.
   */
  public static PublicVerifyingKeySet createPublicVerifyingKeySet(
      List<SecretSigningKey> secretSigningKeys) throws CreatePublicVerifyingKeySetException {
    Set<UUID> keyIds = new HashSet<>();
    List<PublicVerifyingKey> keys = new ArrayList<>();
    for (SecretSigningKey secretSigningKey : secretSigningKeys) {
      if (!keyIds.add(secretSigningKey.kid)) {
        throw new CreatePublicVerifyingKeySetException(
            CreatePublicVerifyingKeySetException.Kind.DUPLICATE_KEY_ID);
      }
      keys.add(secretSigningKey.publicVerifyingKey());
    }
    return new PublicVerifyingKeySet(keys);
  }

  private static byte[] signMessage(SecretSigningKey secretSigningKey, byte[] signatureMessage) {
    Signer signer;
    if (secretSigningKey.key instanceof SigningKeyMulti.Ed25519) {
      signer = new Ed25519Signer();
      signer.init(true, ((SigningKeyMulti.Ed25519) secretSigningKey.key).key);
    } else {
      signer = new MLDSASigner();
      signer.init(true, ((SigningKeyMulti.MlDsa44) secretSigningKey.key).key);
    }
    signer.update(signatureMessage, 0, signatureMessage.length);
    try {
      return signer.generateSignature();
    } catch (CryptoException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Returns the signature for a webhook request.
   *
   * <p>You must set the request header {@code correct-hooks-signature} to the returned value.
   * Webhook consumers will pass the header value to the verify function. Future versions of Correct
   * Hooks with convenience functions that verify specific framework's request objects will expect
   * the exact header name {@code correct-hooks-signature} to be set.
   *
   * <p>{@code sign} should be called every time a webhook delivery is attempted. The signed headers
   * should not be reused between delivery retries.
   *
   * @throws SignException if the arguments are invalid.
   */
  public static String sign(SignArgs args) throws SignException {
    UUID webhookId = args.webhookId;
    UUID targetId = args.targetId;
    String method = args.method;
    byte[] requestBody = args.requestBody;
    SecretSigningKey secretSigningKey = args.secretSigningKey;

    if (webhookId.version() != 4) {
      throw new SignException(SignException.Kind.INVALID_ARGS);
    }

    if (targetId.version() != 4) {
      throw new SignException(SignException.Kind.INVALID_ARGS);
    }

    if (!isValidHttpMethod(method)) {
      throw new SignException(SignException.Kind.INVALID_ARGS);
    }

    UUID keyId = secretSigningKey.kid;
    long signedAt = secondsSinceUnixEpoch();

    byte[] signatureMessage =
        constructSignatureMessage(
            new SignatureMessageComponents(
                webhookId, keyId, signedAt, targetId, method, requestBody));

    byte[] signature = signMessage(secretSigningKey, signatureMessage);

    return encodeSignatureHeader(
        new SignatureHeaderComponents(webhookId, keyId, signedAt, signature));
  }

  public static String joinSignatures(List<String> signatures) throws JoinSignaturesException {
    String joinedSignatures = String.join(" ", signatures);
    Map<String, List<String>> splitSignatures = splitVersionedHeader(joinedSignatures);
    int parsedCount = 0;
    for (List<String> values : splitSignatures.values()) {
      parsedCount += values.size();
    }
    if (parsedCount != joinedSignatures.split(" ", -1).length) {
      throw new JoinSignaturesException(JoinSignaturesException.Kind.INVALID_SIGNATURE);
    }
    return joinedSignatures;
  }

  /**
   * This function is only public for internal testing purposes and will be made private in a future
   * version of this library.
   */
  public static VerifiedSignatureData verifyWithTime(
      VerifyArgs args,
      long signatureTtlSeconds,
      PublicVerifyingKeySet publicVerifyingKeySet,
      long now)
      throws VerifyException {
    List<String> signatures;
    try {
      signatures = splitVersionedHeader(args.correctHooksSignature).get(SIGNATURE_VERSION);
    } catch (Exception e) {
      throw new VerifyException(VerifyException.Kind.INVALID_SIGNATURE, e);
    }
    if (signatures == null) {
      throw new VerifyException(VerifyException.Kind.INVALID_SIGNATURE);
    }

    VerifiedSignatureData verifiedData = null;
    for (String encodedComponents : signatures) {
      VerifiedSignatureData current =
          verifySignature(args, encodedComponents, signatureTtlSeconds, publicVerifyingKeySet, now);
      if (verifiedData != null && !verifiedData.webhookId.equals(current.webhookId)) {
        throw new VerifyException(VerifyException.Kind.INVALID_SIGNATURE);
      }
      verifiedData = current;
    }
    if (verifiedData == null) {
      throw new VerifyException(VerifyException.Kind.INVALID_SIGNATURE);
    }
    return verifiedData;
  }

  private static VerifiedSignatureData verifySignature(
      VerifyArgs args,
      String encodedComponents,
      long signatureTtlSeconds,
      PublicVerifyingKeySet publicVerifyingKeySet,
      long now)
      throws VerifyException {
    UUID targetId = args.targetId;
    String method = args.method;
    byte[] requestBody = args.requestBody;

    SignatureHeaderComponents signatureComponents;
    try {
      signatureComponents = decodeSignatureHeader(encodedComponents);
    } catch (Exception e) {
      throw new VerifyException(VerifyException.Kind.INVALID_SIGNATURE, e);
    }

    long signatureExpiry;
    long maxValidSignedAt;
    try {
      signatureExpiry = Math.addExact(signatureComponents.signedAt, signatureTtlSeconds);
      maxValidSignedAt = Math.addExact(now, signatureTtlSeconds);
    } catch (ArithmeticException e) {
      throw new VerifyException(VerifyException.Kind.INVALID_SIGNATURE, e);
    }
    if (now > signatureExpiry || signatureComponents.signedAt > maxValidSignedAt) {
      throw new VerifyException(VerifyException.Kind.INVALID_SIGNATURE);
    }

    PublicVerifyingKey verifyingKey = null;
    for (PublicVerifyingKey key : publicVerifyingKeySet.keys) {
      if (key.kid.equals(signatureComponents.keyId)) {
        verifyingKey = key;
        break;
      }
    }
    if (verifyingKey == null) {
      throw new VerifyException(VerifyException.Kind.PUBLIC_VERIFYING_KEY_NOT_FOUND);
    }

    byte[] signatureMessage =
        constructSignatureMessage(
            new SignatureMessageComponents(
                signatureComponents.webhookId,
                signatureComponents.keyId,
                signatureComponents.signedAt,
                targetId,
                method,
                requestBody));

    boolean signatureIsValid =
        verifyMessage(verifyingKey, signatureMessage, signatureComponents.signature);
    if (!signatureIsValid) {
      throw new VerifyException(VerifyException.Kind.INVALID_SIGNATURE);
    }

    return new VerifiedSignatureData(signatureComponents.webhookId);
  }

  private static boolean verifyMessage(
      PublicVerifyingKey publicVerifyingKey, byte[] signatureMessage, byte[] signature) {
    VerifyingKeyMulti key = publicVerifyingKey.key;
    if (key instanceof VerifyingKeyMulti.Ed25519) {
      Ed25519Signer verifier = new Ed25519Signer();
      verifier.init(false, ((VerifyingKeyMulti.Ed25519) key).key);
      return signature.length == ED25519_SIGNATURE_LENGTH
          && verify(verifier, signatureMessage, signature);
    } else if (key instanceof VerifyingKeyMulti.MlDsa44) {
      MLDSASigner verifier = new MLDSASigner();
      verifier.init(false, ((VerifyingKeyMulti.MlDsa44) key).key);
      return verify(verifier, signatureMessage, signature);
    } else if (key instanceof VerifyingKeyMulti.Ed448) {
      Ed448Signer verifier = new Ed448Signer(new byte[0]);
      verifier.init(false, ((VerifyingKeyMulti.Ed448) key).key);
      return signature.length == ED448_SIGNATURE_LENGTH
          && verify(verifier, signatureMessage, signature);
    } else if (key instanceof VerifyingKeyMulti.Es384) {
      return verifyEcdsa(
          ((VerifyingKeyMulti.Es384) key).key,
          new SHA384Digest(),
          P384_SCALAR_LENGTH,
          signatureMessage,
          signature);
    } else {
      return verifyEcdsa(
          ((VerifyingKeyMulti.Es512) key).key,
          new SHA512Digest(),
          P521_SCALAR_LENGTH,
          signatureMessage,
          signature);
    }
  }

  private static boolean verify(Signer verifier, byte[] signatureMessage, byte[] signature) {
    verifier.update(signatureMessage, 0, signatureMessage.length);
    return verifier.verifySignature(signature);
  }

  private static boolean verifyEcdsa(
      ECPublicKeyParameters publicKey,
      Digest digest,
      int scalarLength,
      byte[] signatureMessage,
      byte[] signature) {
    if (signature.length != 2 * scalarLength) {
      return false;
    }
    byte[] hash = new byte[digest.getDigestSize()];
    digest.update(signatureMessage, 0, signatureMessage.length);
    digest.doFinal(hash, 0);

    ECDSASigner verifier = new ECDSASigner();
    verifier.init(false, publicKey);
    return verifier.verifySignature(
        hash,
        new BigInteger(1, Arrays.copyOfRange(signature, 0, scalarLength)),
        new BigInteger(1, Arrays.copyOfRange(signature, scalarLength, signature.length)));
  }

  private static byte[] constructSignatureMessage(SignatureMessageComponents components) {
    String webhookIdBase64 = encodeBase64FromString(components.webhookId.toString());
    String keyIdBase64 = encodeBase64FromString(components.keyId.toString());
    String signedAtBase64 = encodeBase64FromString(Long.toString(components.signedAt));
    String targetIdBase64 = encodeBase64FromString(components.targetId.toString());
    String methodBase64 = encodeBase64FromString(components.method);
    byte[] prefix =
        (webhookIdBase64
                + "."
                + keyIdBase64
                + "."
                + signedAtBase64
                + "."
                + targetIdBase64
                + "."
                + methodBase64
                + ".")
            .getBytes(StandardCharsets.UTF_8);
    byte[] signatureMessage = Arrays.copyOf(prefix, prefix.length + components.requestBody.length);
    System.arraycopy(
        components.requestBody, 0, signatureMessage, prefix.length, components.requestBody.length);
    return signatureMessage;
  }

  private static Map<String, List<String>> splitVersionedHeader(String header)
      throws JoinSignaturesException {
    Map<String, List<String>> splitSignatures = new HashMap<>();
    for (String versionedSignature : header.split(" ", -1)) {
      int separatorIndex = versionedSignature.indexOf(',');
      if (separatorIndex == -1) {
        continue;
      }
      String version = versionedSignature.substring(0, separatorIndex);
      String signature = versionedSignature.substring(separatorIndex + 1);
      if (version.equals(V1_SIGNATURE_VERSION) || version.equals(V2_SIGNATURE_VERSION)) {
        if (splitSignatures.containsKey(version)) {
          throw new JoinSignaturesException(JoinSignaturesException.Kind.DUPLICATE_SIGNATURE);
        }
        splitSignatures.put(version, new ArrayList<>(Arrays.asList(signature)));
      } else if (version.equals(SIGNATURE_VERSION)) {
        splitSignatures.computeIfAbsent(version, key -> new ArrayList<>()).add(signature);
      }
    }
    return splitSignatures;
  }

  private static String encodeSignatureHeader(SignatureHeaderComponents components) {
    String webhookIdBase64 = encodeBase64FromString(components.webhookId.toString());
    String keyIdBase64 = encodeBase64FromString(components.keyId.toString());
    String signedAtBase64 = encodeBase64FromString(Long.toString(components.signedAt));
    String signatureBase64 = encodeBase64(components.signature);

    return SIGNATURE_VERSION
        + ","
        + webhookIdBase64
        + "."
        + keyIdBase64
        + "."
        + signedAtBase64
        + "."
        + signatureBase64;
  }

  private static SignatureHeaderComponents decodeSignatureHeader(
      String encodedSignatureComponents) {
    String[] components = encodedSignatureComponents.split("\\.");
    if (components.length != 4) {
      throw new IllegalArgumentException("Invalid component count");
    }
    UUID webhookId = UUID.fromString(decodeBase64ToString(components[0]));
    UUID keyId = UUID.fromString(decodeBase64ToString(components[1]));
    long signedAt = Long.parseLong(decodeBase64ToString(components[2]));
    byte[] signature = decodeBase64(components[3]);

    return new SignatureHeaderComponents(webhookId, keyId, signedAt, signature);
  }

  private static boolean isValidHttpMethod(String method) {
    return VALID_HTTP_METHODS.contains(method);
  }

  static String encodeBase64(byte[] data) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
  }

  /**
   * This function is only public for internal testing purposes and will be made private in a future
   * version of this library.
   *
   * @throws IllegalArgumentException if the input is not canonical unpadded base64url.
   */
  public static byte[] decodeBase64(String base64Str) {
    byte[] data = Base64.getUrlDecoder().decode(base64Str);
    return data;
  }

  private static String encodeBase64FromString(String data) {
    return encodeBase64(data.getBytes(StandardCharsets.UTF_8));
  }

  private static String decodeBase64ToString(String base64Str) {
    return new String(decodeBase64(base64Str), StandardCharsets.UTF_8);
  }

  public static long secondsSinceUnixEpoch() {
    return System.currentTimeMillis() / 1000;
  }
}
