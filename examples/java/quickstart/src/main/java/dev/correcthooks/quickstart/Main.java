package dev.correcthooks.quickstart;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.correcthooks.v3.Algorithm;
import dev.correcthooks.v3.CorrectHooks;
import dev.correcthooks.v3.PublicVerifyingKeySet;
import dev.correcthooks.v3.SecretSigningKey;
import dev.correcthooks.v3.SignArgs;
import dev.correcthooks.v3.VerifiedSignatureData;
import dev.correcthooks.v3.Verifier;
import dev.correcthooks.v3.VerifierConfig;
import dev.correcthooks.v3.VerifyArgs;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.UUID;

public final class Main {
  private static final int OK = 200;
  private static final int FORBIDDEN = 403;

  public static void main(String[] args) throws Exception {
    System.out.println(example());
  }

  static SecretSigningKey createSecretSigningKey() throws JsonProcessingException {
    //=============================
    SecretSigningKey secretSigningKey = CorrectHooks.generateSecretSigningKey();
    ObjectMapper mapper = new ObjectMapper();
    String secretSigningKeyJson = mapper.writeValueAsString(secretSigningKey);
    //=============================

    return secretSigningKey;
  }

  static PublicVerifyingKeySet createKeySet(SecretSigningKey secretSigningKey) throws Exception {
    //=============================
    PublicVerifyingKeySet publicVerifyingKeySet =
        CorrectHooks.createPublicVerifyingKeySet(Collections.singletonList(secretSigningKey));
    ObjectMapper mapper = new ObjectMapper();
    String publicVerifyingKeySetJson = mapper.writeValueAsString(publicVerifyingKeySet);
    //=============================

    return publicVerifyingKeySet;
  }

  static String signRequest(
      SecretSigningKey secretSigningKey, UUID targetId, String method, byte[] requestBody)
      throws Exception {
    UUID webhookId = UUID.randomUUID();

    //=============================
    String correctHooksSignature =
        CorrectHooks.sign(new SignArgs(webhookId, targetId, method, requestBody, secretSigningKey));
    //=============================

    return correctHooksSignature;
  }

  static String signRequestMultiple(UUID targetId, String method, byte[] requestBody)
      throws Exception {
    UUID webhookId = UUID.randomUUID();

    //=============================
    SecretSigningKey ed25519SecretSigningKey = CorrectHooks.generateSecretSigningKey();
    SecretSigningKey mldsaSecretSigningKey =
        CorrectHooks.generateSecretSigningKey(Algorithm.ML_DSA_44);

    String ed25519Signature =
        CorrectHooks.sign(
            new SignArgs(webhookId, targetId, method, requestBody, ed25519SecretSigningKey));

    String mldsaSignature =
        CorrectHooks.sign(
            new SignArgs(webhookId, targetId, method, requestBody, mldsaSecretSigningKey));

    String multiAlgorithmSignature =
        CorrectHooks.joinSignatures(Arrays.asList(ed25519Signature, mldsaSignature));
    //=============================

    return multiAlgorithmSignature;
  }

  static Verifier createVerifier() throws MalformedURLException {
    URL publicVerifyingKeySetUrl =
        URI.create("https://webhookproducersdomain.com/known/path/to/key/set").toURL();

    //=============================
    Verifier verifier = new Verifier(new VerifierConfig(publicVerifyingKeySetUrl));
    //=============================

    return verifier;
  }

  static int verifyRequest(
      Verifier verifier,
      UUID targetId,
      String method,
      String correctHooksSignature,
      byte[] requestBody) {
    //=============================
    VerifiedSignatureData verifiedData;
    try {
      verifiedData =verifier
        .verify(new VerifyArgs(targetId, method, correctHooksSignature, requestBody))
        .join();
    } catch (Exception e) {
      return FORBIDDEN;
    }
    UUID webhookId = verifiedData.webhookId;
    //=============================

    return OK;
  }

  static int example() throws Exception {
    SecretSigningKey secretSigningKey = createSecretSigningKey();
    createKeySet(secretSigningKey);

    UUID targetId = UUID.randomUUID();
    String method = "POST";
    byte[] requestBody = "a payload".getBytes(StandardCharsets.UTF_8);

    String correctHooksSignature = signRequest(secretSigningKey, targetId, method, requestBody);
    signRequestMultiple(targetId, method, requestBody);

    Verifier verifier = createVerifier();
    return verifyRequest(verifier, targetId, method, correctHooksSignature, requestBody);
  }
}
