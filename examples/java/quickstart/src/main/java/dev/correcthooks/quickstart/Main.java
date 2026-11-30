package dev.correcthooks.quickstart;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.correcthooks.v2.CorrectHooks;
import dev.correcthooks.v2.PublicVerifyingKeySet;
import dev.correcthooks.v2.SecretSigningKey;
import dev.correcthooks.v2.SignArgs;
import dev.correcthooks.v2.VerifiedData;
import dev.correcthooks.v2.Verifier;
import dev.correcthooks.v2.VerifierConfig;
import dev.correcthooks.v2.VerifyArgs;
import java.net.MalformedURLException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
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
    VerifiedData verifiedData;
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

    Verifier verifier = createVerifier();
    return verifyRequest(verifier, targetId, method, correctHooksSignature, requestBody);
  }
}
