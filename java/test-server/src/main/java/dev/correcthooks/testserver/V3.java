package dev.correcthooks.testserver;

import static dev.correcthooks.testserver.Http.fail;
import static dev.correcthooks.testserver.Http.ok;
import static dev.correcthooks.testserver.Http.pathId;
import static dev.correcthooks.testserver.Http.readJson;
import static dev.correcthooks.testserver.Http.respond;
import static dev.correcthooks.testserver.Http.respondJson;
import static dev.correcthooks.testserver.Http.route;

import com.fasterxml.jackson.databind.JsonNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.correcthooks.testserver.Http.ApiResponse;
import dev.correcthooks.v3.Algorithm;
import dev.correcthooks.v3.CorrectHooks;
import dev.correcthooks.v3.CreatePublicVerifyingKeySetException;
import dev.correcthooks.v3.JoinSignaturesException;
import dev.correcthooks.v3.PublicVerifyingKeySet;
import dev.correcthooks.v3.SecretSigningKey;
import dev.correcthooks.v3.SignArgs;
import dev.correcthooks.v3.SignException;
import dev.correcthooks.v3.VerifiedSignatureData;
import dev.correcthooks.v3.Verifier;
import dev.correcthooks.v3.VerifierConfig;
import dev.correcthooks.v3.VerifyArgs;
import dev.correcthooks.v3.VerifyException;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

final class V3 {
  private V3() {}

  static final class GenerateSecretSigningKeyRequest {
    public Algorithm algorithm;
  }

  static final class CreatePublicVerifyingKeySetRequest {
    public List<SecretSigningKey> keys;
  }

  static final class SignRequest {
    public String webhookId;
    public String targetId;
    public String method;
    public String body;
    public SecretSigningKey signingKey;
  }

  static final class JoinSignaturesRequest {
    public List<String> signatures;
  }

  static final class VerifyWithTimeRequest {
    public String targetId;
    public String method;
    public String correctHooksSignature;
    public String body;
    public long signatureTtlSeconds;
    public PublicVerifyingKeySet publicVerifyingKeySet;
    public long now;
  }

  static final class RegisterPublicVerifyingKeySetRequest {
    public JsonNode publicVerifyingKeySet;
    public Long delayMillis;
    public Boolean error;
  }

  static final class GetPublicVerifyingKeySetFetchCountResponse {
    public final int fetchCount;

    GetPublicVerifyingKeySetFetchCountResponse(int fetchCount) {
      this.fetchCount = fetchCount;
    }
  }

  static final class KeySetData {
    final JsonNode keySet;
    final AtomicInteger fetchCount;
    final Long delayMillis;
    final boolean error;

    KeySetData(JsonNode keySet, AtomicInteger fetchCount, Long delayMillis, boolean error) {
      this.keySet = keySet;
      this.fetchCount = fetchCount;
      this.delayMillis = delayMillis;
      this.error = error;
    }
  }

  static final class VerifyWithTimeWithVerifierRequest {
    public String targetId;
    public String method;
    public String correctHooksSignature;
    public String body;
    public long now;
  }

  private static final Map<UUID, KeySetData> publicVerifyingKeySets = new ConcurrentHashMap<>();
  private static final Map<UUID, Verifier> verifiers = new ConcurrentHashMap<>();

  static void main(int port) throws IOException {
    HttpServer server = Http.createServer(port);

    route(server, "GET", "/health", exchange -> respond(exchange, 200));
    route(server, "POST", "/generate_secret_signing_key", V3::generateSecretSigningKeyEndpoint);
    route(
        server,
        "POST",
        "/create_public_verifying_key_set",
        V3::createPublicVerifyingKeySetEndpoint);
    route(server, "POST", "/sign", V3::signEndpoint);
    route(server, "POST", "/join_signatures", V3::joinSignaturesEndpoint);
    route(server, "POST", "/verify_with_time", V3::verifyWithTimeEndpoint);
    route(server, "POST", "/register_public_verifying_key_set/", V3::registerPublicVerifyingKeySet);
    route(server, "GET", "/get_public_verifying_key_set/", V3::getPublicVerifyingKeySet);
    route(
        server,
        "GET",
        "/get_public_verifying_key_set_fetch_count/",
        V3::getPublicVerifyingKeySetFetchCount);
    route(server, "POST", "/register_new_verifier/", V3::registerNewVerifier);
    route(server, "POST", "/verify_with_time_with_verifier/", V3::verifyWithTimeWithVerifier);

    server.start();
  }

  private static void generateSecretSigningKeyEndpoint(HttpExchange exchange) throws Exception {
    GenerateSecretSigningKeyRequest request =
        readJson(exchange, GenerateSecretSigningKeyRequest.class);
    respondJson(exchange, CorrectHooks.generateSecretSigningKey(request.algorithm));
  }

  private static void createPublicVerifyingKeySetEndpoint(HttpExchange exchange) throws Exception {
    CreatePublicVerifyingKeySetRequest request =
        readJson(exchange, CreatePublicVerifyingKeySetRequest.class);
    ApiResponse<PublicVerifyingKeySet> response;
    try {
      response = ok(CorrectHooks.createPublicVerifyingKeySet(request.keys));
    } catch (CreatePublicVerifyingKeySetException e) {
      switch (e.getKind()) {
        case DUPLICATE_KEY_ID:
          response = fail("DuplicateKeyId");
          break;
        default:
          throw e;
      }
    }
    respondJson(exchange, response);
  }

  private static void signEndpoint(HttpExchange exchange) throws Exception {
    SignRequest request = readJson(exchange, SignRequest.class);
    ApiResponse<String> response;
    try {
      byte[] body = CorrectHooks.decodeBase64(request.body);
      response =
          ok(
              CorrectHooks.sign(
                  new SignArgs(
                      UUID.fromString(request.webhookId),
                      UUID.fromString(request.targetId),
                      request.method,
                      body,
                      request.signingKey)));
    } catch (SignException e) {
      switch (e.getKind()) {
        case INVALID_ARGS:
          response = fail("InvalidArgs");
          break;
        default:
          throw e;
      }
    }
    respondJson(exchange, response);
  }

  private static void joinSignaturesEndpoint(HttpExchange exchange) throws Exception {
    JoinSignaturesRequest request = readJson(exchange, JoinSignaturesRequest.class);
    ApiResponse<String> response;
    try {
      response = ok(CorrectHooks.joinSignatures(request.signatures));
    } catch (JoinSignaturesException e) {
      switch (e.getKind()) {
        case INVALID_SIGNATURE:
          response = fail("InvalidSignature");
          break;
        case DUPLICATE_SIGNATURE:
          response = fail("DuplicateSignature");
          break;
        default:
          throw e;
      }
    }
    respondJson(exchange, response);
  }

  private static void verifyWithTimeEndpoint(HttpExchange exchange) throws Exception {
    VerifyWithTimeRequest request = readJson(exchange, VerifyWithTimeRequest.class);
    ApiResponse<VerifiedSignatureData> response;
    try {
      byte[] body = CorrectHooks.decodeBase64(request.body);
      response =
          ok(
              CorrectHooks.verifyWithTime(
                  new VerifyArgs(
                      UUID.fromString(request.targetId),
                      request.method,
                      request.correctHooksSignature,
                      body),
                  request.signatureTtlSeconds,
                  request.publicVerifyingKeySet,
                  request.now));
    } catch (VerifyException e) {
      response = fail(verifyErrorName(e));
    }
    respondJson(exchange, response);
  }

  private static void registerPublicVerifyingKeySet(HttpExchange exchange) throws Exception {
    UUID id = UUID.fromString(pathId(exchange, "/register_public_verifying_key_set/"));
    RegisterPublicVerifyingKeySetRequest request =
        readJson(exchange, RegisterPublicVerifyingKeySetRequest.class);
    if (request.publicVerifyingKeySet != null && !request.publicVerifyingKeySet.isNull()) {
      KeySetData existing = publicVerifyingKeySets.get(id);
      // Preserve the fetch count across re-registration.
      AtomicInteger fetchCount = existing != null ? existing.fetchCount : new AtomicInteger();
      publicVerifyingKeySets.put(
          id,
          new KeySetData(
              request.publicVerifyingKeySet,
              fetchCount,
              request.delayMillis,
              Boolean.TRUE.equals(request.error)));
    } else {
      publicVerifyingKeySets.remove(id);
    }
    respond(exchange, 200);
  }

  private static void getPublicVerifyingKeySet(HttpExchange exchange) throws Exception {
    UUID id = UUID.fromString(pathId(exchange, "/get_public_verifying_key_set/"));
    KeySetData keySetData = publicVerifyingKeySets.get(id);
    if (keySetData == null) {
      respond(exchange, 404);
      return;
    }
    if (keySetData.delayMillis != null) {
      Thread.sleep(keySetData.delayMillis);
    }
    keySetData.fetchCount.incrementAndGet();
    if (keySetData.error) {
      respond(exchange, 500);
      return;
    }
    respondJson(exchange, keySetData.keySet);
  }

  private static void getPublicVerifyingKeySetFetchCount(HttpExchange exchange) throws Exception {
    UUID id = UUID.fromString(pathId(exchange, "/get_public_verifying_key_set_fetch_count/"));
    KeySetData keySetData = publicVerifyingKeySets.get(id);
    if (keySetData == null) {
      respond(exchange, 404);
      return;
    }
    respondJson(
        exchange, new GetPublicVerifyingKeySetFetchCountResponse(keySetData.fetchCount.get()));
  }

  private static void registerNewVerifier(HttpExchange exchange) throws Exception {
    UUID id = UUID.fromString(pathId(exchange, "/register_new_verifier/"));
    VerifierConfig request = readJson(exchange, VerifierConfig.class);
    verifiers.put(id, new Verifier(request));
    respond(exchange, 200);
  }

  private static void verifyWithTimeWithVerifier(HttpExchange exchange) throws Exception {
    UUID id = UUID.fromString(pathId(exchange, "/verify_with_time_with_verifier/"));
    VerifyWithTimeWithVerifierRequest request =
        readJson(exchange, VerifyWithTimeWithVerifierRequest.class);
    Verifier verifier = verifiers.get(id);
    if (verifier == null) {
      throw new IllegalStateException("No verifier for id " + id);
    }
    ApiResponse<VerifiedSignatureData> response;
    try {
      byte[] body = CorrectHooks.decodeBase64(request.body);
      response =
          ok(
              verifier
                  .verifyWithTime(
                      new VerifyArgs(
                          UUID.fromString(request.targetId),
                          request.method,
                          request.correctHooksSignature,
                          body),
                      request.now)
                  .join());
    } catch (java.util.concurrent.CompletionException e) {
      if (!(e.getCause() instanceof VerifyException)) {
        throw e;
      }
      response = fail(verifyErrorName((VerifyException) e.getCause()));
    }
    respondJson(exchange, response);
  }

  private static String verifyErrorName(VerifyException e) throws VerifyException {
    switch (e.getKind()) {
      case PUBLIC_VERIFYING_KEY_NOT_FOUND:
        return "PublicVerifyingKeyNotFound";
      case PUBLIC_VERIFYING_KEY_RETRIEVAL_FAILED:
        return "PublicVerifyingKeyRetrievalFailed";
      case INVALID_SIGNATURE:
        return "InvalidSignature";
      case INVALID_PUBLIC_VERIFYING_KEY:
        return "InvalidPublicVerifyingKey";
      default:
        throw e;
    }
  }
}
