package dev.correcthooks.v2;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

/**
 * Retrieves the public verifying key set JSON over HTTP.
 *
 * <p>This is the Java 11+ implementation, which issues the request asynchronously with {@link
 * HttpClient#sendAsync}. It replaces the Java 8 implementation in the multi-release jar.
 */
final class KeySetFetcher {
  private static final HttpClient CLIENT =
      HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();

  private KeySetFetcher() {}

  static CompletableFuture<JsonNode> fetch(URL url, int timeoutMillis) {
    HttpRequest request;
    try {
      request =
          HttpRequest.newBuilder(url.toURI())
              .GET()
              .timeout(Duration.ofMillis(timeoutMillis))
              .build();
    } catch (URISyntaxException | IllegalArgumentException e) {
      return CompletableFuture.failedFuture(
          new IOException("Invalid public verifying key set url", e));
    }

    return CLIENT
        .sendAsync(request, HttpResponse.BodyHandlers.ofByteArray())
        .thenApply(response -> {
          if (response.statusCode() != 200) {
            throw new CompletionException(
                new IOException("Unexpected status code " + response.statusCode()));
          }
          try {
            return CorrectHooks.OBJECT_MAPPER.readTree(response.body());
          } catch (IOException e) {
            throw new CompletionException(e);
          }
        });
  }
}
