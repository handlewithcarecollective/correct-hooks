package dev.correcthooks.v3;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

final class KeySetFetcher {
  private KeySetFetcher() {}

  static CompletableFuture<String> fetch(URL url, int timeoutMillis) {
    return CompletableFuture.supplyAsync(() -> {
      try {
        return fetchBlocking(url, timeoutMillis);
      } catch (IOException e) {
        throw new CompletionException(e);
      }
    });
  }

  private static String fetchBlocking(URL url, int timeoutMillis) throws IOException {
    HttpURLConnection connection = null;
    try {
      connection = (HttpURLConnection) url.openConnection();
      connection.setRequestMethod("GET");
      connection.setConnectTimeout(timeoutMillis);
      connection.setReadTimeout(timeoutMillis);
      int status = connection.getResponseCode();
      if (status != 200) {
        throw new IOException("Unexpected status code " + status);
      }
      try (InputStream body = connection.getInputStream()) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int read;
        while ((read = body.read(buffer)) != -1) {
          bytes.write(buffer, 0, read);
        }
        return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
      }
    } finally {
      if (connection != null) {
        connection.disconnect();
      }
    }
  }
}
