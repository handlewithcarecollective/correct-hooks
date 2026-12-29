package dev.correcthooks.v3;

import com.fasterxml.jackson.core.JsonProcessingException;
import java.net.URL;
import java.util.ArrayList;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ForkJoinPool;

/**
 * Verifier for signed webhook requests.
 *
 * <p>The {@link Verifier} handles retrieving and refreshing the webhook producer's verifying key
 * set for you.
 *
 * <p>Ideally you should create one {@link Verifier} when your backend instance starts and reuse it
 * for all requests sent to that backend instance. A {@link Verifier} is thread safe.
 */
public final class Verifier {
  private static final class PublicVerifyingKeySetData {
    final PublicVerifyingKeySet keySet;
    final long refreshedAt;
    final UUID refreshId;
    final VerifyException refreshError;

    PublicVerifyingKeySetData(
        PublicVerifyingKeySet keySet,
        long refreshedAt,
        UUID refreshId,
        VerifyException refreshError) {
      this.keySet = keySet;
      this.refreshedAt = refreshedAt;
      this.refreshId = refreshId;
      this.refreshError = refreshError;
    }
  }

  private final URL publicVerifyingKeySetUrl;
  private final long signatureTtlSeconds;
  private final long publicVerifyingKeySetTtlSeconds;
  private volatile PublicVerifyingKeySetData publicVerifyingKeySet;
  private final Object refreshLock = new Object();
  private CompletableFuture<Void> refreshInFlight; // guarded by refreshLock

  /** Create a new {@link Verifier}. */
  public Verifier(VerifierConfig config) {
    this.publicVerifyingKeySetUrl = config.publicVerifyingKeySetUrl;
    this.signatureTtlSeconds =
        config.signatureTtlSeconds != null
            ? config.signatureTtlSeconds
            : CorrectHooks.DEFAULT_SIGNATURE_TTL_SECONDS;
    this.publicVerifyingKeySetTtlSeconds =
        config.publicVerifyingKeySetTtlSeconds != null
            ? config.publicVerifyingKeySetTtlSeconds
            : CorrectHooks.DEFAULT_PUBLIC_VERIFYING_KEY_SET_TTL_SECONDS;
    this.publicVerifyingKeySet =
        new PublicVerifyingKeySetData(
            new PublicVerifyingKeySet(new ArrayList<PublicVerifyingKey>()),
            0,
            UUID.randomUUID(),
            null);
  }

  /**
   * Verifies a request and returns validated information from the Correct Hooks request headers.
   *
   * <p>This function confirms that the provided request signature is valid, that the signature has
   * not expired, and that the request was sent to the intended endpoint.
   *
   * <p>If the public verifying key set used to validate the request is out of date, verify will
   * make an http request to refresh it. On Java 8, a blocking request is run on the {@link
   * ForkJoinPool#commonPool() common pool}. On Java 11+ the request is made asynchronously with
   * {@code java.net.http.HttpClient}
   *
   * @return A future that completes with the the signature's verified data. If the signature could
   *     not be verified the future completes exceptionally with a {@link VerifyException} (wrapped
   *     in a {@link java.util.concurrent.CompletionException} when observed through {@code join} or
   *     dependent stages). Any exception indicates that the request should be immediately rejected
   *     with a 4xx error.
   */
  public CompletableFuture<VerifiedSignatureData> verify(VerifyArgs args) {
    long now = CorrectHooks.secondsSinceUnixEpoch();
    return verifyWithTime(args, now);
  }

  /**
   * The same as {@link Verifier#verify} but with the current time provided by the caller, which can
   * be useful for testing.
   *
   * @param args The request data to verify.
   * @param now The current time in seconds since Unix epoch.
   */
  public CompletableFuture<VerifiedSignatureData> verifyWithTime(VerifyArgs args, long now) {
    PublicVerifyingKeySetData initialKeySet = currentKeySet();
    CompletableFuture<Void> maybeRefreshed;
    if (now > initialKeySet.refreshedAt + publicVerifyingKeySetTtlSeconds) {
      maybeRefreshed = refreshJwks(initialKeySet.refreshId).handle((ignored, error) -> (Void) null);
    } else {
      maybeRefreshed = CompletableFuture.completedFuture(null);
    }

    return maybeRefreshed.thenCompose(ignored -> {
      PublicVerifyingKeySetData keySet = currentKeySet();
      try {
        return CompletableFuture.completedFuture(
            CorrectHooks.verifyWithTime(args, signatureTtlSeconds, keySet.keySet, now));
      } catch (VerifyException e) {
        if (e.getKind() != VerifyException.Kind.PUBLIC_VERIFYING_KEY_NOT_FOUND) {
          return failedFuture(e);
        }
      }

      return refreshJwks(keySet.refreshId)
          .handle((v, error) -> {
            if (error != null) {
              throw new CompletionException(
                  new VerifyException(
                      VerifyException.Kind.PUBLIC_VERIFYING_KEY_RETRIEVAL_FAILED, unwrap(error)));
            }
            try {
              return CorrectHooks.verifyWithTime(
                  args, signatureTtlSeconds, currentKeySet().keySet, now);
            } catch (VerifyException e) {
              throw new CompletionException(e);
            }
          });
    });
  }

  private CompletableFuture<Void> refreshJwks(UUID oldRefreshId) {
    CompletableFuture<Void> result;
    synchronized (refreshLock) {
      if (refreshInFlight != null) {
        return refreshInFlight;
      }
      PublicVerifyingKeySetData current = currentKeySet();
      if (!current.refreshId.equals(oldRefreshId)) {
        if (current.refreshError != null) {
          return failedFuture(current.refreshError);
        }
        return CompletableFuture.completedFuture(null);
      }
      result = new CompletableFuture<>();
      refreshInFlight = result;
    }

    CompletableFuture<PublicVerifyingKeySet> fetched = fetchJwks();

    fetched.whenComplete((keySet, error) -> {
      Throwable cause = error == null ? null : unwrap(error);
      VerifyException failure =
          cause == null || cause instanceof VerifyException
              ? (VerifyException) cause
              : new VerifyException(
                  VerifyException.Kind.PUBLIC_VERIFYING_KEY_RETRIEVAL_FAILED, cause);
      synchronized (refreshLock) {
        PublicVerifyingKeySetData current = currentKeySet();
        publicVerifyingKeySet =
            failure == null
                ? new PublicVerifyingKeySetData(
                    keySet, CorrectHooks.secondsSinceUnixEpoch(), UUID.randomUUID(), null)
                : new PublicVerifyingKeySetData(
                    current.keySet, current.refreshedAt, UUID.randomUUID(), failure);
        refreshInFlight = null;
      }
      if (failure == null) {
        result.complete(null);
      } else {
        result.completeExceptionally(failure);
      }
    });
    return result;
  }

  private CompletableFuture<PublicVerifyingKeySet> fetchJwks() {
    CompletableFuture<String> response;
    try {
      response =
          KeySetFetcher.fetch(
              publicVerifyingKeySetUrl,
              CorrectHooks.PUBLIC_VERIFYING_KEY_SET_FETCH_TIMEOUT_SECONDS * 1000);
    } catch (Exception e) {
      response = failedFuture(e);
    }

    return response.thenApply(keySetJson -> {
      PublicVerifyingKeySet keySet;
      try {
        keySet = CorrectHooks.JSON_MAPPER.readValue(keySetJson, PublicVerifyingKeySet.class);
      } catch (JsonProcessingException e) {
        throw new CompletionException(
            new VerifyException(VerifyException.Kind.INVALID_PUBLIC_VERIFYING_KEY, e));
      }
      if (keySet == null) {
        throw new CompletionException(
            new VerifyException(VerifyException.Kind.INVALID_PUBLIC_VERIFYING_KEY));
      }
      return keySet;
    });
  }

  private PublicVerifyingKeySetData currentKeySet() {
    return publicVerifyingKeySet;
  }

  private static Throwable unwrap(Throwable error) {
    while (error instanceof CompletionException && error.getCause() != null) {
      error = error.getCause();
    }
    return error;
  }

  private static <T> CompletableFuture<T> failedFuture(Throwable error) {
    CompletableFuture<T> future = new CompletableFuture<>();
    future.completeExceptionally(error);
    return future;
  }
}
