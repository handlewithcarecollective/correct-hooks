package dev.correcthooks.v3;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Key types that can be generated with {@link CorrectHooks#generateSecretSigningKey}.
 *
 * <p>The key type corresponds to the algorithm {@link CorrectHooks#sign} uses to create a
 * signature. {@link Verifier} will automatically verify a signature with the appropriate algorithm.
 */
public enum Algorithm {
  @JsonProperty("Ed25519")
  ED25519,
  @JsonProperty("MlDsa44")
  ML_DSA_44
}
