package dev.correcthooks.v3;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonPropertyOrder;
import java.util.UUID;

@JsonIgnoreProperties(ignoreUnknown = true)
@JsonInclude(JsonInclude.Include.NON_NULL)
@JsonPropertyOrder({"kid", "kty", "crv", "alg", "x", "y", "d", "pub", "priv"})
final class SecretSigningJwk {
  @JsonProperty("kid")
  final UUID kid;

  @JsonProperty("kty")
  final String kty;

  @JsonProperty("crv")
  final String crv;

  @JsonProperty("alg")
  final String alg;

  @JsonProperty("x")
  final String x;

  @JsonProperty("y")
  final String y;

  @JsonProperty("d")
  final String d;

  @JsonProperty("pub")
  final String publicKey;

  @JsonProperty("priv")
  final String privateKey;

  @JsonCreator
  SecretSigningJwk(
      @JsonProperty(value = "kid", required = true) UUID kid,
      @JsonProperty(value = "kty", required = true) String kty,
      @JsonProperty("crv") String crv,
      @JsonProperty("alg") String alg,
      @JsonProperty("x") String x,
      @JsonProperty("y") String y,
      @JsonProperty("d") String d,
      @JsonProperty("pub") String publicKey,
      @JsonProperty("priv") String privateKey) {
    this.kid = kid;
    this.kty = kty;
    this.crv = crv;
    this.alg = alg;
    this.x = x;
    this.y = y;
    this.d = d;
    this.publicKey = publicKey;
    this.privateKey = privateKey;
  }
}
