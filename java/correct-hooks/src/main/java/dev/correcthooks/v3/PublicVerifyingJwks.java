package dev.correcthooks.v3;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

@JsonIgnoreProperties(ignoreUnknown = false)
final class PublicVerifyingJwks {
  @JsonProperty("keys")
  final List<PublicVerifyingJwk> keys;

  PublicVerifyingJwks(List<PublicVerifyingJwk> keys) {
    this.keys = keys;
  }
}
