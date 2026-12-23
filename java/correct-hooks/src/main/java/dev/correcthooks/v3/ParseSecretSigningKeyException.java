package dev.correcthooks.v3;

/** Errors that can be thrown from {@link SecretSigningKey#fromJson}. */
public class ParseSecretSigningKeyException extends Exception {
  private static final long serialVersionUID = 1L;

  /** The possible kinds of a {@link ParseSecretSigningKeyException}. */
  public enum Kind {
    /** The json string for the key could not be parsed */
    INVALID_JSON,
    /** The key contains invalid data */
    INVALID_KEY
  }

  private final Kind kind;

  public ParseSecretSigningKeyException(Kind kind) {
    super(kind.name());
    this.kind = kind;
  }

  public ParseSecretSigningKeyException(Kind kind, Throwable cause) {
    super(kind.name(), cause);
    this.kind = kind;
  }

  public Kind getKind() {
    return kind;
  }
}
