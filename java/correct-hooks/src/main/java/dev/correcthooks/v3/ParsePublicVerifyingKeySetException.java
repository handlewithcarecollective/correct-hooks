package dev.correcthooks.v3;

/** Errors that can be thrown when parsing a {@link PublicVerifyingKeySet}. */
public class ParsePublicVerifyingKeySetException extends Exception {
  private static final long serialVersionUID = 1L;

  /** The possible kinds of a {@link ParsePublicVerifyingKeySetException}. */
  public enum Kind {
    /** The key set could not be parsed. */
    INVALID_KEY_SET,
    /** A duplicate key id was found in the key set. */
    DUPLICATE_KEY_ID
  }

  private final Kind kind;

  public ParsePublicVerifyingKeySetException(Kind kind) {
    super(kind.name());
    this.kind = kind;
  }

  public ParsePublicVerifyingKeySetException(Kind kind, Throwable cause) {
    super(kind.name(), cause);
    this.kind = kind;
  }

  public Kind getKind() {
    return kind;
  }
}
