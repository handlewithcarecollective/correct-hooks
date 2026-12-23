package dev.correcthooks.v3;

/** Errors that can be thrown from {@link CorrectHooks#createPublicVerifyingKeySet}. */
public class CreatePublicVerifyingKeySetException extends Exception {
  private static final long serialVersionUID = 1L;

  /** The possible kinds of a {@link CreatePublicVerifyingKeySetException}. */
  public enum Kind {
    /** More than one key with the same id was found. */
    DUPLICATE_KEY_ID
  }

  private final Kind kind;

  public CreatePublicVerifyingKeySetException(Kind kind) {
    super(kind.name());
    this.kind = kind;
  }

  public CreatePublicVerifyingKeySetException(Kind kind, Throwable cause) {
    super(kind.name(), cause);
    this.kind = kind;
  }

  public Kind getKind() {
    return kind;
  }
}
