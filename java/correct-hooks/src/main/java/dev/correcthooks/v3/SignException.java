package dev.correcthooks.v3;

/** Errors thrown by the {@link CorrectHooks#sign} function. */
public class SignException extends Exception {
  private static final long serialVersionUID = 1L;

  /** The possible kinds of a {@link SignException}. */
  public enum Kind {
    /** The arguments provided for signing are not valid. */
    INVALID_ARGS
  }

  private final Kind kind;

  public SignException(Kind kind) {
    super(kind.name());
    this.kind = kind;
  }

  public SignException(Kind kind, Throwable cause) {
    super(kind.name(), cause);
    this.kind = kind;
  }

  public Kind getKind() {
    return kind;
  }
}
