package dev.correcthooks.v3;

public class JoinSignaturesException extends Exception {
  private static final long serialVersionUID = 1L;

  public enum Kind {
    INVALID_SIGNATURE,
    DUPLICATE_SIGNATURE
  }

  private final Kind kind;

  public JoinSignaturesException(Kind kind) {
    super(kind.name());
    this.kind = kind;
  }

  public JoinSignaturesException(Kind kind, Throwable cause) {
    super(kind.name(), cause);
    this.kind = kind;
  }

  public Kind getKind() {
    return kind;
  }
}
