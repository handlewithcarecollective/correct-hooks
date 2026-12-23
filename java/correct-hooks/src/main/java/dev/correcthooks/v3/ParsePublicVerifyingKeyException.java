package dev.correcthooks.v3;

final class ParsePublicVerifyingKeyException extends Exception {
  private static final long serialVersionUID = 1L;

  enum Kind {
    INVALID_KEY
  }

  private final Kind kind;

  ParsePublicVerifyingKeyException(Kind kind) {
    super(kind.name());
    this.kind = kind;
  }

  ParsePublicVerifyingKeyException(Kind kind, Throwable cause) {
    super(kind.name(), cause);
    this.kind = kind;
  }

  Kind getKind() {
    return kind;
  }
}
