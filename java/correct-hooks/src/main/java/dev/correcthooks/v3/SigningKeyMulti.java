package dev.correcthooks.v3;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;

abstract class SigningKeyMulti {
  private SigningKeyMulti() {}

  static final class Ed25519 extends SigningKeyMulti {
    final Ed25519PrivateKeyParameters key;

    Ed25519(Ed25519PrivateKeyParameters key) {
      this.key = key;
    }
  }

  static final class MlDsa44 extends SigningKeyMulti {
    final MLDSAPrivateKeyParameters key;

    MlDsa44(MLDSAPrivateKeyParameters key) {
      this.key = key;
    }
  }
}
