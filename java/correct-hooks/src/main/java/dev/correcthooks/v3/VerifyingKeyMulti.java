package dev.correcthooks.v3;

import java.util.Arrays;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.Ed448PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;

abstract class VerifyingKeyMulti {
  private VerifyingKeyMulti() {}

  abstract byte[] encoded();

  @Override
  public final boolean equals(Object o) {
    return o != null
        && o.getClass() == getClass()
        && Arrays.equals(encoded(), ((VerifyingKeyMulti) o).encoded());
  }

  @Override
  public final int hashCode() {
    return Arrays.hashCode(encoded());
  }

  static final class Ed25519 extends VerifyingKeyMulti {
    final Ed25519PublicKeyParameters key;

    Ed25519(Ed25519PublicKeyParameters key) {
      this.key = key;
    }

    @Override
    byte[] encoded() {
      return key.getEncoded();
    }
  }

  static final class MlDsa44 extends VerifyingKeyMulti {
    final MLDSAPublicKeyParameters key;

    MlDsa44(MLDSAPublicKeyParameters key) {
      this.key = key;
    }

    @Override
    byte[] encoded() {
      return key.getEncoded();
    }
  }

  static final class Ed448 extends VerifyingKeyMulti {
    final Ed448PublicKeyParameters key;

    Ed448(Ed448PublicKeyParameters key) {
      this.key = key;
    }

    @Override
    byte[] encoded() {
      return key.getEncoded();
    }
  }

  static final class Es384 extends VerifyingKeyMulti {
    final ECPublicKeyParameters key;

    Es384(ECPublicKeyParameters key) {
      this.key = key;
    }

    @Override
    byte[] encoded() {
      return key.getQ().getEncoded(false);
    }
  }

  static final class Es512 extends VerifyingKeyMulti {
    final ECPublicKeyParameters key;

    Es512(ECPublicKeyParameters key) {
      this.key = key;
    }

    @Override
    byte[] encoded() {
      return key.getQ().getEncoded(false);
    }
  }
}
