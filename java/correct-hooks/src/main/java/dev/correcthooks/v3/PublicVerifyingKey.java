package dev.correcthooks.v3;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.UUID;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.Ed448PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.math.ec.rfc8032.Ed25519;
import org.bouncycastle.math.ec.rfc8032.Ed448;

/** A key used to verify requests. */
final class PublicVerifyingKey {
  private static final int ED25519_PUBLIC_KEY_LENGTH = 32;
  private static final int ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;
  private static final int ED448_PUBLIC_KEY_LENGTH = 57;
  private static final int P384_COORDINATE_LENGTH = 48;
  private static final int P521_COORDINATE_LENGTH = 66;

  final UUID kid;
  final VerifyingKeyMulti key;

  PublicVerifyingKey(UUID kid, VerifyingKeyMulti key) {
    this.kid = kid;
    this.key = key;
  }

  PublicVerifyingJwk toJwk() {
    String kty;
    String crv = null;
    String alg = null;
    String x = null;
    String y = null;
    String publicKey = null;
    if (key instanceof VerifyingKeyMulti.Ed25519) {
      kty = "OKP";
      crv = "Ed25519";
      x = CorrectHooks.encodeBase64(key.encoded());
    } else if (key instanceof VerifyingKeyMulti.MlDsa44) {
      kty = "AKP";
      alg = "ML-DSA-44";
      publicKey = CorrectHooks.encodeBase64(key.encoded());
    } else if (key instanceof VerifyingKeyMulti.Ed448) {
      kty = "OKP";
      crv = "Ed448";
      x = CorrectHooks.encodeBase64(key.encoded());
    } else if (key instanceof VerifyingKeyMulti.Es384) {
      ECPoint point = ((VerifyingKeyMulti.Es384) key).key.getQ();
      kty = "EC";
      crv = "P-384";
      x = CorrectHooks.encodeBase64(point.getAffineXCoord().getEncoded());
      y = CorrectHooks.encodeBase64(point.getAffineYCoord().getEncoded());
    } else {
      ECPoint point = ((VerifyingKeyMulti.Es512) key).key.getQ();
      kty = "EC";
      crv = "P-521";
      x = CorrectHooks.encodeBase64(point.getAffineXCoord().getEncoded());
      y = CorrectHooks.encodeBase64(point.getAffineYCoord().getEncoded());
    }
    return new PublicVerifyingJwk(kid, kty, crv, alg, x, y, publicKey);
  }

  static PublicVerifyingKey fromJwk(JsonNode json) throws ParsePublicVerifyingKeyException {
    PublicVerifyingJwk jwk;
    try {
      jwk = CorrectHooks.JSON_MAPPER.treeToValue(json, PublicVerifyingJwk.class);
    } catch (JsonProcessingException e) {
      throw new ParsePublicVerifyingKeyException(
          ParsePublicVerifyingKeyException.Kind.INVALID_KEY, e);
    }
    if (jwk == null || jwk.kid == null || jwk.kty == null) {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyException.Kind.INVALID_KEY);
    }

    String kty = jwk.kty;
    String crv = jwk.crv;
    String alg = jwk.alg;

    VerifyingKeyMulti key;
    if (kty.equals("OKP") && "Ed25519".equals(crv) && alg == null) {
      byte[] x = decode(jwk.x, ED25519_PUBLIC_KEY_LENGTH);
      if (!Ed25519.validatePublicKeyPartial(x, 0)) {
        throw new ParsePublicVerifyingKeyException(
            ParsePublicVerifyingKeyException.Kind.INVALID_KEY);
      }
      key = new VerifyingKeyMulti.Ed25519(new Ed25519PublicKeyParameters(x, 0));
    } else if (kty.equals("AKP") && crv == null && "ML-DSA-44".equals(alg)) {
      key =
          new VerifyingKeyMulti.MlDsa44(
              new MLDSAPublicKeyParameters(
                  MLDSAParameters.ml_dsa_44, decode(jwk.publicKey, ML_DSA_44_PUBLIC_KEY_LENGTH)));
    } else if (kty.equals("OKP") && "Ed448".equals(crv) && alg == null) {
      byte[] x = decode(jwk.x, ED448_PUBLIC_KEY_LENGTH);
      if (!Ed448.validatePublicKeyPartial(x, 0)) {
        throw new ParsePublicVerifyingKeyException(
            ParsePublicVerifyingKeyException.Kind.INVALID_KEY);
      }
      key = new VerifyingKeyMulti.Ed448(new Ed448PublicKeyParameters(x, 0));
    } else if (kty.equals("EC") && "P-384".equals(crv) && alg == null) {
      key =
          new VerifyingKeyMulti.Es384(decodeEcPublicKey("secp384r1", jwk, P384_COORDINATE_LENGTH));
    } else if (kty.equals("EC") && "P-521".equals(crv) && alg == null) {
      key =
          new VerifyingKeyMulti.Es512(decodeEcPublicKey("secp521r1", jwk, P521_COORDINATE_LENGTH));
    } else {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyException.Kind.INVALID_KEY);
    }

    return new PublicVerifyingKey(jwk.kid, key);
  }

  private static ECPublicKeyParameters decodeEcPublicKey(
      String curveName, PublicVerifyingJwk jwk, int coordinateLength)
      throws ParsePublicVerifyingKeyException {
    byte[] x = decode(jwk.x, coordinateLength);
    byte[] y = decode(jwk.y, coordinateLength);
    byte[] sec1 = new byte[1 + 2 * coordinateLength];
    sec1[0] = 0x04;
    System.arraycopy(x, 0, sec1, 1, coordinateLength);
    System.arraycopy(y, 0, sec1, 1 + coordinateLength, coordinateLength);
    X9ECParameters curve = CustomNamedCurves.getByName(curveName);
    try {
      return new ECPublicKeyParameters(
          curve.getCurve().decodePoint(sec1), new ECDomainParameters(curve));
    } catch (IllegalArgumentException e) {
      throw new ParsePublicVerifyingKeyException(
          ParsePublicVerifyingKeyException.Kind.INVALID_KEY, e);
    }
  }

  private static byte[] decode(String field, int length) throws ParsePublicVerifyingKeyException {
    if (field == null) {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyException.Kind.INVALID_KEY);
    }
    byte[] data;
    try {
      data = CorrectHooks.decodeBase64(field);
    } catch (IllegalArgumentException e) {
      throw new ParsePublicVerifyingKeyException(
          ParsePublicVerifyingKeyException.Kind.INVALID_KEY, e);
    }
    if (data.length != length) {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyException.Kind.INVALID_KEY);
    }
    return data;
  }
}
