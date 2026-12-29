using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Ed25519Math = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Ed448Math = Org.BouncyCastle.Math.EC.Rfc8032.Ed448;

namespace CorrectHooks.V3;

public static partial class CorrectHooks
{
  /// <summary>The signature version produced by this version of the library.</summary>
  public const string SignatureVersion = "v3";

  private const string V1SignatureVersion = "v1";
  private const string V2SignatureVersion = V2.CorrectHooks.SignatureVersion;

  internal const long DefaultSignatureTtlSeconds = 300;
  internal const long DefaultPublicVerifyingKeySetTtlSeconds = 300;
  internal const int PublicVerifyingKeySetFetchTimeoutSeconds = 5;

  internal static readonly HashSet<string> ValidHttpMethods = new HashSet<string>(StringComparer.Ordinal)
  {
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "DELETE",
    "CONNECT",
    "OPTIONS",
    "TRACE",
    "PATCH",
  };
}

/// <summary>
/// Key types that can be generated with <see cref="CorrectHooks.GenerateSecretSigningKey"/>.
///
/// The key type corresponds to the algorithm <see cref="CorrectHooks.Sign"/> uses to create a signature.
/// <see cref="Verifier"/> will automatically verify a signature with the appropriate algorithm.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<Algorithm>))]
public enum Algorithm
{
  Ed25519,
  MlDsa44,
}

internal sealed class SecretSigningJwk
{
  [JsonRequired]
  [JsonPropertyName("kid")]
  public required Guid Kid { get; init; }

  [JsonRequired]
  [JsonPropertyName("kty")]
  public required string Kty { get; init; }

  [JsonPropertyName("crv")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Crv { get; init; }

  [JsonPropertyName("alg")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Alg { get; init; }

  [JsonPropertyName("x")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? X { get; init; }

  [JsonPropertyName("y")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Y { get; init; }

  [JsonPropertyName("d")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? D { get; init; }

  [JsonPropertyName("pub")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Public { get; init; }

  [JsonPropertyName("priv")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Private { get; init; }
}

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
internal sealed class PublicVerifyingJwk
{
  [JsonRequired]
  [JsonPropertyName("kid")]
  public required Guid Kid { get; init; }

  [JsonRequired]
  [JsonPropertyName("kty")]
  public required string Kty { get; init; }

  [JsonPropertyName("crv")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Crv { get; init; }

  [JsonPropertyName("alg")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Alg { get; init; }

  [JsonPropertyName("x")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? X { get; init; }

  [JsonPropertyName("y")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Y { get; init; }

  [JsonPropertyName("pub")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? Public { get; init; }
}

internal sealed class PublicVerifyingJwks
{
  [JsonPropertyName("keys")]
  public required IReadOnlyList<PublicVerifyingJwk> Keys { get; init; }
}

internal abstract class SigningKeyMulti
{
  private SigningKeyMulti()
  {
  }

  internal sealed class Ed25519 : SigningKeyMulti
  {
    public Ed25519PrivateKeyParameters Key { get; }

    public Ed25519(Ed25519PrivateKeyParameters key)
    {
      Key = key;
    }
  }

  internal sealed class MlDsa44 : SigningKeyMulti
  {
    public MLDsaPrivateKeyParameters Key { get; }

    public MlDsa44(MLDsaPrivateKeyParameters key)
    {
      Key = key;
    }
  }
}

/// <summary>
/// A key used to sign requests.
///
/// Must be kept secret and should only be held by the signer.
/// </summary>
[JsonConverter(typeof(SecretSigningKey.Converter))]
public sealed class SecretSigningKey
{
  internal const int Ed25519SecretKeyLength = 32;
  internal const int MlDsaSeedLength = 32;

  public Guid KeyId => Kid;

  internal Guid Kid { get; }
  internal SigningKeyMulti Key { get; }

  internal SecretSigningKey(Guid kid, SigningKeyMulti key)
  {
    Kid = kid;
    Key = key;
  }

  private JsonElement ToJson()
  {
    SecretSigningJwk jwk = Key switch
    {
      SigningKeyMulti.Ed25519 { Key: var key } => new SecretSigningJwk
      {
        Kid = Kid,
        Kty = "OKP",
        Crv = "Ed25519",
        X = CorrectHooks.EncodeBase64(key.GeneratePublicKey().GetEncoded()),
        D = CorrectHooks.EncodeBase64(key.GetEncoded()),
      },
      SigningKeyMulti.MlDsa44 { Key: var key } => new SecretSigningJwk
      {
        Kid = Kid,
        Kty = "AKP",
        Alg = "ML-DSA-44",
        Public = CorrectHooks.EncodeBase64(key.GetPublicKeyEncoded()),
        Private = CorrectHooks.EncodeBase64(key.GetSeed()),
      },
      _ => throw new InvalidOperationException(),
    };

    return JsonSerializer.SerializeToElement(jwk);
  }

  private static SecretSigningKey FromJson(JsonElement json)
  {
    SecretSigningJwk? jwk;
    try
    {
      jwk = JsonSerializer.Deserialize<SecretSigningJwk>(json);
    }
    catch (Exception e)
    {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind.InvalidJson, e);
    }
    if (jwk?.Kty is null)
    {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind.InvalidJson);
    }

    JsonElement publicJwk = JsonSerializer.SerializeToElement(
      new PublicVerifyingJwk
      {
        Kid = jwk.Kid,
        Kty = jwk.Kty,
        Crv = jwk.Crv,
        Alg = jwk.Alg,
        X = jwk.X,
        Y = jwk.Y,
        Public = jwk.Public,
      });
    PublicVerifyingKey claimedVerifyingKey;
    try
    {
      claimedVerifyingKey = PublicVerifyingKey.FromJwk(publicJwk);
    }
    catch (ParsePublicVerifyingKeyException e)
    {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind.InvalidKey, e);
    }

    SigningKeyMulti key;
    switch (jwk.Kty, jwk.Crv, jwk.Alg)
    {
      case ("OKP", "Ed25519", null):
        key = new SigningKeyMulti.Ed25519(
          new Ed25519PrivateKeyParameters(Decode(jwk.D, Ed25519SecretKeyLength), 0));
        break;
      case ("AKP", null, "ML-DSA-44"):
        key = new SigningKeyMulti.MlDsa44(
          MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_44, Decode(jwk.Private, MlDsaSeedLength)));
        break;
      default:
        throw new ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind.InvalidKey);
    }

    var secretSigningKey = new SecretSigningKey(jwk.Kid, key);
    if (!secretSigningKey.ToPublicVerifyingKey().Key.Equals(claimedVerifyingKey.Key))
    {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind.InvalidKey);
    }

    return secretSigningKey;
  }

  internal PublicVerifyingKey ToPublicVerifyingKey()
  {
    VerifyingKeyMulti verifyingKey = Key switch
    {
      SigningKeyMulti.Ed25519 { Key: var key } => new VerifyingKeyMulti.Ed25519(key.GeneratePublicKey()),
      SigningKeyMulti.MlDsa44 { Key: var key } => new VerifyingKeyMulti.MlDsa44(key.GetPublicKey()),
      _ => throw new InvalidOperationException(),
    };
    return new PublicVerifyingKey(Kid, verifyingKey);
  }

  private static byte[] Decode(string? field, int length)
  {
    if (field is null)
    {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind.InvalidKey);
    }
    byte[] data;
    try
    {
      data = CorrectHooks.DecodeBase64(field);
    }
    catch (FormatException e)
    {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind.InvalidKey, e);
    }
    if (data.Length != length)
    {
      throw new ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind.InvalidKey);
    }
    return data;
  }

  internal sealed class Converter : JsonConverter<SecretSigningKey>
  {
    public override void Write(Utf8JsonWriter writer, SecretSigningKey value, JsonSerializerOptions options)
    {
      value.ToJson().WriteTo(writer);
    }

    public override SecretSigningKey Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
      using JsonDocument document = JsonDocument.ParseValue(ref reader);
      try
      {
        return FromJson(document.RootElement);
      }
      catch (ParseSecretSigningKeyException e)
      {
        throw new JsonException(e.Message, e);
      }
    }
  }
}

internal abstract class VerifyingKeyMulti
{
  private VerifyingKeyMulti()
  {
  }

  protected abstract byte[] Encoded();

  public sealed override bool Equals(object? obj)
  {
    return obj is VerifyingKeyMulti other
      && other.GetType() == GetType()
      && other.Encoded().SequenceEqual(Encoded());
  }

  public sealed override int GetHashCode()
  {
    return Arrays.GetHashCode(Encoded());
  }

  internal sealed class Ed25519 : VerifyingKeyMulti
  {
    public Ed25519PublicKeyParameters Key { get; }

    public Ed25519(Ed25519PublicKeyParameters key)
    {
      Key = key;
    }

    protected override byte[] Encoded() => Key.GetEncoded();
  }

  internal sealed class MlDsa44 : VerifyingKeyMulti
  {
    public MLDsaPublicKeyParameters Key { get; }

    public MlDsa44(MLDsaPublicKeyParameters key)
    {
      Key = key;
    }

    protected override byte[] Encoded() => Key.GetEncoded();
  }

  internal sealed class Ed448 : VerifyingKeyMulti
  {
    public Ed448PublicKeyParameters Key { get; }

    public Ed448(Ed448PublicKeyParameters key)
    {
      Key = key;
    }

    protected override byte[] Encoded() => Key.GetEncoded();
  }

  internal sealed class Es384 : VerifyingKeyMulti
  {
    public ECPublicKeyParameters Key { get; }

    public Es384(ECPublicKeyParameters key)
    {
      Key = key;
    }

    protected override byte[] Encoded() => Key.Q.GetEncoded(false);
  }

  internal sealed class Es512 : VerifyingKeyMulti
  {
    public ECPublicKeyParameters Key { get; }

    public Es512(ECPublicKeyParameters key)
    {
      Key = key;
    }

    protected override byte[] Encoded() => Key.Q.GetEncoded(false);
  }
}

/// <summary>A key used to verify requests.</summary>
internal sealed class PublicVerifyingKey
{
  private const int Ed25519PublicKeyLength = 32;
  private const int MlDsa44PublicKeyLength = 1312;
  private const int Ed448PublicKeyLength = 57;
  private const int P384CoordinateLength = 48;
  private const int P521CoordinateLength = 66;

  public Guid Kid { get; }
  public VerifyingKeyMulti Key { get; }

  public PublicVerifyingKey(Guid kid, VerifyingKeyMulti key)
  {
    Kid = kid;
    Key = key;
  }

  public PublicVerifyingJwk ToJwk()
  {
    return Key switch
    {
      VerifyingKeyMulti.Ed25519 { Key: var key } => new PublicVerifyingJwk
      {
        Kid = Kid,
        Kty = "OKP",
        Crv = "Ed25519",
        X = CorrectHooks.EncodeBase64(key.GetEncoded()),
      },
      VerifyingKeyMulti.MlDsa44 { Key: var key } => new PublicVerifyingJwk
      {
        Kid = Kid,
        Kty = "AKP",
        Alg = "ML-DSA-44",
        Public = CorrectHooks.EncodeBase64(key.GetEncoded()),
      },
      VerifyingKeyMulti.Ed448 { Key: var key } => new PublicVerifyingJwk
      {
        Kid = Kid,
        Kty = "OKP",
        Crv = "Ed448",
        X = CorrectHooks.EncodeBase64(key.GetEncoded()),
      },
      VerifyingKeyMulti.Es384 { Key: var key } => new PublicVerifyingJwk
      {
        Kid = Kid,
        Kty = "EC",
        Crv = "P-384",
        X = CorrectHooks.EncodeBase64(key.Q.AffineXCoord.GetEncoded()),
        Y = CorrectHooks.EncodeBase64(key.Q.AffineYCoord.GetEncoded()),
      },
      VerifyingKeyMulti.Es512 { Key: var key } => new PublicVerifyingJwk
      {
        Kid = Kid,
        Kty = "EC",
        Crv = "P-521",
        X = CorrectHooks.EncodeBase64(key.Q.AffineXCoord.GetEncoded()),
        Y = CorrectHooks.EncodeBase64(key.Q.AffineYCoord.GetEncoded()),
      },
      _ => throw new InvalidOperationException(),
    };
  }

  public static PublicVerifyingKey FromJwk(JsonElement json)
  {
    PublicVerifyingJwk? jwk;
    try
    {
      jwk = JsonSerializer.Deserialize<PublicVerifyingJwk>(json);
    }
    catch (JsonException e)
    {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey, e);
    }
    if (jwk is null)
    {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey);
    }

    VerifyingKeyMulti key;
    switch (jwk.Kty, jwk.Crv, jwk.Alg)
    {
      case ("OKP", "Ed25519", null):
        {
          byte[] x = Decode(jwk.X, Ed25519PublicKeyLength);
          if (!Ed25519Math.ValidatePublicKeyPartial(x, 0))
          {
            throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey);
          }
          key = new VerifyingKeyMulti.Ed25519(new Ed25519PublicKeyParameters(x, 0));
          break;
        }
      case ("AKP", null, "ML-DSA-44"):
        key = new VerifyingKeyMulti.MlDsa44(
          MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, Decode(jwk.Public, MlDsa44PublicKeyLength)));
        break;
      case ("OKP", "Ed448", null):
        {
          byte[] x = Decode(jwk.X, Ed448PublicKeyLength);
          if (!Ed448Math.ValidatePublicKeyPartial(x, 0))
          {
            throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey);
          }
          key = new VerifyingKeyMulti.Ed448(new Ed448PublicKeyParameters(x, 0));
          break;
        }
      case ("EC", "P-384", null):
        {
          byte[] x = Decode(jwk.X, P384CoordinateLength);
          byte[] y = Decode(jwk.Y, P384CoordinateLength);
          byte[] sec1 = new byte[] { 0x04 }.Concat(x).Concat(y).ToArray();
          X9ECParameters curve = CustomNamedCurves.GetByName("secp384r1");
          try
          {
            key = new VerifyingKeyMulti.Es384(
              new ECPublicKeyParameters(curve.Curve.DecodePoint(sec1), new ECDomainParameters(curve)));
          }
          catch (ArgumentException e)
          {
            throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey, e);
          }
          break;
        }
      case ("EC", "P-521", null):
        {
          byte[] x = Decode(jwk.X, P521CoordinateLength);
          byte[] y = Decode(jwk.Y, P521CoordinateLength);
          byte[] sec1 = new byte[] { 0x04 }.Concat(x).Concat(y).ToArray();
          X9ECParameters curve = CustomNamedCurves.GetByName("secp521r1");
          try
          {
            key = new VerifyingKeyMulti.Es512(
              new ECPublicKeyParameters(curve.Curve.DecodePoint(sec1), new ECDomainParameters(curve)));
          }
          catch (ArgumentException e)
          {
            throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey, e);
          }
          break;
        }
      default:
        throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey);
    }

    return new PublicVerifyingKey(jwk.Kid, key);
  }

  private static byte[] Decode(string? field, int length)
  {
    if (field is null)
    {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey);
    }
    byte[] data;
    try
    {
      data = CorrectHooks.DecodeBase64(field);
    }
    catch (FormatException e)
    {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey, e);
    }
    if (data.Length != length)
    {
      throw new ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind.InvalidKey);
    }
    return data;
  }
}

/// <summary>A set of public keys used to verify signed requests.</summary>
[JsonConverter(typeof(PublicVerifyingKeySet.Converter))]
public sealed class PublicVerifyingKeySet
{
  internal IReadOnlyList<PublicVerifyingKey> Keys { get; }

  internal PublicVerifyingKeySet(IReadOnlyList<PublicVerifyingKey> keys)
  {
    Keys = keys;
  }

  private JsonElement ToJson()
  {
    var jwks = new PublicVerifyingJwks { Keys = Keys.Select(key => key.ToJwk()).ToList() };
    return JsonSerializer.SerializeToElement(jwks);
  }

  private static PublicVerifyingKeySet FromJson(JsonElement json)
  {
    try
    {
      if (json.ValueKind != JsonValueKind.Object)
      {
        throw new ParsePublicVerifyingKeySetException(ParsePublicVerifyingKeySetErrorKind.InvalidKeySet);
      }
      JsonElement? keys = null;
      int propertyCount = 0;
      foreach (JsonProperty property in json.EnumerateObject())
      {
        propertyCount++;
        if (property.NameEquals("keys"))
        {
          keys = property.Value;
        }
      }
      if (propertyCount != 1 || keys is null || keys.Value.ValueKind != JsonValueKind.Array)
      {
        throw new ParsePublicVerifyingKeySetException(ParsePublicVerifyingKeySetErrorKind.InvalidKeySet);
      }

      // Keys that have fields not in PublicVerifyingJwk or that are otherwise unsupported give
      // an error and are excluded.
      var parsedKeys = new List<PublicVerifyingKey>();
      foreach (JsonElement key in keys.Value.EnumerateArray())
      {
        try
        {
          parsedKeys.Add(PublicVerifyingKey.FromJwk(key));
        }
        catch (ParsePublicVerifyingKeyException)
        {
        }
      }

      // Duplicate key ids in a key set are not allowed
      var keyIds = new HashSet<Guid>();
      foreach (PublicVerifyingKey key in parsedKeys)
      {
        if (!keyIds.Add(key.Kid))
        {
          throw new ParsePublicVerifyingKeySetException(ParsePublicVerifyingKeySetErrorKind.DuplicateKeyId);
        }
      }

      return new PublicVerifyingKeySet(parsedKeys);
    }
    catch (ParsePublicVerifyingKeySetException)
    {
      throw;
    }
    catch (Exception e)
    {
      throw new ParsePublicVerifyingKeySetException(ParsePublicVerifyingKeySetErrorKind.InvalidKeySet, e);
    }
  }

  internal sealed class Converter : JsonConverter<PublicVerifyingKeySet>
  {
    public override void Write(Utf8JsonWriter writer, PublicVerifyingKeySet value, JsonSerializerOptions options)
    {
      value.ToJson().WriteTo(writer);
    }

    public override PublicVerifyingKeySet Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
      using JsonDocument document = JsonDocument.ParseValue(ref reader);
      try
      {
        return FromJson(document.RootElement);
      }
      catch (ParsePublicVerifyingKeySetException e)
      {
        throw new JsonException(e.Message, e);
      }
    }
  }
}

public enum ParsePublicVerifyingKeySetErrorKind
{
  /// <summary>The key set could not be parsed.</summary>
  InvalidKeySet,

  /// <summary>A duplicate key id was found in the key set.</summary>
  DuplicateKeyId,
}

/// <summary>Errors that can be thrown when parsing a <see cref="PublicVerifyingKeySet"/>.</summary>
public sealed class ParsePublicVerifyingKeySetException : Exception
{
  public ParsePublicVerifyingKeySetErrorKind Kind { get; }

  public ParsePublicVerifyingKeySetException(ParsePublicVerifyingKeySetErrorKind kind, Exception? innerException = null)
    : base(kind.ToString(), innerException)
  {
    Kind = kind;
  }
}

internal enum ParsePublicVerifyingKeyErrorKind
{
  InvalidKey,
}

internal sealed class ParsePublicVerifyingKeyException : Exception
{
  public ParsePublicVerifyingKeyErrorKind Kind { get; }

  public ParsePublicVerifyingKeyException(ParsePublicVerifyingKeyErrorKind kind, Exception? innerException = null)
    : base(kind.ToString(), innerException)
  {
    Kind = kind;
  }
}

public enum ParseSecretSigningKeyErrorKind
{
  /// <summary>The json for the key could not be parsed</summary>
  InvalidJson,

  /// <summary>The key contains invalid data</summary>
  InvalidKey,
}

/// <summary>Errors that can be thrown when parsing a <see cref="SecretSigningKey"/>.</summary>
public sealed class ParseSecretSigningKeyException : Exception
{
  public ParseSecretSigningKeyErrorKind Kind { get; }

  public ParseSecretSigningKeyException(ParseSecretSigningKeyErrorKind kind, Exception? innerException = null)
    : base(kind.ToString(), innerException)
  {
    Kind = kind;
  }
}

internal sealed class SignatureMessageComponents
{
  public required Guid WebhookId { get; init; }
  public required Guid KeyId { get; init; }
  public required long SignedAt { get; init; }
  public required Guid TargetId { get; init; }
  public required string Method { get; init; }
  public required byte[] RequestBody { get; init; }
}

internal sealed class SignatureHeaderComponents
{
  public required Guid WebhookId { get; init; }
  public required Guid KeyId { get; init; }
  public required long SignedAt { get; init; }
  public required byte[] Signature { get; init; }
}

/// <summary>The possible kinds of a <see cref="CreatePublicVerifyingKeySetException"/>.</summary>
public enum CreatePublicVerifyingKeySetErrorKind
{
  /// <summary>More than one key with the same id was found.</summary>
  DuplicateKeyId,
}

/// <summary>Errors that can be thrown from <see cref="CorrectHooks.CreatePublicVerifyingKeySet"/>.</summary>
public sealed class CreatePublicVerifyingKeySetException : Exception
{
  public CreatePublicVerifyingKeySetErrorKind Kind { get; }

  public CreatePublicVerifyingKeySetException(CreatePublicVerifyingKeySetErrorKind kind, Exception? innerException = null)
    : base(kind.ToString(), innerException)
  {
    Kind = kind;
  }
}

/// <summary>The arguments to the <see cref="CorrectHooks.Sign"/> function.</summary>
public sealed class SignArgs
{
  /// <summary>
  /// An id for the webhook.
  ///
  /// This id should be unique for the event triggering the webhook, and should
  /// be reused for any delivery retries.
  /// </summary>
  public required Guid WebhookId { get; init; }

  /// <summary>
  /// The target id for the webhook.
  ///
  /// This is a unique id assigned to a target endpoint when a user registers it for webhook delivery. If the same endpoint is
  /// registered more than once, a new unique id should be assigned every time. This is similar to how an auth system using hmac signatures
  /// assigns a unique secret key to every target endpoint, except that the target id is not secret. This id must be controlled by
  /// the webhook producer and not taken as an input from the webhook consumer.
  /// </summary>
  public required Guid TargetId { get; init; }

  /// <summary>The HTTP method the webhook will be sent with.</summary>
  public required string Method { get; init; }

  /// <summary>The exact body of the webhook request as bytes.</summary>
  public required byte[] RequestBody { get; init; }

  /// <summary>The <see cref="SecretSigningKey"/> the signature will be signed with.</summary>
  public required SecretSigningKey SecretSigningKey { get; init; }
}

/// <summary>The possible kinds of a <see cref="SignException"/>.</summary>
public enum SignErrorKind
{
  /// <summary>The arguments provided for signing are not valid.</summary>
  InvalidArgs,
}

/// <summary>Errors thrown by the <see cref="CorrectHooks.Sign"/> function.</summary>
public sealed class SignException : Exception
{
  public SignErrorKind Kind { get; }

  public SignException(SignErrorKind kind, Exception? innerException = null)
    : base(kind.ToString(), innerException)
  {
    Kind = kind;
  }
}

public enum JoinSignaturesErrorKind
{
  InvalidSignature,
  DuplicateSignature,
}

public sealed class JoinSignaturesException : Exception
{
  public JoinSignaturesErrorKind Kind { get; }

  public JoinSignaturesException(JoinSignaturesErrorKind kind, Exception? innerException = null)
    : base(kind.ToString(), innerException)
  {
    Kind = kind;
  }
}

/// <summary>The arguments to <see cref="Verifier.VerifyAsync"/> and <see cref="Verifier.VerifyWithTimeAsync"/>.</summary>
public sealed class VerifyArgs
{
  /// <summary>The target id assigned to a webhook target by the webhook producer.</summary>
  public required Guid TargetId { get; init; }

  /// <summary>The HTTP method the request was sent with. Can be extracted from the request.</summary>
  public required string Method { get; init; }

  /// <summary>The value from the request's <c>correct-hooks-signature</c> header.</summary>
  public required string CorrectHooksSignature { get; init; }

  /// <summary>The raw unparsed request body as bytes.</summary>
  public required byte[] RequestBody { get; init; }
}

/// <summary>Validated request data.</summary>
public sealed class VerifiedSignatureData
{
  /// <summary>
  /// The validated <c>WebhookId</c> for the request. These ids can be put in a shared cache
  /// by the webhook consumer and checked against for the highest level of replay protection.
  /// </summary>
  public required Guid WebhookId { get; init; }
}

/// <summary>The possible kinds of a <see cref="VerifyException"/>.</summary>
public enum VerifyErrorKind
{
  /// <summary>
  /// The key needed to verify the request was not found in the verifying key set provided by the
  /// webhook provider.
  ///
  /// If you receive this error consistently, the webhook provider may need to update their
  /// published public verifying key set. In some specific cases, this error can also be returned
  /// due to an invalid signature.
  /// </summary>
  PublicVerifyingKeyNotFound,

  /// <summary>
  /// The webhook provider's public verifying key set could not be retrieved.
  ///
  /// If you get this error, likely either the <c>PublicVerifyingKeySetUrl</c> the <see cref="Verifier"/> was created with is incorrect,
  /// or the webhook producer's endpoint is unavailable.
  /// </summary>
  PublicVerifyingKeyRetrievalFailed,

  /// <summary>The request's signature is invalid.</summary>
  InvalidSignature,

  /// <summary>
  /// The public verifying key set retrieved from <c>PublicVerifyingKeySetUrl</c> could not be parsed and likely
  /// needs to be updated by the webhook producer.
  /// </summary>
  InvalidPublicVerifyingKey,
}

/// <summary>
/// Errors thrown by <see cref="Verifier.VerifyAsync"/>. Receiving any error from <see cref="Verifier.VerifyAsync"/> indicates that the
/// request is invalid and should be rejected with a 4xx error code.
/// </summary>
public sealed class VerifyException : Exception
{
  public VerifyErrorKind Kind { get; }

  public VerifyException(VerifyErrorKind kind, Exception? innerException = null)
    : base(kind.ToString(), innerException)
  {
    Kind = kind;
  }
}

public static partial class CorrectHooks
{
  /// <summary>Generate a new <see cref="SecretSigningKey"/>.</summary>
  /// <param name="algorithm">The type of signing key to generate. Defaults to Ed25519 if <c>algorithm</c> is <c>null</c>.</param>
  public static SecretSigningKey GenerateSecretSigningKey(Algorithm? algorithm = null)
  {
    Guid kid = Guid.NewGuid();
    var rng = new SecureRandom();
    SigningKeyMulti key = (algorithm ?? Algorithm.Ed25519) switch
    {
      Algorithm.Ed25519 => new SigningKeyMulti.Ed25519(new Ed25519PrivateKeyParameters(rng)),
      Algorithm.MlDsa44 => new SigningKeyMulti.MlDsa44(
        MLDsaPrivateKeyParameters.FromSeed(
          MLDsaParameters.ml_dsa_44,
          SecureRandom.GetNextBytes(rng, SecretSigningKey.MlDsaSeedLength))),
      _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
    };

    return new SecretSigningKey(kid, key);
  }

  /// <summary>
  /// Creates a <see cref="PublicVerifyingKeySet"/> from a list of <see cref="SecretSigningKey"/>.
  ///
  /// The returned <see cref="PublicVerifyingKeySet"/> can be used to verify requests signed
  /// by any of the <c>secretSigningKeys</c>.
  /// </summary>
  /// <exception cref="CreatePublicVerifyingKeySetException">If more than one key has the same id.</exception>
  public static PublicVerifyingKeySet CreatePublicVerifyingKeySet(IEnumerable<SecretSigningKey> secretSigningKeys)
  {
    var keyIds = new HashSet<Guid>();
    var keys = new List<PublicVerifyingKey>();
    foreach (SecretSigningKey secretSigningKey in secretSigningKeys)
    {
      if (!keyIds.Add(secretSigningKey.Kid))
      {
        throw new CreatePublicVerifyingKeySetException(CreatePublicVerifyingKeySetErrorKind.DuplicateKeyId);
      }
      keys.Add(secretSigningKey.ToPublicVerifyingKey());
    }
    return new PublicVerifyingKeySet(keys);
  }

  private static byte[] SignMessage(SecretSigningKey secretSigningKey, byte[] signatureMessage)
  {
    ISigner signer;
    switch (secretSigningKey.Key)
    {
      case SigningKeyMulti.Ed25519 { Key: var key }:
        signer = new Ed25519Signer();
        signer.Init(true, key);
        break;
      case SigningKeyMulti.MlDsa44 { Key: var key }:
        signer = new MLDsaSigner(MLDsaParameters.ml_dsa_44, deterministic: true);
        signer.Init(true, key);
        break;
      default:
        throw new InvalidOperationException();
    }
    signer.BlockUpdate(signatureMessage, 0, signatureMessage.Length);
    return signer.GenerateSignature();
  }

  /// <summary>
  /// Returns the signature for a webhook request.
  ///
  /// You must set the request header <c>correct-hooks-signature</c> to the returned value.
  /// Webhook consumers will pass the header value to the verify function. Future versions of Correct Hooks with
  /// convenience functions that verify specific framework's request objects will expect the exact header name
  /// <c>correct-hooks-signature</c> to be set.
  ///
  /// <c>Sign</c> should be called every time a webhook delivery is attempted. The signed headers should not be reused
  /// between delivery retries.
  /// </summary>
  /// <exception cref="SignException">If the arguments are invalid.</exception>
  public static string Sign(SignArgs args)
  {
    Guid webhookId = args.WebhookId;
    Guid targetId = args.TargetId;
    string method = args.Method;
    byte[] requestBody = args.RequestBody;
    SecretSigningKey secretSigningKey = args.SecretSigningKey;

    if (GuidVersion(webhookId) != 4)
    {
      throw new SignException(SignErrorKind.InvalidArgs);
    }

    if (GuidVersion(targetId) != 4)
    {
      throw new SignException(SignErrorKind.InvalidArgs);
    }

    if (!IsValidHttpMethod(method))
    {
      throw new SignException(SignErrorKind.InvalidArgs);
    }

    Guid keyId = secretSigningKey.Kid;
    long signedAt = SecondsSinceUnixEpoch();

    byte[] signatureMessage = ConstructSignatureMessage(
      new SignatureMessageComponents
      {
        WebhookId = webhookId,
        KeyId = keyId,
        SignedAt = signedAt,
        TargetId = targetId,
        Method = method,
        RequestBody = requestBody,
      });

    byte[] signature = SignMessage(secretSigningKey, signatureMessage);

    return EncodeSignatureHeader(new SignatureHeaderComponents
    {
      WebhookId = webhookId,
      KeyId = keyId,
      SignedAt = signedAt,
      Signature = signature,
    });
  }

  public static string JoinSignatures(IEnumerable<string> signatures)
  {
    string joinedSignatures = string.Join(" ", signatures);
    Dictionary<string, List<string>> splitSignatures = SplitVersionedHeader(joinedSignatures);
    int parsedCount = splitSignatures.Values.Sum(values => values.Count);
    if (parsedCount != joinedSignatures.Split(' ').Length)
    {
      throw new JoinSignaturesException(JoinSignaturesErrorKind.InvalidSignature);
    }
    return joinedSignatures;
  }
}

/// <summary>Arguments for creating a <see cref="Verifier"/>.</summary>
public sealed class VerifierConfig
{
  /// <summary>
  /// The url serving the webhook provider's verifying key set.
  ///
  /// The webhook provider should give you this url.
  /// </summary>
  public required Uri PublicVerifyingKeySetUrl { get; init; }

  /// <summary>
  /// How long a signature is considered valid. Defaults to 300 seconds (5 minutes).
  ///
  /// In most cases, the default parameter should be used.
  /// This parameter should not be set to a value larger than 300 (may be enforced in the future).
  /// </summary>
  public long? SignatureTtlSeconds { get; init; }

  /// <summary>
  /// How long a retrieved <c>PublicVerifyingKeySet</c> can be used before it is considered stale. Defaults to 300 seconds (5 minutes).
  ///
  /// In most cases, the default parameter should be used.
  /// This parameter should not be set to a value larger than 300 (may be enforced in the future).
  /// </summary>
  public long? PublicVerifyingKeySetTtlSeconds { get; init; }
}

/// <summary>
/// Verifier for signed webhook requests.
///
/// The <see cref="Verifier"/> handles retrieving and refreshing the webhook producer's verifying key set for you.
///
/// Ideally you should create one <see cref="Verifier"/> when your backend instance starts and reuse it for all requests sent to that backend instance.
/// </summary>
public sealed class Verifier
{
  private sealed class PublicVerifyingKeySetData
  {
    public PublicVerifyingKeySet KeySet { get; }
    public long RefreshedAt { get; }
    public Guid RefreshId { get; }
    public VerifyException? RefreshError { get; }

    public PublicVerifyingKeySetData(PublicVerifyingKeySet keySet, long refreshedAt, Guid refreshId, VerifyException? refreshError)
    {
      KeySet = keySet;
      RefreshedAt = refreshedAt;
      RefreshId = refreshId;
      RefreshError = refreshError;
    }
  }

  private readonly Uri _publicVerifyingKeySetUrl;
  private readonly long _signatureTtlSeconds;
  private readonly long _publicVerifyingKeySetTtlSeconds;
  private readonly SemaphoreSlim _publicVerifyingKeySetRefreshLock = new SemaphoreSlim(1, 1);
  private readonly HttpClient _httpClient = new HttpClient
  {
    Timeout = TimeSpan.FromSeconds(CorrectHooks.PublicVerifyingKeySetFetchTimeoutSeconds),
  };
  private volatile PublicVerifyingKeySetData _publicVerifyingKeySet;

  /// <summary>Create a new <see cref="Verifier"/>.</summary>
  public Verifier(VerifierConfig config)
  {
    _publicVerifyingKeySetUrl = config.PublicVerifyingKeySetUrl;
    _signatureTtlSeconds = config.SignatureTtlSeconds ?? CorrectHooks.DefaultSignatureTtlSeconds;
    _publicVerifyingKeySetTtlSeconds = config.PublicVerifyingKeySetTtlSeconds ?? CorrectHooks.DefaultPublicVerifyingKeySetTtlSeconds;
    _publicVerifyingKeySet = new PublicVerifyingKeySetData(
      new PublicVerifyingKeySet(Array.Empty<PublicVerifyingKey>()),
      0,
      Guid.NewGuid(),
      null);
  }

  /// <summary>
  /// Verifies a request and returns validated information from the Correct Hooks request headers.
  ///
  /// This function confirms that the provided request signature is valid, that the signature has not expired, and that the request was sent to the intended endpoint.
  /// </summary>
  /// <exception cref="VerifyException">Any thrown error indicates that the signature could not be verified and the request should be immediately rejected with a 4xx error.</exception>
  public async Task<VerifiedSignatureData> VerifyAsync(VerifyArgs args)
  {
    long now = CorrectHooks.SecondsSinceUnixEpoch();
    return await VerifyWithTimeAsync(args, now).ConfigureAwait(false);
  }

  /// <summary>
  /// The same as <see cref="VerifyAsync"/> but with the current time provided by the caller, which
  /// can be useful for testing.
  /// </summary>
  /// <param name="args">The request data to verify.</param>
  /// <param name="now">The current time in seconds since Unix epoch.</param>
  public async Task<VerifiedSignatureData> VerifyWithTimeAsync(VerifyArgs args, long now)
  {
    PublicVerifyingKeySetData publicVerifyingKeySet = _publicVerifyingKeySet;
    if (now > publicVerifyingKeySet.RefreshedAt + _publicVerifyingKeySetTtlSeconds)
    {
      try
      {
        await RefreshJwksAsync(publicVerifyingKeySet.RefreshId).ConfigureAwait(false);
      }
      catch (Exception)
      {
      }
    }

    publicVerifyingKeySet = _publicVerifyingKeySet;
    try
    {
      return CorrectHooks.VerifyWithTime(args, _signatureTtlSeconds, publicVerifyingKeySet.KeySet, now);
    }
    catch (VerifyException e) when (e.Kind == VerifyErrorKind.PublicVerifyingKeyNotFound)
    {
    }

    try
    {
      await RefreshJwksAsync(publicVerifyingKeySet.RefreshId).ConfigureAwait(false);
    }
    catch (Exception e)
    {
      throw new VerifyException(VerifyErrorKind.PublicVerifyingKeyRetrievalFailed, e);
    }

    return CorrectHooks.VerifyWithTime(args, _signatureTtlSeconds, _publicVerifyingKeySet.KeySet, now);
  }

  private async Task RefreshJwksAsync(Guid oldRefreshId)
  {
    await _publicVerifyingKeySetRefreshLock.WaitAsync().ConfigureAwait(false);
    try
    {
      PublicVerifyingKeySetData current = _publicVerifyingKeySet;
      if (current.RefreshId != oldRefreshId)
      {
        if (current.RefreshError is not null)
        {
          throw current.RefreshError;
        }
        return;
      }

      PublicVerifyingKeySet keySet;
      try
      {
        keySet = await FetchJwksAsync().ConfigureAwait(false);
      }
      catch (VerifyException error)
      {
        _publicVerifyingKeySet = new PublicVerifyingKeySetData(current.KeySet, current.RefreshedAt, Guid.NewGuid(), error);
        throw;
      }

      _publicVerifyingKeySet = new PublicVerifyingKeySetData(keySet, CorrectHooks.SecondsSinceUnixEpoch(), Guid.NewGuid(), null);
    }
    finally
    {
      _publicVerifyingKeySetRefreshLock.Release();
    }
  }

  private async Task<PublicVerifyingKeySet> FetchJwksAsync()
  {
    string keySetJson;
    try
    {
      using HttpResponseMessage response = await _httpClient.GetAsync(_publicVerifyingKeySetUrl).ConfigureAwait(false);
      if (response.StatusCode != System.Net.HttpStatusCode.OK)
      {
        throw new VerifyException(VerifyErrorKind.PublicVerifyingKeyRetrievalFailed);
      }
      keySetJson = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
    }
    catch (Exception e) when (e is not VerifyException)
    {
      throw new VerifyException(VerifyErrorKind.PublicVerifyingKeyRetrievalFailed, e);
    }

    try
    {
      return JsonSerializer.Deserialize<PublicVerifyingKeySet>(keySetJson)
        ?? throw new VerifyException(VerifyErrorKind.InvalidPublicVerifyingKey);
    }
    catch (JsonException e)
    {
      throw new VerifyException(VerifyErrorKind.InvalidPublicVerifyingKey, e);
    }
  }
}

public static partial class CorrectHooks
{
  /// <summary>
  /// This function is only public for internal testing purposes and will be made private in a future version of this library.
  /// </summary>
  public static VerifiedSignatureData VerifyWithTime(
    VerifyArgs args,
    long signatureTtlSeconds,
    PublicVerifyingKeySet publicVerifyingKeySet,
    long now)
  {
    List<string>? signatures;
    try
    {
      SplitVersionedHeader(args.CorrectHooksSignature).TryGetValue(SignatureVersion, out signatures);
    }
    catch (Exception e)
    {
      throw new VerifyException(VerifyErrorKind.InvalidSignature, e);
    }
    if (signatures is null)
    {
      throw new VerifyException(VerifyErrorKind.InvalidSignature);
    }

    VerifiedSignatureData? verifiedData = null;
    foreach (string encodedComponents in signatures)
    {
      VerifiedSignatureData current = VerifySignature(args, encodedComponents, signatureTtlSeconds, publicVerifyingKeySet, now);
      if (verifiedData is not null && verifiedData.WebhookId != current.WebhookId)
      {
        throw new VerifyException(VerifyErrorKind.InvalidSignature);
      }
      verifiedData = current;
    }
    return verifiedData ?? throw new VerifyException(VerifyErrorKind.InvalidSignature);
  }

  private static VerifiedSignatureData VerifySignature(
    VerifyArgs args,
    string encodedComponents,
    long signatureTtlSeconds,
    PublicVerifyingKeySet publicVerifyingKeySet,
    long now)
  {
    Guid targetId = args.TargetId;
    string method = args.Method;
    byte[] requestBody = args.RequestBody;

    SignatureHeaderComponents signatureComponents;
    try
    {
      signatureComponents = DecodeSignatureHeader(encodedComponents);
    }
    catch (Exception e)
    {
      throw new VerifyException(VerifyErrorKind.InvalidSignature, e);
    }

    long signatureExpiry;
    long maxValidSignedAt;
    try
    {
      signatureExpiry = checked(signatureComponents.SignedAt + signatureTtlSeconds);
      maxValidSignedAt = checked(now + signatureTtlSeconds);
    }
    catch (OverflowException e)
    {
      throw new VerifyException(VerifyErrorKind.InvalidSignature, e);
    }
    if (now > signatureExpiry || signatureComponents.SignedAt > maxValidSignedAt)
    {
      throw new VerifyException(VerifyErrorKind.InvalidSignature);
    }

    PublicVerifyingKey? verifyingKey = publicVerifyingKeySet.Keys.FirstOrDefault(key => key.Kid == signatureComponents.KeyId);
    if (verifyingKey is null)
    {
      throw new VerifyException(VerifyErrorKind.PublicVerifyingKeyNotFound);
    }

    byte[] signatureMessage = ConstructSignatureMessage(
      new SignatureMessageComponents
      {
        WebhookId = signatureComponents.WebhookId,
        KeyId = signatureComponents.KeyId,
        SignedAt = signatureComponents.SignedAt,
        TargetId = targetId,
        Method = method,
        RequestBody = requestBody,
      });

    bool signatureIsValid = VerifyMessage(verifyingKey, signatureMessage, signatureComponents.Signature);
    if (!signatureIsValid)
    {
      throw new VerifyException(VerifyErrorKind.InvalidSignature);
    }

    return new VerifiedSignatureData { WebhookId = signatureComponents.WebhookId };
  }

  private static bool VerifyMessage(PublicVerifyingKey publicVerifyingKey, byte[] signatureMessage, byte[] signature)
  {
    ISigner verifier;
    switch (publicVerifyingKey.Key)
    {
      case VerifyingKeyMulti.Ed25519 { Key: var key }:
        verifier = new Ed25519Signer();
        verifier.Init(false, key);
        break;
      case VerifyingKeyMulti.MlDsa44 { Key: var key }:
        verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_44, deterministic: true);
        verifier.Init(false, key);
        break;
      case VerifyingKeyMulti.Ed448 { Key: var key }:
        verifier = new Ed448Signer(Array.Empty<byte>());
        verifier.Init(false, key);
        break;
      case VerifyingKeyMulti.Es384 { Key: var key }:
        verifier = new DsaDigestSigner(new ECDsaSigner(), new Sha384Digest(), PlainDsaEncoding.Instance);
        verifier.Init(false, key);
        break;
      case VerifyingKeyMulti.Es512 { Key: var key }:
        verifier = new DsaDigestSigner(new ECDsaSigner(), new Sha512Digest(), PlainDsaEncoding.Instance);
        verifier.Init(false, key);
        break;
      default:
        throw new InvalidOperationException();
    }
    verifier.BlockUpdate(signatureMessage, 0, signatureMessage.Length);
    return verifier.VerifySignature(signature);
  }

  private static byte[] ConstructSignatureMessage(SignatureMessageComponents components)
  {
    string webhookIdBase64 = EncodeBase64FromString(GuidToString(components.WebhookId));
    string keyIdBase64 = EncodeBase64FromString(GuidToString(components.KeyId));
    string signedAtBase64 = EncodeBase64FromString(components.SignedAt.ToString(CultureInfo.InvariantCulture));
    string targetIdBase64 = EncodeBase64FromString(GuidToString(components.TargetId));
    string methodBase64 = EncodeBase64FromString(components.Method);
    byte[] prefix = Encoding.UTF8.GetBytes(
      $"{webhookIdBase64}.{keyIdBase64}.{signedAtBase64}.{targetIdBase64}.{methodBase64}.");
    byte[] signatureMessage = new byte[prefix.Length + components.RequestBody.Length];
    Buffer.BlockCopy(prefix, 0, signatureMessage, 0, prefix.Length);
    Buffer.BlockCopy(components.RequestBody, 0, signatureMessage, prefix.Length, components.RequestBody.Length);
    return signatureMessage;
  }

  private static Dictionary<string, List<string>> SplitVersionedHeader(string header)
  {
    var splitSignatures = new Dictionary<string, List<string>>(StringComparer.Ordinal);
    foreach (string versionedSignature in header.Split(' '))
    {
      int separatorIndex = versionedSignature.IndexOf(',');
      if (separatorIndex == -1)
      {
        continue;
      }
      string version = versionedSignature.Substring(0, separatorIndex);
      string signature = versionedSignature.Substring(separatorIndex + 1);
      bool versionExists = splitSignatures.TryGetValue(version, out List<string>? existing);
      if (version == V1SignatureVersion || version == V2SignatureVersion)
      {
        if (versionExists)
        {
          throw new JoinSignaturesException(JoinSignaturesErrorKind.DuplicateSignature);
        }
        splitSignatures[version] = new List<string> { signature };
      }
      else if (version == SignatureVersion)
      {
        if (existing is null)
        {
          splitSignatures[version] = new List<string> { signature };
        }
        else
        {
          existing.Add(signature);
        }
      }
    }
    return splitSignatures;
  }

  private static string EncodeSignatureHeader(SignatureHeaderComponents components)
  {
    string webhookIdBase64 = EncodeBase64FromString(GuidToString(components.WebhookId));
    string keyIdBase64 = EncodeBase64FromString(GuidToString(components.KeyId));
    string signedAtBase64 = EncodeBase64FromString(components.SignedAt.ToString(CultureInfo.InvariantCulture));
    string signatureBase64 = EncodeBase64(components.Signature);
    return $"{SignatureVersion},{webhookIdBase64}.{keyIdBase64}.{signedAtBase64}.{signatureBase64}";
  }

  private static SignatureHeaderComponents DecodeSignatureHeader(string encodedSignatureComponents)
  {
    string[] components = encodedSignatureComponents.Split('.');
    if (components.Length != 4)
    {
      throw new FormatException("Invalid component count");
    }
    Guid webhookId = ParseGuid(DecodeBase64ToString(components[0]));
    Guid keyId = ParseGuid(DecodeBase64ToString(components[1]));
    long signedAt = long.Parse(DecodeBase64ToString(components[2]), NumberStyles.None, CultureInfo.InvariantCulture);
    byte[] signature = DecodeBase64(components[3]);
    return new SignatureHeaderComponents
    {
      WebhookId = webhookId,
      KeyId = keyId,
      SignedAt = signedAt,
      Signature = signature,
    };
  }

  private static bool IsValidHttpMethod(string method)
  {
    return ValidHttpMethods.Contains(method);
  }

  private static string GuidToString(Guid value)
  {
    return value.ToString("D", CultureInfo.InvariantCulture);
  }

  private static Guid ParseGuid(string value)
  {
    if (!Guid.TryParseExact(value, "D", out Guid result))
    {
      throw new FormatException("invalid uuid");
    }
    return result;
  }

  private static int GuidVersion(Guid value)
  {
    return GuidToString(value)[14] - '0';
  }

  internal static string EncodeBase64(byte[] data)
  {
    return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
  }

  /// <summary>
  /// This function is only public for internal testing purposes and will be made private in a future version of this library.
  /// </summary>
  /// <exception cref="FormatException">If the input is not canonical unpadded base64url.</exception>
  public static byte[] DecodeBase64(string base64Str)
  {
    string padded = base64Str.Replace('-', '+').Replace('_', '/');
    padded += new string('=', (4 - (padded.Length % 4)) % 4);
    byte[] data = Convert.FromBase64String(padded);
    return data;
  }

  private static string EncodeBase64FromString(string data)
  {
    return EncodeBase64(Encoding.UTF8.GetBytes(data));
  }

  private static string DecodeBase64ToString(string base64Str)
  {
    return new UTF8Encoding(false, true).GetString(DecodeBase64(base64Str));
  }

  public static long SecondsSinceUnixEpoch()
  {
    return DateTimeOffset.UtcNow.ToUnixTimeSeconds();
  }
}
