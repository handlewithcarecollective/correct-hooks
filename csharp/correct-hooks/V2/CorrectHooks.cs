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
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Ed25519Math = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;

namespace CorrectHooks.V2;

// Todo: Make properites not public where possible, opt into serialization
// Todo: Make json serialization fields and required and not null.
// Todp: Remove hash and equality implementations where not used by the test server.
// Todo: Maybe remove has and equality implementations in java too.
// Todo: Remove character checks in base64 decode. maybe remove byte length check
// Todo: Rename the main holding class from Hooks to CorrectHooks. Move constants into that class
// Todo: Add net6.0 as a target framework?

public static class Constants
{
    /// <summary>The signature version produced by this version of the library.</summary>
    public const string SignatureVersion = "v2";

    internal const long DefaultSignatureTtlSeconds = 300;
    internal const long DefaultPublicVerifyingKeySetTtlSeconds = 300;

    internal const int SecretKeyLength = 32;
    internal const int PublicKeyLength = 32;
    internal const int SignatureLength = 64;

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
/// A key used to sign requests.
///
/// Must be kept secret and should only be held by the signer.
/// </summary>
public sealed class SecretSigningKey : IEquatable<SecretSigningKey>
{
    [JsonPropertyName("kid")]
    public Guid Kid { get; }

    [JsonPropertyName("kty")]
    public string Kty { get; }

    [JsonPropertyName("crv")]
    public string Crv { get; }

    [JsonPropertyName("x")]
    public string X { get; }

    [JsonPropertyName("d")]
    public string D { get; }

    [JsonConstructor]
    public SecretSigningKey(Guid kid, string kty, string crv, string x, string d)
    {
        Kid = kid;
        Kty = kty;
        Crv = crv;
        X = x;
        D = d;
    }

    public bool Equals(SecretSigningKey? other)
    {
        return other is not null
            && Kid == other.Kid
            && Kty == other.Kty
            && Crv == other.Crv
            && X == other.X
            && D == other.D;
    }

    public override bool Equals(object? obj) => Equals(obj as SecretSigningKey);

    public override int GetHashCode()
    {
        unchecked
        {
            int hash = Kid.GetHashCode();
            hash = (hash * 31) + (Kty?.GetHashCode() ?? 0);
            hash = (hash * 31) + (Crv?.GetHashCode() ?? 0);
            hash = (hash * 31) + (X?.GetHashCode() ?? 0);
            hash = (hash * 31) + (D?.GetHashCode() ?? 0);
            return hash;
        }
    }
}

public sealed class PublicJwk
{
    [JsonPropertyName("kid")]
    public Guid Kid { get; }

    [JsonPropertyName("kty")]
    public string Kty { get; }

    [JsonPropertyName("crv")]
    public string Crv { get; }

    [JsonPropertyName("x")]
    public string X { get; }

    [JsonConstructor]
    public PublicJwk(Guid kid, string kty, string crv, string x)
    {
        Kid = kid;
        Kty = kty;
        Crv = crv;
        X = x;
    }
}

/// <summary>A set of public keys used to verify signed requests.</summary>
public sealed class PublicVerifyingKeySet
{
    [JsonPropertyName("keys")]
    public IReadOnlyList<PublicJwk> Keys { get; }

    [JsonConstructor]
    public PublicVerifyingKeySet(IReadOnlyList<PublicJwk> keys)
    {
        Keys = keys;
    }
}

internal sealed class SignatureMessageComponents
{
    public Guid WebhookId { get; }
    public Guid KeyId { get; }
    public long SignedAt { get; }
    public Guid TargetId { get; }
    public string Method { get; }
    public byte[] RequestBody { get; }

    public SignatureMessageComponents(Guid webhookId, Guid keyId, long signedAt, Guid targetId, string method, byte[] requestBody)
    {
        WebhookId = webhookId;
        KeyId = keyId;
        SignedAt = signedAt;
        TargetId = targetId;
        Method = method;
        RequestBody = requestBody;
    }
}

internal sealed class SignatureHeaderComponents
{
    public Guid WebhookId { get; }
    public Guid KeyId { get; }
    public long SignedAt { get; }
    public byte[] Signature { get; }

    public SignatureHeaderComponents(Guid webhookId, Guid keyId, long signedAt, byte[] signature)
    {
        WebhookId = webhookId;
        KeyId = keyId;
        SignedAt = signedAt;
        Signature = signature;
    }
}

/// <summary>The possible kinds of a <see cref="CreatePublicVerifyingKeySetException"/>.</summary>
public enum CreatePublicVerifyingKeySetErrorKind
{
    InvalidKeyFound,
}

/// <summary>Errors that can be thrown from <see cref="Hooks.CreatePublicVerifyingKeySet"/>.</summary>
public sealed class CreatePublicVerifyingKeySetException : Exception
{
    public CreatePublicVerifyingKeySetErrorKind Kind { get; }

    public CreatePublicVerifyingKeySetException(CreatePublicVerifyingKeySetErrorKind kind, Exception? innerException = null)
        : base(kind.ToString(), innerException)
    {
        Kind = kind;
    }
}

/// <summary>The arguments to the <see cref="Hooks.Sign"/> function.</summary>
public sealed class SignArgs
{
    /// <summary>
    /// An id for the webhook.
    ///
    /// This id should be unique for the event triggering the webhook, and should
    /// be reused for any delivery retries.
    /// </summary>
    public Guid WebhookId { get; }

    /// <summary>
    /// The target id for the webhook.
    ///
    /// This is a unique id assigned to a target endpoint when a user registers it for webhook delivery. If the same endpoint is
    /// registered more than once, a new unique id should be assigned every time. This is similar to how an auth system using hmac signatures
    /// assigns a unique secret key to every target endpoint, except that the target id is not secret. This id must be controlled by
    /// the webhook producer and not taken as an input from the webhook consumer.
    /// </summary>
    public Guid TargetId { get; }

    /// <summary>The HTTP method the webhook will be sent with.</summary>
    public string Method { get; }

    /// <summary>The exact body of the webhook request as bytes.</summary>
    public byte[] RequestBody { get; }

    /// <summary>The <see cref="SecretSigningKey"/> the signature will be signed with.</summary>
    public SecretSigningKey SecretSigningKey { get; }

    public SignArgs(Guid webhookId, Guid targetId, string method, byte[] requestBody, SecretSigningKey secretSigningKey)
    {
        WebhookId = webhookId;
        TargetId = targetId;
        Method = method;
        RequestBody = requestBody;
        SecretSigningKey = secretSigningKey;
    }
}

/// <summary>The possible kinds of a <see cref="SignException"/>.</summary>
public enum SignErrorKind
{
    InvalidArgs,
    InvalidSigningKey,
}

/// <summary>Errors thrown by the <see cref="Hooks.Sign"/> function.</summary>
public sealed class SignException : Exception
{
    public SignErrorKind Kind { get; }

    public SignException(SignErrorKind kind, Exception? innerException = null)
        : base(kind.ToString(), innerException)
    {
        Kind = kind;
    }
}

/// <summary>The arguments to <see cref="Verifier.VerifyAsync"/> and <see cref="Verifier.VerifyWithTimeAsync"/>.</summary>
public sealed class VerifyArgs
{
    /// <summary>The target id assigned to a webhook target by the webhook producer.</summary>
    public Guid TargetId { get; }

    /// <summary>The HTTP method the request was sent with. Can be extracted from the request.</summary>
    public string Method { get; }

    /// <summary>The value from the request's <c>correct-hooks-signature</c> header.</summary>
    public string CorrectHooksSignature { get; }

    /// <summary>The raw unparsed request body as bytes.</summary>
    public byte[] RequestBody { get; }

    public VerifyArgs(Guid targetId, string method, string correctHooksSignature, byte[] requestBody)
    {
        TargetId = targetId;
        Method = method;
        CorrectHooksSignature = correctHooksSignature;
        RequestBody = requestBody;
    }
}

/// <summary>Validated request data.</summary>
public sealed class VerifiedData
{
    /// <summary>
    /// The validated <c>WebhookId</c> for the request. These id's can be put in a shared cache
    /// by the webhook consumer and checked against for the highest level of replay protection.
    /// </summary>
    public Guid WebhookId { get; }

    public VerifiedData(Guid webhookId)
    {
        WebhookId = webhookId;
    }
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

public static partial class Hooks
{
    /// <summary>Generate a new <see cref="SecretSigningKey"/>.</summary>
    public static SecretSigningKey GenerateSecretSigningKey()
    {
        Guid keyId = Guid.NewGuid();
        var signingKey = new Ed25519PrivateKeyParameters(new SecureRandom());
        string secretKey = EncodeBase64(signingKey.GetEncoded());
        string publicKey = EncodeBase64(signingKey.GeneratePublicKey().GetEncoded());
        return new SecretSigningKey(keyId, "OKP", "Ed25519", publicKey, secretKey);
    }

    /// <summary>
    /// Creates a <see cref="PublicVerifyingKeySet"/> from a list of <see cref="SecretSigningKey"/>.
    ///
    /// The returned <see cref="PublicVerifyingKeySet"/> can be used to verify requests signed
    /// by any of the <c>secretSigningKeys</c>.
    /// </summary>
    /// <exception cref="CreatePublicVerifyingKeySetException">If any of the keys is invalid.</exception>
    public static PublicVerifyingKeySet CreatePublicVerifyingKeySet(IEnumerable<SecretSigningKey> secretSigningKeys)
    {
        var publicJwks = new List<PublicJwk>();
        foreach (SecretSigningKey privateKey in secretSigningKeys)
        {
            try
            {
                DecodeSigningKey(privateKey);
            }
            catch (Exception e)
            {
                throw new CreatePublicVerifyingKeySetException(CreatePublicVerifyingKeySetErrorKind.InvalidKeyFound, e);
            }
            publicJwks.Add(new PublicJwk(privateKey.Kid, "OKP", "Ed25519", privateKey.X));
        }
        return new PublicVerifyingKeySet(publicJwks);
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
    /// <exception cref="SignException">If the arguments or signing key are invalid.</exception>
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

        Ed25519PrivateKeyParameters signingKey;
        try
        {
            signingKey = DecodeSigningKey(secretSigningKey);
        }
        catch (Exception e)
        {
            throw new SignException(SignErrorKind.InvalidSigningKey, e);
        }

        byte[] signatureMessage = ConstructSignatureMessage(
            new SignatureMessageComponents(webhookId, keyId, signedAt, targetId, method, requestBody));

        var signer = new Ed25519Signer();
        signer.Init(true, signingKey);
        signer.BlockUpdate(signatureMessage, 0, signatureMessage.Length);
        byte[] signature = signer.GenerateSignature();

        return EncodeSignatureHeader(new SignatureHeaderComponents(webhookId, keyId, signedAt, signature));
    }
}

/// <summary>Arguments for creating a <see cref="Verifier"/>.</summary>
public sealed class VerifierConfig
{
    /// <summary>
    /// The url serving the webhook provider's verfiying key set.
    ///
    /// The webhook provider should give you this url.
    /// </summary>
    public Uri PublicVerifyingKeySetUrl { get; }

    /// <summary>
    /// How long a signature is considered valid. Defaults to 300 seconds (5 minutes).
    ///
    /// In most cases, the default parameter should be used.
    /// This parameter should not be set to a value larger than 300 (may be enforced in the future).
    /// </summary>
    public long? SignatureTtlSeconds { get; }

    /// <summary>
    /// How long a retrieved <c>PublicVerifyingKeySet</c> can be used before it is considered stale. Defaults to 300 seconds (5 minutes).
    ///
    /// In most cases, the default parameter should be used.
    /// This parameter should not be set to a value larger than 300 (may be enforced in the future).
    /// </summary>
    public long? PublicVerifyingKeySetTtlSeconds { get; }

    public VerifierConfig(Uri publicVerifyingKeySetUrl, long? signatureTtlSeconds = null, long? publicVerifyingKeySetTtlSeconds = null)
    {
        PublicVerifyingKeySetUrl = publicVerifyingKeySetUrl;
        SignatureTtlSeconds = signatureTtlSeconds;
        PublicVerifyingKeySetTtlSeconds = publicVerifyingKeySetTtlSeconds;
    }
}

/// <summary>
/// Verifier for signed webhook requests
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
    private readonly HttpClient _httpClient = new HttpClient();
    private volatile PublicVerifyingKeySetData _publicVerifyingKeySet;

    /// <summary>Create a new <see cref="Verifier"/>.</summary>
    public Verifier(VerifierConfig config)
    {
        _publicVerifyingKeySetUrl = config.PublicVerifyingKeySetUrl;
        _signatureTtlSeconds = config.SignatureTtlSeconds ?? Constants.DefaultSignatureTtlSeconds;
        _publicVerifyingKeySetTtlSeconds = config.PublicVerifyingKeySetTtlSeconds ?? Constants.DefaultPublicVerifyingKeySetTtlSeconds;
        _publicVerifyingKeySet = new PublicVerifyingKeySetData(
            new PublicVerifyingKeySet(Array.Empty<PublicJwk>()),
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
    public async Task<VerifiedData> VerifyAsync(VerifyArgs args)
    {
        long now = Hooks.SecondsSinceUnixEpoch();
        return await VerifyWithTimeAsync(args, now).ConfigureAwait(false);
    }

    /// <summary>
    /// The same as <see cref="VerifyAsync"/> but with the current time provided by the caller, which
    /// can be useful for testing.
    /// </summary>
    /// <param name="args">The request data to verify.</param>
    /// <param name="now">The current time in seconds since Unix epoch.</param>
    public async Task<VerifiedData> VerifyWithTimeAsync(VerifyArgs args, long now)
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
            return Hooks.VerifyWithTime(args, _signatureTtlSeconds, publicVerifyingKeySet.KeySet, now);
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

        return Hooks.VerifyWithTime(args, _signatureTtlSeconds, _publicVerifyingKeySet.KeySet, now);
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
            catch (Exception e)
            {
                var error = new VerifyException(VerifyErrorKind.PublicVerifyingKeyRetrievalFailed, e);
                _publicVerifyingKeySet = new PublicVerifyingKeySetData(current.KeySet, current.RefreshedAt, Guid.NewGuid(), error);
                throw error;
            }

            _publicVerifyingKeySet = new PublicVerifyingKeySetData(keySet, Hooks.SecondsSinceUnixEpoch(), Guid.NewGuid(), null);
        }
        finally
        {
            _publicVerifyingKeySetRefreshLock.Release();
        }
    }

    private async Task<PublicVerifyingKeySet> FetchJwksAsync()
    {
        using HttpResponseMessage response = await _httpClient.GetAsync(_publicVerifyingKeySetUrl).ConfigureAwait(false);
        if ((int)response.StatusCode != 200)
        {
            throw new VerifyException(VerifyErrorKind.PublicVerifyingKeyRetrievalFailed);
        }
        string content = await response.Content.ReadAsStringAsync().ConfigureAwait(false);
        return Hooks.ParsePublicVerifyingKeySet(content);
    }
}

public static partial class Hooks
{
    /// <summary>
    /// This function is only public for internal testing purposes and will be made private in a future version of this library.
    /// </summary>
    public static VerifiedData VerifyWithTime(
        VerifyArgs args,
        long signatureTtlSeconds,
        PublicVerifyingKeySet publicVerifyingKeySet,
        long now)
    {
        Guid targetId = args.TargetId;
        string method = args.Method;
        string correctHooksSignature = args.CorrectHooksSignature;
        byte[] requestBody = args.RequestBody;

        string? encodedSignatureComponents;
        try
        {
            SplitVersionedHeader(correctHooksSignature).TryGetValue(Constants.SignatureVersion, out encodedSignatureComponents);
        }
        catch (Exception e)
        {
            throw new VerifyException(VerifyErrorKind.InvalidSignature, e);
        }
        if (encodedSignatureComponents is null)
        {
            throw new VerifyException(VerifyErrorKind.InvalidSignature);
        }

        SignatureHeaderComponents signatureComponents;
        try
        {
            signatureComponents = DecodeSignatureHeader(encodedSignatureComponents);
        }
        catch (Exception e)
        {
            throw new VerifyException(VerifyErrorKind.InvalidSignature, e);
        }

        if (now > signatureComponents.SignedAt + signatureTtlSeconds
            || now + signatureTtlSeconds < signatureComponents.SignedAt)
        {
            throw new VerifyException(VerifyErrorKind.InvalidSignature);
        }

        PublicJwk? verifyingKeyJwk = publicVerifyingKeySet.Keys.FirstOrDefault(key => key.Kid == signatureComponents.KeyId);
        if (verifyingKeyJwk is null)
        {
            throw new VerifyException(VerifyErrorKind.PublicVerifyingKeyNotFound);
        }

        Ed25519PublicKeyParameters verifyingKey;
        try
        {
            byte[] publicKeyBytes = DecodeBase64(verifyingKeyJwk.X);
            if (publicKeyBytes.Length != Constants.PublicKeyLength || !Ed25519Math.ValidatePublicKeyPartial(publicKeyBytes, 0))
            {
                throw new FormatException("invalid public key");
            }
            verifyingKey = new Ed25519PublicKeyParameters(publicKeyBytes, 0);
        }
        catch (Exception e)
        {
            throw new VerifyException(VerifyErrorKind.InvalidPublicVerifyingKey, e);
        }

        byte[] signatureMessage = ConstructSignatureMessage(
            new SignatureMessageComponents(
                signatureComponents.WebhookId,
                signatureComponents.KeyId,
                signatureComponents.SignedAt,
                targetId,
                method,
                requestBody));

        if (signatureComponents.Signature.Length != Constants.SignatureLength)
        {
            throw new VerifyException(VerifyErrorKind.InvalidSignature);
        }

        bool signatureIsValid;
        try
        {
            var verifier = new Ed25519Signer();
            verifier.Init(false, verifyingKey);
            verifier.BlockUpdate(signatureMessage, 0, signatureMessage.Length);
            signatureIsValid = verifier.VerifySignature(signatureComponents.Signature);
        }
        catch (Exception e)
        {
            throw new VerifyException(VerifyErrorKind.InvalidSignature, e);
        }

        if (!signatureIsValid)
        {
            throw new VerifyException(VerifyErrorKind.InvalidSignature);
        }

        return new VerifiedData(signatureComponents.WebhookId);
    }

    private static byte[] ConstructSignatureMessage(SignatureMessageComponents components)
    {
        string webhookIdBase64 = EncodeBase64FromString(GuidToString(components.WebhookId));
        string keyIdBase64 = EncodeBase64FromString(GuidToString(components.KeyId));
        string signedAtBase64 = EncodeBase64FromString(components.SignedAt.ToString(CultureInfo.InvariantCulture));
        string targetIdBase64 = EncodeBase64FromString(GuidToString(components.TargetId));
        byte[] prefix = Encoding.UTF8.GetBytes(
            $"{webhookIdBase64}.{keyIdBase64}.{signedAtBase64}.{targetIdBase64}.{components.Method}.");
        byte[] signatureMessage = new byte[prefix.Length + components.RequestBody.Length];
        Buffer.BlockCopy(prefix, 0, signatureMessage, 0, prefix.Length);
        Buffer.BlockCopy(components.RequestBody, 0, signatureMessage, prefix.Length, components.RequestBody.Length);
        return signatureMessage;
    }

    private static Dictionary<string, string> SplitVersionedHeader(string header)
    {
        var splitHeaders = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string versionedValue in header.Split(' '))
        {
            string[] parts = versionedValue.Split(',');
            if (parts.Length < 2)
            {
                continue;
            }
            string version = parts[0];
            string value = parts[1];
            if (splitHeaders.ContainsKey(version))
            {
                throw new VerifyException(VerifyErrorKind.InvalidSignature);
            }
            splitHeaders[version] = value;
        }
        return splitHeaders;
    }

    private static string EncodeSignatureHeader(SignatureHeaderComponents components)
    {
        string webhookIdBase64 = EncodeBase64FromString(GuidToString(components.WebhookId));
        string keyIdBase64 = EncodeBase64FromString(GuidToString(components.KeyId));
        string signedAtBase64 = EncodeBase64FromString(components.SignedAt.ToString(CultureInfo.InvariantCulture));
        string signatureBase64 = EncodeBase64(components.Signature);
        return $"{Constants.SignatureVersion},{webhookIdBase64}.{keyIdBase64}.{signedAtBase64}.{signatureBase64}";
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
        return new SignatureHeaderComponents(webhookId, keyId, signedAt, signature);
    }

    internal static PublicVerifyingKeySet ParsePublicVerifyingKeySet(string json)
    {
        using JsonDocument document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("key set parse failed");
        }
        JsonElement? keys = null;
        int propertyCount = 0;
        foreach (JsonProperty property in root.EnumerateObject())
        {
            propertyCount++;
            if (property.Name == "keys")
            {
                keys = property.Value;
            }
        }
        if (propertyCount != 1 || keys is null || keys.Value.ValueKind != JsonValueKind.Array)
        {
            throw new FormatException("key set parse failed");
        }

        // Keys that are not an exact match for PublicJwk fields give an error and are excluded.
        var parsedKeys = new List<PublicJwk>();
        foreach (JsonElement key in keys.Value.EnumerateArray())
        {
            if (TryParsePublicJwk(key, out PublicJwk? jwk))
            {
                parsedKeys.Add(jwk!);
            }
        }

        // Duplicate key ids in a key set are not allowed
        var keyIds = new HashSet<Guid>();
        foreach (PublicJwk key in parsedKeys)
        {
            if (!keyIds.Add(key.Kid))
            {
                throw new FormatException("found duplicate key id");
            }
        }

        return new PublicVerifyingKeySet(parsedKeys);
    }

    private static bool TryParsePublicJwk(JsonElement element, out PublicJwk? jwk)
    {
        jwk = null;
        if (element.ValueKind != JsonValueKind.Object)
        {
            return false;
        }
        Guid? kid = null;
        string? kty = null;
        string? crv = null;
        string? x = null;
        int propertyCount = 0;
        foreach (JsonProperty property in element.EnumerateObject())
        {
            propertyCount++;
            if (property.Value.ValueKind != JsonValueKind.String)
            {
                return false;
            }
            string value = property.Value.GetString()!;
            switch (property.Name)
            {
                case "kid":
                    if (!Guid.TryParseExact(value, "D", out Guid parsedKid))
                    {
                        return false;
                    }
                    kid = parsedKid;
                    break;
                case "kty":
                    kty = value;
                    break;
                case "crv":
                    crv = value;
                    break;
                case "x":
                    x = value;
                    break;
                default:
                    return false;
            }
        }
        if (propertyCount != 4 || kid is null || kty is null || crv is null || x is null)
        {
            return false;
        }
        jwk = new PublicJwk(kid.Value, kty, crv, x);
        return true;
    }

    private static Ed25519PrivateKeyParameters DecodeSigningKey(SecretSigningKey secretSigningKey)
    {
        byte[] secretKeyBytes = DecodeBase64(secretSigningKey.D);
        if (secretKeyBytes.Length != Constants.SecretKeyLength)
        {
            throw new FormatException("invalid secret key length");
        }
        byte[] publicKeyBytes = DecodeBase64(secretSigningKey.X);
        if (publicKeyBytes.Length != Constants.PublicKeyLength)
        {
            throw new FormatException("invalid public key length");
        }
        var signingKey = new Ed25519PrivateKeyParameters(secretKeyBytes, 0);
        if (!signingKey.GeneratePublicKey().GetEncoded().SequenceEqual(publicKeyBytes))
        {
            throw new FormatException("public key does not match secret key");
        }
        return signingKey;
    }

    private static bool IsValidHttpMethod(string method)
    {
        return Constants.ValidHttpMethods.Contains(method);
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

    private static string EncodeBase64(byte[] data)
    {
        return Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    /// <summary>
    /// This function is only public for internal testing purposes and will be made private in a future version of this library.
    /// </summary>
    /// <exception cref="FormatException">If the input is not canonical unpadded base64url.</exception>
    public static byte[] DecodeBase64(string base64Str)
    {
        if (base64Str.Length % 4 == 1)
        {
            throw new FormatException("invalid base64 length");
        }
        foreach (char c in base64Str)
        {
            bool valid = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
            if (!valid)
            {
                throw new FormatException("invalid base64 character");
            }
        }
        string padded = base64Str.Replace('-', '+').Replace('_', '/');
        padded += new string('=', (4 - (padded.Length % 4)) % 4);
        byte[] data = Convert.FromBase64String(padded);
        if (EncodeBase64(data) != base64Str)
        {
            throw new FormatException("non-canonical base64");
        }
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
