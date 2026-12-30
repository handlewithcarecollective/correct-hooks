using System;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using CorrectHooks.V3;
using static CorrectHooks.V3.CorrectHooks;

internal static class Program
{
  private static async Task Main()
  {
    Console.WriteLine(await Example());
  }

  private static SecretSigningKey CreateSecretSigningKey()
  {
    //=============================
    SecretSigningKey secretSigningKey = GenerateSecretSigningKey();
    string secretSigningKeyJson = JsonSerializer.Serialize(secretSigningKey);
    //=============================

    _ = secretSigningKeyJson;

    return secretSigningKey;
  }

  private static PublicVerifyingKeySet CreateKeySet(SecretSigningKey secretSigningKey)
  {
    //=============================
    PublicVerifyingKeySet publicVerifyingKeySet = CreatePublicVerifyingKeySet(new[] { secretSigningKey });
    string publicVerifyingKeySetJson = JsonSerializer.Serialize(publicVerifyingKeySet);
    //=============================

    _ = publicVerifyingKeySetJson;

    return publicVerifyingKeySet;
  }

  private static string SignRequest(
    SecretSigningKey secretSigningKey,
    Guid targetId,
    string method,
    byte[] requestBody)
  {
    Guid webhookId = Guid.NewGuid();

    //=============================
    string correctHooksSignature = Sign(
      new SignArgs
      {
        WebhookId = webhookId,
        TargetId = targetId,
        Method = method,
        RequestBody = requestBody,
        SecretSigningKey = secretSigningKey,
      });
    //=============================

    return correctHooksSignature;
  }

  private static string SignRequestMultiple(
    Guid targetId,
    string method,
    byte[] requestBody)
  {
    Guid webhookId = Guid.NewGuid();

    //=============================
    SecretSigningKey ed25519SecretSigningKey = GenerateSecretSigningKey();
    SecretSigningKey mldsaSecretSigningKey = GenerateSecretSigningKey(Algorithm.MlDsa44);

    string ed25519Signature = Sign(
      new SignArgs
      {
        WebhookId = webhookId,
        TargetId = targetId,
        Method = method,
        RequestBody = requestBody,
        SecretSigningKey = ed25519SecretSigningKey,
      });

    string mldsaSignature = Sign(
      new SignArgs
      {
        WebhookId = webhookId,
        TargetId = targetId,
        Method = method,
        RequestBody = requestBody,
        SecretSigningKey = mldsaSecretSigningKey,
      });

    string multiAlgorithmSignature = JoinSignatures(new[] { ed25519Signature, mldsaSignature });
    //=============================

    return multiAlgorithmSignature;
  }

  private static Verifier CreateVerifier()
  {
    var publicVerifyingKeySetUrl = new Uri("https://webhookproducersdomain.com/known/path/to/key/set");

    //=============================
    var verifier = new Verifier(
      new VerifierConfig
      {
        PublicVerifyingKeySetUrl = publicVerifyingKeySetUrl,
      });
    //=============================

    return verifier;
  }

  private static async Task<HttpStatusCode> VerifyRequest(
    Verifier verifier,
    Guid targetId,
    string method,
    string correctHooksSignature,
    byte[] requestBody)
  {
    //=============================
    VerifiedSignatureData verifiedData;
    try
    {
      verifiedData = await verifier.VerifyAsync(
        new VerifyArgs
        {
          TargetId = targetId,
          Method = method,
          CorrectHooksSignature = correctHooksSignature,
          RequestBody = requestBody,
        });
    }
    catch (VerifyException)
    {
      return HttpStatusCode.Forbidden;
    }
    Guid webhookId = verifiedData.WebhookId;
    //=============================

    _ = webhookId;

    return HttpStatusCode.OK;
  }

  private static async Task<HttpStatusCode> Example()
  {
    SecretSigningKey secretSigningKey = CreateSecretSigningKey();
    _ = CreateKeySet(secretSigningKey);

    Guid targetId = Guid.NewGuid();
    string method = "POST";
    byte[] requestBody = Encoding.UTF8.GetBytes("a payload");

    string correctHooksSignature = SignRequest(secretSigningKey, targetId, method, requestBody);
    _ = SignRequestMultiple(targetId, method, requestBody);

    Verifier verifier = CreateVerifier();
    HttpStatusCode status = await VerifyRequest(verifier, targetId, method, correctHooksSignature, requestBody);

    return status;
  }
}
