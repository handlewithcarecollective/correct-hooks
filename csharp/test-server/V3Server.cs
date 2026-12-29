using System.Collections.Concurrent;
using System.Text.Json;
using CorrectHooks.V3;
using static CorrectHooks.TestServer.Http;
using Hooks = CorrectHooks.V3.CorrectHooks;

namespace CorrectHooks.TestServer;

internal static class V3Server
{
  private sealed class GenerateSecretSigningKeyRequest
  {
    public Algorithm? Algorithm { get; set; }
  }

  private sealed class CreatePublicVerifyingKeySetRequest
  {
    public List<SecretSigningKey> Keys { get; set; } = new List<SecretSigningKey>();
  }

  private sealed class SignRequest
  {
    public string WebhookId { get; set; } = "";
    public string TargetId { get; set; } = "";
    public string Method { get; set; } = "";
    public string Body { get; set; } = "";
    public SecretSigningKey SigningKey { get; set; } = null!;
  }

  private sealed class JoinSignaturesRequest
  {
    public List<string> Signatures { get; set; } = new List<string>();
  }

  private sealed class VerifyWithTimeRequest
  {
    public string TargetId { get; set; } = "";
    public string Method { get; set; } = "";
    public string CorrectHooksSignature { get; set; } = "";
    public string Body { get; set; } = "";
    public long SignatureTtlSeconds { get; set; }
    public PublicVerifyingKeySet PublicVerifyingKeySet { get; set; } = null!;
    public long Now { get; set; }
  }

  private sealed class RegisterPublicVerifyingKeySetRequest
  {
    public JsonElement? PublicVerifyingKeySet { get; set; }
    public long? DelayMillis { get; set; }
    public bool? Error { get; set; }
  }

  private sealed class GetPublicVerifyingKeySetFetchCountResponse
  {
    public int FetchCount { get; }

    public GetPublicVerifyingKeySetFetchCountResponse(int fetchCount)
    {
      FetchCount = fetchCount;
    }
  }

  private sealed class KeySetData
  {
    public JsonElement KeySet { get; }
    public int[] FetchCount { get; }
    public long? DelayMillis { get; }
    public bool Error { get; }

    public KeySetData(JsonElement keySet, int[] fetchCount, long? delayMillis, bool error)
    {
      KeySet = keySet;
      FetchCount = fetchCount;
      DelayMillis = delayMillis;
      Error = error;
    }
  }

  private sealed class VerifyWithTimeWithVerifierRequest
  {
    public string TargetId { get; set; } = "";
    public string Method { get; set; } = "";
    public string CorrectHooksSignature { get; set; } = "";
    public string Body { get; set; } = "";
    public long Now { get; set; }
  }

  private static readonly ConcurrentDictionary<Guid, KeySetData> PublicVerifyingKeySets = new ConcurrentDictionary<Guid, KeySetData>();
  private static readonly ConcurrentDictionary<Guid, Verifier> Verifiers = new ConcurrentDictionary<Guid, Verifier>();

  public static async Task RunAsync(int port)
  {
    WebApplication app = CreateApp(port);

    app.MapGet("/health", context => Respond(context, 200));
    app.MapPost("/generate_secret_signing_key", GenerateSecretSigningKeyEndpoint);
    app.MapPost("/create_public_verifying_key_set", CreatePublicVerifyingKeySetEndpoint);
    app.MapPost("/sign", SignEndpoint);
    app.MapPost("/join_signatures", JoinSignaturesEndpoint);
    app.MapPost("/verify_with_time", VerifyWithTimeEndpoint);
    app.MapPost("/register_public_verifying_key_set/{id}", RegisterPublicVerifyingKeySet);
    app.MapGet("/get_public_verifying_key_set/{id}", GetPublicVerifyingKeySet);
    app.MapGet("/get_public_verifying_key_set_fetch_count/{id}", GetPublicVerifyingKeySetFetchCount);
    app.MapPost("/register_new_verifier/{id}", RegisterNewVerifier);
    app.MapPost("/verify_with_time_with_verifier/{id}", VerifyWithTimeWithVerifier);

    await app.RunAsync();
  }

  private static async Task GenerateSecretSigningKeyEndpoint(HttpContext context)
  {
    var request = await ReadJson<GenerateSecretSigningKeyRequest>(context);
    await RespondJson(context, Hooks.GenerateSecretSigningKey(request.Algorithm));
  }

  private static async Task CreatePublicVerifyingKeySetEndpoint(HttpContext context)
  {
    var request = await ReadJson<CreatePublicVerifyingKeySetRequest>(context);
    ApiResponse<PublicVerifyingKeySet> response;
    try
    {
      response = Ok(Hooks.CreatePublicVerifyingKeySet(request.Keys));
    }
    catch (CreatePublicVerifyingKeySetException e)
    {
      switch (e.Kind)
      {
        case CreatePublicVerifyingKeySetErrorKind.DuplicateKeyId:
          response = Fail<PublicVerifyingKeySet>("DuplicateKeyId");
          break;
        default:
          throw;
      }
    }
    await RespondJson(context, response);
  }

  private static async Task SignEndpoint(HttpContext context)
  {
    var request = await ReadJson<SignRequest>(context);
    ApiResponse<string> response;
    try
    {
      byte[] body = Hooks.DecodeBase64(request.Body);
      response = Ok(
        Hooks.Sign(
          new SignArgs
          {
            WebhookId = Guid.Parse(request.WebhookId),
            TargetId = Guid.Parse(request.TargetId),
            Method = request.Method,
            RequestBody = body,
            SecretSigningKey = request.SigningKey,
          }));
    }
    catch (SignException e)
    {
      switch (e.Kind)
      {
        case SignErrorKind.InvalidArgs:
          response = Fail<string>("InvalidArgs");
          break;
        default:
          throw;
      }
    }
    await RespondJson(context, response);
  }

  private static async Task JoinSignaturesEndpoint(HttpContext context)
  {
    var request = await ReadJson<JoinSignaturesRequest>(context);
    ApiResponse<string> response;
    try
    {
      response = Ok(Hooks.JoinSignatures(request.Signatures));
    }
    catch (JoinSignaturesException e)
    {
      switch (e.Kind)
      {
        case JoinSignaturesErrorKind.InvalidSignature:
          response = Fail<string>("InvalidSignature");
          break;
        case JoinSignaturesErrorKind.DuplicateSignature:
          response = Fail<string>("DuplicateSignature");
          break;
        default:
          throw;
      }
    }
    await RespondJson(context, response);
  }

  private static async Task VerifyWithTimeEndpoint(HttpContext context)
  {
    var request = await ReadJson<VerifyWithTimeRequest>(context);
    ApiResponse<VerifiedSignatureData> response;
    try
    {
      byte[] body = Hooks.DecodeBase64(request.Body);
      response = Ok(
        Hooks.VerifyWithTime(
          new VerifyArgs
          {
            TargetId = Guid.Parse(request.TargetId),
            Method = request.Method,
            CorrectHooksSignature = request.CorrectHooksSignature,
            RequestBody = body,
          },
          request.SignatureTtlSeconds,
          request.PublicVerifyingKeySet,
          request.Now));
    }
    catch (VerifyException e)
    {
      response = Fail<VerifiedSignatureData>(VerifyErrorName(e));
    }
    await RespondJson(context, response);
  }

  private static async Task RegisterPublicVerifyingKeySet(HttpContext context)
  {
    Guid id = Guid.Parse((string)context.Request.RouteValues["id"]!);
    var request = await ReadJson<RegisterPublicVerifyingKeySetRequest>(context);
    if (request.PublicVerifyingKeySet is JsonElement keySet && keySet.ValueKind != JsonValueKind.Null)
    {
      int[] fetchCount = PublicVerifyingKeySets.TryGetValue(id, out KeySetData? existing) ? existing.FetchCount : new int[1];
      PublicVerifyingKeySets[id] = new KeySetData(keySet.Clone(), fetchCount, request.DelayMillis, request.Error == true);
    }
    else
    {
      PublicVerifyingKeySets.TryRemove(id, out _);
    }
    await Respond(context, 200);
  }

  private static async Task GetPublicVerifyingKeySet(HttpContext context)
  {
    Guid id = Guid.Parse((string)context.Request.RouteValues["id"]!);
    if (!PublicVerifyingKeySets.TryGetValue(id, out KeySetData? keySetData))
    {
      await Respond(context, 404);
      return;
    }
    if (keySetData.DelayMillis is long delayMillis)
    {
      await Task.Delay(TimeSpan.FromMilliseconds(delayMillis));
    }
    Interlocked.Increment(ref keySetData.FetchCount[0]);
    if (keySetData.Error)
    {
      await Respond(context, 500);
      return;
    }
    await RespondJson(context, keySetData.KeySet);
  }

  private static async Task GetPublicVerifyingKeySetFetchCount(HttpContext context)
  {
    Guid id = Guid.Parse((string)context.Request.RouteValues["id"]!);
    if (!PublicVerifyingKeySets.TryGetValue(id, out KeySetData? keySetData))
    {
      await Respond(context, 404);
      return;
    }
    await RespondJson(context, new GetPublicVerifyingKeySetFetchCountResponse(Volatile.Read(ref keySetData.FetchCount[0])));
  }

  private static async Task RegisterNewVerifier(HttpContext context)
  {
    Guid id = Guid.Parse((string)context.Request.RouteValues["id"]!);
    var request = await ReadJson<VerifierConfig>(context);
    Verifiers[id] = new Verifier(request);
    await Respond(context, 200);
  }

  private static async Task VerifyWithTimeWithVerifier(HttpContext context)
  {
    Guid id = Guid.Parse((string)context.Request.RouteValues["id"]!);
    var request = await ReadJson<VerifyWithTimeWithVerifierRequest>(context);
    if (!Verifiers.TryGetValue(id, out Verifier? verifier))
    {
      throw new InvalidOperationException($"No verifier for id {id}");
    }
    ApiResponse<VerifiedSignatureData> response;
    try
    {
      byte[] body = Hooks.DecodeBase64(request.Body);
      response = Ok(
        await verifier.VerifyWithTimeAsync(
          new VerifyArgs
          {
            TargetId = Guid.Parse(request.TargetId),
            Method = request.Method,
            CorrectHooksSignature = request.CorrectHooksSignature,
            RequestBody = body,
          },
          request.Now));
    }
    catch (VerifyException e)
    {
      response = Fail<VerifiedSignatureData>(VerifyErrorName(e));
    }
    await RespondJson(context, response);
  }

  private static string VerifyErrorName(VerifyException e)
  {
    switch (e.Kind)
    {
      case VerifyErrorKind.PublicVerifyingKeyNotFound:
        return "PublicVerifyingKeyNotFound";
      case VerifyErrorKind.PublicVerifyingKeyRetrievalFailed:
        return "PublicVerifyingKeyRetrievalFailed";
      case VerifyErrorKind.InvalidSignature:
        return "InvalidSignature";
      case VerifyErrorKind.InvalidPublicVerifyingKey:
        return "InvalidPublicVerifyingKey";
      default:
        throw e;
    }
  }
}
