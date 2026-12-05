using System.Text.Json;
using System.Text.Json.Serialization;

namespace CorrectHooks.TestServer;

internal static class Http
{
    public static readonly JsonSerializerOptions Options = new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
    };

    public sealed class ApiResponse<T>
    {
        [JsonPropertyName("output")]
        public T? Output { get; }

        [JsonPropertyName("error")]
        public string? Error { get; }

        public ApiResponse(T? output, string? error)
        {
            Output = output;
            Error = error;
        }
    }

    public static ApiResponse<T> Ok<T>(T output) => new ApiResponse<T>(output, null);

    public static ApiResponse<T> Fail<T>(string error) => new ApiResponse<T>(default, error);

    public static async Task<T> ReadJson<T>(HttpContext context)
    {
        T? value = await JsonSerializer.DeserializeAsync<T>(context.Request.Body, Options);
        return value ?? throw new InvalidOperationException("Empty request body");
    }

    public static async Task RespondJson(HttpContext context, object body)
    {
        context.Response.ContentType = "application/json";
        await JsonSerializer.SerializeAsync(context.Response.Body, body, body.GetType(), Options);
    }

    public static Task Respond(HttpContext context, int status)
    {
        context.Response.StatusCode = status;
        return Task.CompletedTask;
    }

    public static WebApplication CreateApp(int port)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseUrls($"http://0.0.0.0:{port}");
        return builder.Build();
    }
}
