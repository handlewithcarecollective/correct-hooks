using CorrectHooks.TestServer;

string? version = null;
string? port = Environment.GetEnvironmentVariable("CSHARP_CORRECT_HOOKS_TEST_SERVER_PORT");
for (int i = 0; i < args.Length - 1; i++)
{
  if (args[i] == "--version")
  {
    version = args[i + 1];
  }
  else if (args[i] == "--port")
  {
    port = args[i + 1];
  }
}
if (port is null)
{
  throw new ArgumentException("Missing port: pass --port or set CSHARP_CORRECT_HOOKS_TEST_SERVER_PORT");
}

switch (version)
{
  case "v2":
    await V2Server.RunAsync(int.Parse(port));
    break;
  case "v3":
    await V3Server.RunAsync(int.Parse(port));
    break;
  default:
    throw new ArgumentException("Missing or invalid version: pass --version v2 or v3");
}
