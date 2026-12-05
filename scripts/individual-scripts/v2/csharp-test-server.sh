#!/usr/bin/env bash

dotnet build csharp/CorrectHooks.sln -c Release
dotnet csharp/test-server/bin/Release/net10.0/TestServer.dll --version v2 --port 10602
