#!/usr/bin/env bash

cargo fix --allow-dirty
cargo +nightly fmt

uv run ruff check --fix
uv run ruff format

yarn --cwd typescript/correct-hooks run lint:fix
yarn --cwd typescript/correct-hooks run fmt

mvn -f java/pom.xml spotless:apply

dotnet format csharp/correct-hooks/CorrectHooks.csproj
dotnet format csharp/test-server/TestServer.csproj
