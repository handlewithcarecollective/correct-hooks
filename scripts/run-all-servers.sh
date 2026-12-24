#!/usr/bin/env bash

: "${JAVA8_HOME:?must be set to a Java 8 install}"
: "${JAVA11_HOME:?must be set to a Java 11 install}"

./scripts/individual-scripts/java-build.sh
./scripts/individual-scripts/csharp-build.sh

nohup "./scripts/individual-scripts/v1/rust-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v1/python-async-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v1/python-sync-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v1/typescript-test-server.sh" > /dev/null 2>&1 &

nohup "./scripts/individual-scripts/v2/rust-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v2/python-async-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v2/python-sync-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v2/typescript-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v2/java8-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v2/java11-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v2/csharp-test-server.sh" > /dev/null 2>&1 &

nohup "./scripts/individual-scripts/v3/rust-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v3/python-async-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v3/python-sync-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v3/typescript-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v3/java8-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v3/java11-test-server.sh" > /dev/null 2>&1 &
nohup "./scripts/individual-scripts/v3/csharp-test-server.sh" > /dev/null 2>&1 &
