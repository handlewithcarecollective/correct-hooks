#!/usr/bin/env bash

# Runs the Java test server on Java 11 (uses the multi-release jar's Java 11 overrides).
# Set JAVA11_HOME to a Java 11 install.
# Run java-build.sh first.

: "${JAVA11_HOME:?must be set to a Java 11 install}"

"$JAVA11_HOME/bin/java" -jar java/test-server/target/test-server.jar --version v2 --port 10502
