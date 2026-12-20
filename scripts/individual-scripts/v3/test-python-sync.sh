#!/usr/bin/env bash

TEST_SERVER_PORT=10203 cargo test --test v3 -- --skip verifier_concurrent_refresh_test