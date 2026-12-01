#!/usr/bin/env bash

TEST_SERVER_PORT=10202 cargo test --test v2 -- --skip verifier_concurrent_refresh_test