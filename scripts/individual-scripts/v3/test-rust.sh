#!/usr/bin/env bash

TEST_SERVER_PORT=10003 cargo test --test v3 -- --skip non_rust_tests