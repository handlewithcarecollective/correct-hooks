#!/usr/bin/env bash

TEST_SERVER_PORT=10503 cargo test --test v3 -- --skip identical_signature_test
TEST_SERVER_PORT=10503 cargo test --test v3 -- identical_signature_test
