#!/usr/bin/env bash

TEST_SERVER_PORT=10502 cargo test --test v2 -- --skip identical_signature_test
TEST_SERVER_PORT=10502 cargo test --test v2 -- identical_signature_test
