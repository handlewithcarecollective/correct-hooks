#!/usr/bin/env bash

TEST_SERVER_PORT=10103 cargo test --test v3 -- --skip identical_signature_mldsa_test