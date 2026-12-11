# Makefile - convenience targets for authhelpers-rs
#
# 20261211 - Created by Claude (claude.ai, Anthropic) - scottfk

REFERENCES ?= ..

.PHONY: all reference check vmcheck clippy fmt clean

all:
	cargo build --release

reference:
	AUTHHELPERS_REFERENCES=$(abspath $(REFERENCES)) tools/build-reference.sh

check:
	AUTHHELPERS_REFERENCES=$(abspath $(REFERENCES)) tools/build-reference.sh
	AUTHHELPERS_REFERENCES=$(abspath $(REFERENCES)) cargo test --release

vmcheck:
	AUTHHELPERS_REFERENCES=$(abspath $(REFERENCES)) cargo test --release -- --ignored --test-threads=1

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

clean:
	cargo clean
