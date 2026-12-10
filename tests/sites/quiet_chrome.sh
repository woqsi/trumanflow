#!/bin/sh
# Test-only Chrome wrapper: the same Chrome, plus two flags so a fresh test profile never asks the macOS login
# keychain. Network behaviour is unchanged. Selected through TRUMANFLOW_CHROME by tests/sites/driver.py.
exec "${QA_REAL_CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}" \
  --use-mock-keychain --password-store=basic "$@"
