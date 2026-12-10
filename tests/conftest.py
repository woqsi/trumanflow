import os
import sys
import tempfile

HERE = os.path.dirname(__file__)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "src"))

# Tape keys go to ~/.trumanflow/keys. Keep the tests' keys out of the real home directory, for this process and
# for every trumanflow subprocess the tests start. (Changing HOME instead makes Chrome on macOS fail to start.)
os.environ["TRUMANFLOW_KEY_DIR"] = tempfile.mkdtemp(prefix="trumanflow-test-keys-")
os.environ.pop("TRUMANFLOW_KEY", None)
# Every Chrome the tests start (in this process or in trumanflow subprocesses) runs headless, with a mock
# keychain, so test runs open no windows and cause no keychain prompts.
os.environ["TRUMANFLOW_TEST_CHROME"] = "1"
