"""Run all tests against a throw-away database so your real scan history is never touched."""
import os
import tempfile

_tmp = tempfile.mkdtemp(prefix="secureai_test_")
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_tmp, "test.db").replace("\\", "/")
os.environ["API_KEY"] = ""
os.environ["RATE_LIMIT_PER_MINUTE"] = "100000"
