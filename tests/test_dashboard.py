import json
import threading
import time
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from pipelinesentinel.dashboard import _make_handler, load_report
from pipelinesentinel.reporting import write_json_report
from pipelinesentinel.models import Finding


def test_load_report_rejects_missing_or_invalid_reports(tmp_path):
    with pytest.raises(FileNotFoundError, match="No report found"):
        load_report(tmp_path / "missing.json")

    invalid_report = tmp_path / "invalid.json"
    invalid_report.write_text('{"summary": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="invalid format"):
        load_report(invalid_report)


def test_dashboard_serves_page_report_and_scan(tmp_path):
    report_path = tmp_path / "reports" / "pipelinesentinel.json"
    write_json_report(
        [Finding("PS-001", "high", "Example finding", "app.py", 3)],
        report_path,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(tmp_path, False))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    try:
        with urlopen(f"{base_url}/") as response:
            page = response.read().decode("utf-8")
            assert response.status == 200
            assert "Findings at a glance" in page

        with urlopen(f"{base_url}/api/report") as response:
            report = json.loads(response.read())
            assert report["findings"][0]["rule_id"] == "PS-001"
            assert report["updatedAt"]

        with urlopen(f"{base_url}/download/json") as response:
            assert response.headers["Content-Disposition"].endswith(
                'filename="pipelinesentinel.json"'
            )
            assert json.loads(response.read())["findings"][0]["rule_id"] == "PS-001"

        app = tmp_path / "app.py"
        key = "pass" + "word"
        app.write_text(f'{key} = "letmein"\n', encoding="utf-8")
        sample = tmp_path / "samples" / "demo.py"
        sample.parent.mkdir()
        sample.write_text(f'{key} = "letmein"\n', encoding="utf-8")
        suppression_request = Request(
            f"{base_url}/api/suppressions",
            data=json.dumps(
                {
                    "suppressions": [
                        {
                            "rule_id": "PS-SECRET-001",
                            "file": "app.py",
                            "line": 1,
                            "reason": "Synthetic dashboard test finding.",
                        }
                    ]
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        with urlopen(suppression_request) as response:
            settings = json.loads(response.read())
            assert settings["suppressions"][0]["file"] == "app.py"

        invalid_settings = Request(
            f"{base_url}/api/suppressions",
            data=json.dumps({"suppressions": [{"rule_id": "PS-SECRET-001"}]}).encode(),
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        with pytest.raises(HTTPError) as settings_error:
            urlopen(invalid_settings)
        assert settings_error.value.code == 400

        request = Request(f"{base_url}/api/scan", data=b"", method="POST")
        with urlopen(request) as response:
            started = json.loads(response.read())
            assert response.status == 202
            assert started["status"] == "running"

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with urlopen(f"{base_url}/api/progress") as response:
                progress = json.loads(response.read())
            if progress["status"] in {"completed", "failed"}:
                break
            time.sleep(0.05)
        assert progress["status"] == "completed"
        assert "secrets" in progress["completed_engines"]
        assert "python-ast" in progress["completed_engines"]
        assert progress["scan_profile"] == "project"
        assert progress["excluded_paths"] == ["samples/", "evaluation/"]

        with urlopen(f"{base_url}/api/report") as response:
            rescanned = json.loads(response.read())
            assert rescanned["findings"] == []
            assert rescanned["suppressed_count"] == 1
            assert rescanned["scan_profile"] == "project"

        with urlopen(f"{base_url}/api/history") as response:
            history = json.loads(response.read())["history"]
            assert history[0]["status"] == "completed"
            assert history[0]["finding_count"] == 0
            assert history[0]["suppressed_count"] == 1
            assert history[0]["scan_profile"] == "project"

        full_scan = Request(
            f"{base_url}/api/scan",
            data=json.dumps({"include_demo_data": True}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(full_scan) as response:
            started = json.loads(response.read())
            assert started["status"] == "running"

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            with urlopen(f"{base_url}/api/progress") as response:
                progress = json.loads(response.read())
            if progress["status"] in {"completed", "failed"}:
                break
            time.sleep(0.05)
        assert progress["status"] == "completed"
        assert progress["scan_profile"] == "full-workspace"

        with urlopen(f"{base_url}/api/report") as response:
            full_report = json.loads(response.read())
            assert full_report["scan_profile"] == "full-workspace"
            assert [finding["file"] for finding in full_report["findings"]] == [
                "samples/demo.py"
            ]

        with pytest.raises(HTTPError) as error:
            urlopen(f"{base_url}/unknown")
        assert error.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
