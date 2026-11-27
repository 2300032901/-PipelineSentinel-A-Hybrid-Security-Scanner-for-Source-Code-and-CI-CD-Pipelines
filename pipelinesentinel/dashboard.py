import argparse
import json
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .reporting import write_json_report, write_sarif_report
from .scanning import scan_project
from .suppressions import (
    filter_findings,
    load_suppressions,
    write_suppressions,
)


_DASHBOARD_FILE = Path(__file__).with_name("dashboard.html")


def load_report(report_path: Path) -> dict[str, Any]:
    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise FileNotFoundError(
            f"No report found at {report_path}. Run a scan or use the dashboard Scan button."
        ) from error
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Could not load report {report_path}: {error}") from error

    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        raise ValueError(f"Report has an invalid format: {report_path}")
    try:
        report["updatedAt"] = datetime.fromtimestamp(
            report_path.stat().st_mtime, timezone.utc
        ).isoformat()
    except OSError as error:
        raise ValueError(f"Could not inspect report {report_path}: {error}") from error
    return report


def _make_handler(
    project_path: Path,
    semgrep: bool,
    ignore_file: Path | None = None,
    pip_audit: bool = False,
) -> type[BaseHTTPRequestHandler]:
    effective_ignore_file = ignore_file or project_path / ".pipelinesentinel-ignore.yml"
    state_lock = threading.Lock()
    state: dict[str, Any] = {
        "status": "idle",
        "job_id": None,
        "current_engine": None,
        "completed_engines": [],
        "engines": [],
        "scan_profile": "project",
        "excluded_paths": ["samples/", "evaluation/"],
        "message": "Ready",
        "started_at": None,
        "finished_at": None,
        "error": None,
    }

    def run_scan(job_id: str, include_demo_data: bool) -> None:
        started = time.perf_counter()
        started_at = datetime.now(timezone.utc).isoformat()
        engines = (
            ["secrets"]
            + ([] if semgrep else ["python-ast"])
            + ["github-actions"]
            + (["semgrep"] if semgrep else [])
            + (["pip-audit"] if pip_audit else [])
        )
        scan_profile = "full-workspace" if include_demo_data else "project"
        excluded_paths = [] if include_demo_data else ["samples/", "evaluation/"]
        with state_lock:
            state.update(
                status="running",
                job_id=job_id,
                current_engine=None,
                completed_engines=[],
                engines=engines,
                scan_profile=scan_profile,
                excluded_paths=excluded_paths,
                message="Preparing scan",
                started_at=started_at,
                finished_at=None,
                error=None,
            )

        def update_engine(engine: str) -> None:
            with state_lock:
                previous_engine = state["current_engine"]
                if previous_engine and previous_engine != "reporting":
                    state["completed_engines"].append(previous_engine)
                state["current_engine"] = engine
                state["message"] = f"Scanning {engine}"

        try:
            findings = scan_project(
                project_path,
                semgrep=semgrep,
                pip_audit=pip_audit,
                include_demo_data=include_demo_data,
                on_engine=update_engine,
            )
            with state_lock:
                state["current_engine"] = "reporting"
                state["message"] = "Filtering findings and writing reports"
            active_findings, suppressed = filter_findings(
                findings, load_suppressions(effective_ignore_file)
            )
            reports_path = project_path / "reports"
            write_json_report(
                active_findings,
                reports_path / "pipelinesentinel.json",
                suppressed,
                scan_profile=scan_profile,
                excluded_paths=excluded_paths,
            )
            write_sarif_report(
                active_findings, reports_path / "pipelinesentinel.sarif", suppressed
            )
            finished_at = datetime.now(timezone.utc).isoformat()
            history_path = reports_path / "history.json"
            history = _load_history(history_path)
            history.insert(
                0,
                {
                    "job_id": job_id,
                    "started_at": started_at,
                    "finished_at": finished_at,
                    "duration_seconds": round(time.perf_counter() - started, 3),
                    "status": "completed",
                    "finding_count": len(active_findings),
                    "suppressed_count": len(suppressed),
                    "engines": engines,
                    "scan_profile": scan_profile,
                    "excluded_paths": excluded_paths,
                    "summary": {
                        severity: sum(
                            finding.severity == severity for finding in active_findings
                        )
                        for severity in ("critical", "high", "medium", "low", "info")
                    },
                },
            )
            _write_history(history_path, history[:50])
            with state_lock:
                state.update(
                    status="completed",
                    current_engine=None,
                    completed_engines=engines,
                    message="Scan complete",
                    finished_at=finished_at,
                )
        except (OSError, RuntimeError, ValueError) as error:
            with state_lock:
                state.update(
                    status="failed",
                    current_engine=None,
                    message="Scan failed",
                    finished_at=datetime.now(timezone.utc).isoformat(),
                    error=str(error),
                )

    class DashboardHandler(BaseHTTPRequestHandler):
        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self, status: int, payload: dict[str, Any], headers: dict[str, str] | None = None
        ) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> Any:
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError as error:
                raise ValueError("Content-Length must be an integer.") from error
            if content_length < 0 or content_length > 1_000_000:
                raise ValueError("Request body must be no larger than 1 MB.")
            if content_length == 0:
                return {}
            try:
                return json.loads(self.rfile.read(content_length))
            except (UnicodeError, json.JSONDecodeError) as error:
                raise ValueError(f"Request body must be valid JSON: {error}") from error

        def do_GET(self) -> None:
            route = urlsplit(self.path).path
            if route == "/":
                try:
                    body = _DASHBOARD_FILE.read_bytes()
                except OSError as error:
                    self._send_json(500, {"error": f"Could not load dashboard page: {error}"})
                    return
                self._send(200, "text/html; charset=utf-8", body)
                return
            if route == "/api/report":
                try:
                    self._send_json(
                        200,
                        load_report(project_path / "reports" / "pipelinesentinel.json"),
                    )
                except FileNotFoundError as error:
                    self._send_json(404, {"error": str(error)})
                except ValueError as error:
                    self._send_json(500, {"error": str(error)})
                return
            if route == "/api/progress":
                with state_lock:
                    self._send_json(200, dict(state))
                return
            if route == "/api/history":
                try:
                    self._send_json(
                        200,
                        {"history": _load_history(project_path / "reports" / "history.json")},
                    )
                except (OSError, ValueError) as error:
                    self._send_json(500, {"error": str(error)})
                return
            if route == "/api/suppressions":
                try:
                    suppressions = load_suppressions(effective_ignore_file)
                    self._send_json(
                        200,
                        {
                            "suppressions": [
                                {
                                    "rule_id": item.rule_id,
                                    "file": item.file,
                                    "line": item.line,
                                    "reason": item.reason,
                                }
                                for item in suppressions
                            ]
                        },
                    )
                except ValueError as error:
                    self._send_json(500, {"error": str(error)})
                return
            downloads = {
                "/download/json": (
                    project_path / "reports" / "pipelinesentinel.json",
                    "application/json",
                    "pipelinesentinel.json",
                ),
                "/download/sarif": (
                    project_path / "reports" / "pipelinesentinel.sarif",
                    "application/sarif+json",
                    "pipelinesentinel.sarif",
                ),
            }
            if route in downloads:
                path, content_type, filename = downloads[route]
                try:
                    body = path.read_bytes()
                except FileNotFoundError:
                    self._send_json(404, {"error": f"No report found at {path}. Run a scan first."})
                except OSError as error:
                    self._send_json(500, {"error": f"Could not read report {path}: {error}"})
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                    self.end_headers()
                    self.wfile.write(body)
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            if urlsplit(self.path).path != "/api/scan":
                self._send_json(404, {"error": "Not found"})
                return
            with state_lock:
                if state["status"] == "running":
                    self._send_json(409, {"error": "A scan is already running."})
                    return
                try:
                    request_data = self._read_json_body()
                except ValueError as error:
                    self._send_json(400, {"error": str(error)})
                    return
                if not isinstance(request_data, dict) or set(request_data) - {
                    "include_demo_data"
                }:
                    self._send_json(
                        400,
                        {"error": "Scan request may only contain include_demo_data."},
                    )
                    return
                include_demo_data = request_data.get("include_demo_data", False)
                if not isinstance(include_demo_data, bool):
                    self._send_json(
                        400, {"error": "include_demo_data must be a boolean."}
                    )
                    return
                job_id = uuid.uuid4().hex
                engines = (
                    ["secrets"]
                    + ([] if semgrep else ["python-ast"])
                    + ["github-actions"]
                    + (["semgrep"] if semgrep else [])
                    + (["pip-audit"] if pip_audit else [])
                )
                scan_profile = "full-workspace" if include_demo_data else "project"
                excluded_paths = [] if include_demo_data else ["samples/", "evaluation/"]
                state.update(
                    status="running",
                    job_id=job_id,
                    current_engine=None,
                    completed_engines=[],
                    engines=engines,
                    scan_profile=scan_profile,
                    excluded_paths=excluded_paths,
                    message="Preparing scan",
                    started_at=datetime.now(timezone.utc).isoformat(),
                    finished_at=None,
                    error=None,
                )
            thread = threading.Thread(
                target=run_scan, args=(job_id, include_demo_data), daemon=True
            )
            thread.start()
            self._send_json(202, {"job_id": job_id, "status": "running"})

        def do_PUT(self) -> None:
            if urlsplit(self.path).path != "/api/suppressions":
                self._send_json(404, {"error": "Not found"})
                return
            try:
                data = self._read_json_body()
                if isinstance(data, list):
                    data = {"suppressions": data}
                suppressions = write_suppressions(effective_ignore_file, data)
            except (OSError, ValueError) as error:
                self._send_json(400, {"error": str(error)})
                return
            self._send_json(
                200,
                {
                    "suppressions": [
                        {
                            "rule_id": item.rule_id,
                            "file": item.file,
                            "line": item.line,
                            "reason": item.reason,
                        }
                        for item in suppressions
                    ]
                },
            )

        def log_message(self, format: str, *args: object) -> None:
            print(f"Dashboard: {format % args}", file=sys.stderr)

    return DashboardHandler


def _load_history(history_path: Path) -> list[dict[str, Any]]:
    try:
        payload = json.loads(history_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return []
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Could not load scan history {history_path}: {error}") from error
    if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
        raise ValueError(f"Scan history has an invalid format: {history_path}")
    return payload


def _write_history(history_path: Path, history: list[dict[str, Any]]) -> None:
    history_path.parent.mkdir(parents=True, exist_ok=True)
    history_path.write_text(json.dumps(history, indent=2) + "\n", encoding="utf-8")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m pipelinesentinel.dashboard",
        description="Serve a local interactive dashboard for PipelineSentinel reports.",
    )
    parser.add_argument("project", nargs="?", type=Path, default=Path("."))
    parser.add_argument(
        "--semgrep",
        action="store_true",
        help="Use Semgrep instead of built-in AST checks for Python code analysis.",
    )
    parser.add_argument(
        "--pip-audit",
        action="store_true",
        help="Include dependency auditing in dashboard-triggered scans (requires network).",
    )
    parser.add_argument(
        "--ignore-file",
        type=Path,
        help="False-positive suppression YAML (default: PROJECT/.pipelinesentinel-ignore.yml).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: localhost).")
    parser.add_argument("--port", type=int, default=8765, help="Port (default: 8765).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    project_path = args.project.expanduser().resolve()
    if not project_path.is_dir():
        print(f"Project directory does not exist: {project_path}", file=sys.stderr)
        return 2

    try:
        server = ThreadingHTTPServer(
            (args.host, args.port),
            _make_handler(
                project_path,
                args.semgrep,
                args.ignore_file.resolve() if args.ignore_file else None,
                args.pip_audit,
            ),
        )
    except OSError as error:
        print(f"Could not start dashboard server: {error}", file=sys.stderr)
        return 2

    print(f"PipelineSentinel dashboard: http://{args.host}:{server.server_port}")
    print("Press Ctrl+C to stop the dashboard.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
