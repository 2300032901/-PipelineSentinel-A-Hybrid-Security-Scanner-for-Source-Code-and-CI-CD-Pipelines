"""Intentionally unsafe examples for exercising PipelineSentinel locally."""

import subprocess

# These are fake values for scanner tests. Never use real credentials here.
service_password = "demo-super-secret-password"
service_api_token = "fake_demo_token_value_12345"


def calculate(expression: str):
    # Semgrep should flag this unsafe pattern in the sample.
    return eval(expression)


def run_command(command: str) -> None:
    subprocess.run(command, shell=True, check=True)
