"""Planner onboarding and diagnostics through the member CLI."""

from pathlib import Path

import pytest

from proofmesh_client import cli, device_login


@pytest.fixture
def device_home(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(device_login.time, "sleep", lambda _seconds: None)
    return tmp_path


@pytest.mark.parametrize("selection", [["--install", "planner"], ["--role", "planner"]])
def test_planner_onboarding_can_retry_after_web_application(
    device_home, fake_host, selection, capsys,
):
    fake_host.device_pats = {}
    with fake_host as host:
        args = ["login", "--url", host.origin, "--proxy", "direct", *selection]
        assert cli.main(args) == 1
        denied = capsys.readouterr().err
        assert "一键开通 Planner（先通后审）" in denied
        assert "同一 GitHub 账号" in denied and "重新运行" in denied
        assert f"{host.origin}/account" in denied
        assert not list(device_home.rglob("*.token"))

        # Simulate the same member finishing the browser flow.
        host.device_pats["planner"] = {
            "role": "planner", "member_id": "m1", "token": "pmt_planner_testing_1234",
        }
        assert cli.main(args) == 0
        written = [p for p in device_home.rglob("*") if p.name in ("token", "planner.token")]
        assert len(written) == 1
        assert written[0].read_text().strip() == host.device_pats["planner"]["token"]
        captured = capsys.readouterr()
        assert host.device_pats["planner"]["token"] not in captured.out + captured.err
        assert not any(path == "/api/me/planner/apply" for _, path, _ in host.requests)


def test_planner_login_reports_cooldown(device_home, fake_host, capsys):
    fake_host.device_poll_error = (403, {
        "error": "PLANNER_APPLY_COOLDOWN",
        "cooldown_until": 1800000000,
        "retry_after_seconds": 3600,
        "feedback_url": "https://elsewhere.invalid/pmt_reflected_secret",
        "message": "pmt_reflected_secret",
    })
    with fake_host as host:
        assert cli.main(["login", "--url", host.origin, "--proxy", "direct",
                         "--role", "planner"]) == 1
        output = capsys.readouterr()
        assert "冷却结束时间 2027-01-15 08:00:00 UTC" in output.err
        assert f"{host.origin}/account?tab=feedback" in output.err
        assert "elsewhere.invalid" not in output.err
        assert "pmt_reflected_secret" not in output.out + output.err
        assert not list(device_home.rglob("*token"))


@pytest.mark.parametrize("cooldown", [False, True])
def test_planner_partial_grant_keeps_prover(device_home, fake_host, capsys, cooldown):
    response = {
        "status": "approved",
        "member_id": "m1",
        "issued": {"prover": fake_host.device_pats["prover"]},
    }
    if cooldown:
        response["planner_apply_error"] = {
            "error": "PLANNER_APPLY_COOLDOWN",
            "cooldown_until": 1800000000,
            "retry_after_seconds": 3600,
        }
    fake_host.device_poll_error = (200, response)
    with fake_host as host:
        assert cli.main(["login", "--url", host.origin, "--proxy", "direct",
                         "--install", "planner", "prover"]) == 0
        output = capsys.readouterr().out
        assert "已跳过 Planner" in output
        if cooldown:
            assert "冷却结束时间 2027-01-15 08:00:00 UTC" in output
            assert f"{host.origin}/account?tab=feedback" in output
        else:
            assert "一键开通 Planner（先通后审）" in output
        assert {p.name for p in device_home.rglob("*.token")} == {"prover.token"}
        assert host.device_pats["prover"]["token"] not in output


def test_show_config_has_separate_copyable_planner_prompt(tmp_path, capsys):
    url = "https://host.example"
    device_login.show_config(url, "planner", tmp_path / "planner.token")
    output = capsys.readouterr().out
    assert output.count("复制开始") == output.count("复制结束") == 2
    prompt = output.split("Planner 启动提示词", 1)[1]
    for tool in ("manage_task", "decompose_node", "inspect_task", "list_work",
                 "task_notes", "replan_node", "update_node"):
        assert tool in prompt
    assert "proofmesh-planner" in prompt
    assert "PLANNER_TASK_RATE_LIMITED" in prompt
    assert "retry_after_seconds" in prompt
    assert "Lean 黑板" in prompt and "v4 研究台" in prompt
    assert f"{url}/account?tab=feedback" in prompt
    device_login.show_config(url, "prover", tmp_path / "prover.token")
    assert "Planner 启动提示词" not in capsys.readouterr().out


@pytest.mark.parametrize("state", ["provisional", "approved", "revoked"])
def test_doctor_displays_redacted_status_and_recent_feedback(fake_host, state, monkeypatch, capsys):
    monkeypatch.setenv("TEST_TOKEN", fake_host.token)
    fake_host.protected = True
    fake_host.get_results.update({
        "/api/runtime": (200, {"service": "ProofMesh", "capabilities": ["runtime", "planner_flow"]}),
        "/api/me/planner/status": (200, {
            "is_planner": state != "revoked", "audit_status": state, "hourly_task_limit": 3,
            "used_in_last_hour": 1, "remaining_this_hour": 2,
            "cooldown_until": 1800000000 if state == "revoked" else None,
        }),
        "/api/me/feedback": (200, {"tickets": [
            {"status": "approved", "admin_reply": (
                f"配额已提高。\n详情 {fake_host.token} xpmt_reflected123 \x1b[0m"
            ), "body": "不输出用户提交的内容"},
            {"status": "pending"},
        ]}),
    })
    request = device_login.request

    def checked_request(url, path, token=None, data=None):
        if path.startswith("/api/me/"):
            assert token == fake_host.token and data is None
        return request(url, path, token, data)

    monkeypatch.setattr(device_login, "request", checked_request)
    with fake_host as host:
        assert cli.main(["doctor", "--url", host.origin, "--proxy", "direct",
                         "--token-env", "TEST_TOKEN"]) == 0
        captured = capsys.readouterr()
        assert f"后审 {state}" in captured.out
        assert "近 1 小时已用 1 / 上限 3 | 剩余 2" in captured.out
        assert "最近反馈工单：approved | 管理员回复：配额已提高。" in captured.out
        assert "最近反馈工单：pending | 管理员回复：暂无" in captured.out
        assert ("冷却结束时间" in captured.out) == (state == "revoked")
        for secret in (host.token, "pmt_reflected123", "不输出用户提交的内容", "\x1b"):
            assert secret not in captured.out + captured.err
        assert [path for _, path, _ in host.requests if path.startswith("/api/me/")] == [
            "/api/me/planner/status", "/api/me/feedback",
        ]


def test_doctor_keeps_health_diagnostics_on_feedback_error(fake_host, monkeypatch, capsys):
    monkeypatch.setenv("TEST_TOKEN", fake_host.token)
    fake_host.get_results.update({
        "/api/runtime": (200, {"service": "ProofMesh", "capabilities": ["planner_flow"]}),
        "/api/me/planner/status": (200, {
            "is_planner": True, "audit_status": "approved", "hourly_task_limit": 0,
            "used_in_last_hour": 0, "remaining_this_hour": 0,
        }),
        "/api/me/feedback": (403, {"error": "pmt_error_secret"}),
    })
    with fake_host as host:
        assert cli.main(["doctor", "--url", host.origin, "--proxy", "direct",
                         "--token-env", "TEST_TOKEN"]) == 0
        captured = capsys.readouterr()
        assert "/api/health OK" in captured.out
        assert "近 1 小时已用 0 / 上限 0 | 剩余 0" in captured.out
        assert "反馈工单暂不可用（HTTP 403）" in captured.out
        assert "pmt_error_secret" not in captured.out + captured.err


def test_doctor_redacts_host_credential_families_and_bearer(fake_host, monkeypatch, capsys):
    # ProofMesh pm-domain/src/account/tokens.rs plus opaque Authorization headers.
    prefixes = ("pmi_", "pm_device_", "pm_dev_", "pm_setup_", "pm_recovery_",
                "pm_web_", "pm_agent_", "pm_inst_", "pmt_", "pmx_", "pm_",
                "ghp_", "github_pat_")
    placeholder = "X" * 43
    monkeypatch.setenv("TEST_TOKEN", fake_host.token)
    fake_host.get_results.update({
        "/api/runtime": (200, {"service": "ProofMesh", "capabilities": ["planner_flow"]}),
        "/api/me/planner/status": (200, {}),
    })
    with fake_host as host:
        for text in [prefix + placeholder for prefix in prefixes] + [
            "bEaReR\t" + placeholder + ".abc~+/==", "pm_\u200bweb_" + placeholder,
            '{"Authorization":"Basic ' + placeholder + '+/=="}',
            '{"Authorization": "Token ' + placeholder + '"}',
        ]:
            host.get_results["/api/me/feedback"] = (200, {"tickets": [
                {"status": "resolved", "admin_reply": "已处理 " + text + " 请重试 pm_host"},
            ]})
            assert cli.main(["doctor", "--url", host.origin, "--proxy", "direct",
                             "--token-env", "TEST_TOKEN"]) == 0
            captured = capsys.readouterr()
            expected = "{[已隐藏]}" if text.startswith("{") else "[已隐藏]"
            assert f"已处理 {expected} 请重试 pm_host" in captured.out
            assert placeholder not in captured.out + captured.err


@pytest.mark.parametrize("snippet", [
    'Bearer "OPAQUE"',
    "Authorization: token OPAQUE",
    'Authorization: Basic OPAQUE+/==',
    '{"Authorization":"Basic OPAQUE+/=="}',
    '{"Authorization": "Token OPAQUE"}',
    "{'AUTHORIZATION' : 'basic OPAQUE=='}",
    'authorization: "Token OPAQUE"',
    '{"authorization": "Bearer OPAQUE"}',
    r'{"Authorization": "Basic\tOPAQUE"}',
    r'{"Authorization": "Basic abc\/OPAQUE=="}',
    '{"Authorization": "Token abc:OPAQUE"}',
    '{"access_token": "OPAQUE"}',
    'PROOFMESH_TOKEN=OPAQUE',
    "token=Bearer OPAQUE",
    "token='Bearer OPAQUE'",
    "token=OPAQUE&next=ok",
])
def test_feedback_masks_tokens_in_pasted_configuration(snippet):
    from proofmesh_client.planner import _reply_summary

    summary = _reply_summary(f"已处理 {snippet} 请重试", "unrelated")
    assert "OPAQUE" not in summary
    assert summary.startswith("已处理 ") and summary.endswith(" 请重试")
    assert "[已隐藏]" in summary


@pytest.mark.parametrize(
    ("capabilities", "member_id"),
    [(["planner"], "m1"), (["planner_flow"], None)],
)
def test_doctor_skips_planner_endpoints_without_capability_or_identity(
    fake_host, capabilities, member_id, monkeypatch, capsys,
):
    monkeypatch.setenv("TEST_TOKEN", fake_host.token)
    fake_host.get_results.update({
        "/api/runtime": (200, {"service": "ProofMesh", "capabilities": capabilities}),
        "/api/health": (200, {"ok": True, "role": "prover", "member_id": member_id}),
    })
    with fake_host as host:
        assert cli.main(["doctor", "--url", host.origin, "--proxy", "direct",
                         "--token-env", "TEST_TOKEN"]) == 0
        assert not any(path.startswith("/api/me/") for _, path, _ in host.requests)
        assert "Planner" not in capsys.readouterr().out
