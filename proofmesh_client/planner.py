"""Planner onboarding guidance and read-only member diagnostics."""

import re
import unicodedata
from datetime import UTC, datetime
from http.client import HTTPException
from urllib.error import HTTPError

STATUS_PATH = "/api/me/planner/status"
FEEDBACK_PATH = "/api/me/feedback"
FEEDBACK_TAB = "/account?tab=feedback"
COOLDOWN_ERROR = "PLANNER_APPLY_COOLDOWN"
AUDIT_STATES = ("none", "provisional", "approved", "revoked")
TICKET_STATES = ("pending", "approved", "rejected", "resolved")
# Keep the Host's credential families in sync with pm-domain/account/tokens.rs.
# Only mask long generic pm_ values so ordinary names such as pm_host stay readable.
TOKEN_PATTERN = re.compile(
    # Mask the whole quoted header, including JSON escapes such as \t and \/.
    r"""["']?authorization["']?\s*[:=]\s*(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')"""
    r"""|(?:bearer|["']?authorization["']?\s*[:=]\s*["']?(?:basic|token|bearer))\s+"""
    r"""["']?[A-Za-z0-9._~+/=-]+["']?"""
    r"|(?:pm[txi]_|pm_(?:device|dev|setup|recovery|web|agent|inst)_|gh[pousr]_|github_pat_)[A-Za-z0-9_-]+"
    r"|pm_[A-Za-z0-9_-]{24,}",
    re.I,
)
# Replies may quote a config snippet, e.g. PROOFMESH_TOKEN=... or JSON
# "access_token": "...". Mask those after headers so token=Bearer ... is safe.
TOKEN_ASSIGNMENT = re.compile(
    r"""token["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;&]+)""",
    re.I,
)


def _cooldown_message(url, value):
    try:
        if type(value) is int:
            until = datetime.fromtimestamp(value, UTC)
        elif isinstance(value, str):
            until = datetime.fromisoformat(value)
            until = until.replace(tzinfo=UTC) if until.tzinfo is None else until.astimezone(UTC)
        else:
            raise ValueError
        ends = until.strftime("%Y-%m-%d %H:%M:%S UTC")
        return f"Planner 申请冷却结束时间 {ends}。可前往 {url + FEEDBACK_TAB} 申诉。"
    except (OSError, OverflowError, ValueError):
        return f"Planner 申请处于冷却期。请在 {url}/account 查看结束时间，或前往 {url + FEEDBACK_TAB} 申诉。"


def onboarding_message(url, cooldown=None):
    if cooldown is not None:
        return _cooldown_message(url, cooldown.get("cooldown_until"))
    return (
        f"Planner，当前账号未获授权。请用同一 GitHub 账号打开 {url}/account，"
        "选择「一键开通 Planner（先通后审）」，再重新运行此命令签发 Planner 凭据。"
        f"如处于冷却期，页面会显示结束时间，申诉入口为 {url + FEEDBACK_TAB}。"
        "若此站尚未提供自助开通，请联系管理员授权。"
    )


def startup_prompt(url, service):
    return f"""
Planner 启动提示词
---------------- Planner 提示词复制开始 ----------------
我已连接 Planner MCP 服务 {service}。请先读取 initialize 指引和 tools/list，再按以下流程协作。
命题已经可以精确写成 Lean 陈述时，使用 Lean 黑板，通过 manage_task(action="create") 建题、
decompose_node 拆题，再用 inspect_task、list_work 和 task_notes 巡检。用 replan_node 重规划，
用 update_node 更新节点指导。开放式探索、寻找反例或人工复核请使用 v4 研究台。
非管理员的建题上限 k 按最近一小时滚动计算，以当前账号配置为准，请从 initialize 指引读取有效配额和剩余次数。
若 result.structuredContent.error 为 PLANNER_TASK_RATE_LIMITED，请停止重试，
告知我 retry_after_seconds 指定的等待时长，
并引导我前往 {url + FEEDBACK_TAB} 提交提额申请。先与我确认要建的课题。
---------------- Planner 提示词复制结束 ----------------"""


def available(runtime):
    capabilities = runtime.get("capabilities")
    return isinstance(capabilities, list) and "planner_flow" in capabilities


def _get(url, path, token, request):
    try:
        result = request(url, path, token)
    except HTTPError as exc:
        exc.close()
        return None, f"HTTP {exc.code}"
    except (OSError, HTTPException, ValueError):
        return None, "连接失败或响应无效"
    if not isinstance(result, dict):
        return None, "响应无效"
    return result, None


def _count(value):
    return str(value) if type(value) is int and 0 <= value <= 2**63 - 1 else "未知"


def _reply_summary(reply, token):
    if not isinstance(reply, str):
        return ""
    # Strip terminal controls and keep the diagnostic on one line.
    reply = "".join(ch if ch.isspace() or not unicodedata.category(ch).startswith("C") else ""
                    for ch in reply)
    reply = TOKEN_PATTERN.sub("[已隐藏]", reply.replace(token, "[已隐藏]"))
    reply = TOKEN_ASSIGNMENT.sub("[已隐藏]", reply)
    return " ".join(reply.split())[:160]


def show_status(url, token, request):
    status, error = _get(url, STATUS_PATH, token, request)
    if error:
        print(f"Planner 状态暂不可用（{error}）。")
    else:
        is_planner = status.get("is_planner")
        role = "已开通" if is_planner is True else "未开通" if is_planner is False else "未知"
        state = status.get("audit_status")
        state = state if state in AUDIT_STATES else "未知"
        used = _count(status.get("used_in_last_hour"))
        limit = _count(status.get("hourly_task_limit"))
        remaining = _count(status.get("remaining_this_hour"))
        print(f"Planner 角色 {role} | 后审 {state} | 近 1 小时已用 {used} / 上限 {limit} | 剩余 {remaining}")
        if state == "revoked" and status.get("cooldown_until") is not None:
            print(_cooldown_message(url, status["cooldown_until"]))

    feedback, error = _get(url, FEEDBACK_PATH, token, request)
    tickets = feedback.get("tickets") if feedback is not None else None
    if not isinstance(tickets, list):
        print(f"反馈工单暂不可用（{error or '响应无效'}）。")
    elif not tickets:
        print("最近反馈工单：无")
    else:
        for ticket in tickets[:3]:
            if not isinstance(ticket, dict):
                continue
            state = ticket.get("status")
            state = state if state in TICKET_STATES else "未知"
            reply = _reply_summary(ticket.get("admin_reply"), token)
            print(f"最近反馈工单：{state} | 管理员回复：{reply or '暂无'}")
