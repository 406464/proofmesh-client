"""On-demand, task-scoped Lean cache restore. No builds or background work."""

import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import sys
from tarfile import TarError
import tempfile
from urllib.parse import urlencode
import zlib

from .. import network, stdio
from ..validation import validate_host_url
from . import archive
from .download import MAX_ASSET, CacheError, TicketRejected, check_url, download, host_json

API = "/api/olean-cache/snapshots"
SLICES = ("base", "frozen-ancestors", "allowlist")
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
SHA = re.compile(r"[0-9a-f]{64}")
MANIFEST = "olean-manifest.v1.json"
LAYOUT = "single-olean-v1"


def add_commands(parser):
    actions = parser.add_subparsers(dest="action", required=True)
    listing = actions.add_parser("list", help="列出有权访问的快照", allow_abbrev=False)
    pull = actions.add_parser("pull", help="拉取指定任务的快照", allow_abbrev=False)
    for action in (listing, pull):
        action.add_argument("--url", default=os.getenv("PROOFMESH_URL"), help="Host 根地址，默认使用 PROOFMESH_URL")
        action.add_argument("--task", help="任务编号。省略时 pull 只能选公共基座")
        action.add_argument("--proxy", help="auto、direct、system 或 HTTP 代理")
        stdio.add_credentials(action)
    listing.add_argument("--project")
    pull.add_argument("--snapshot", help="快照 ID，默认选取最高合并版本")
    pull.add_argument("--slice", choices=SLICES)
    pull.add_argument("--into", type=Path, default=Path("."), help="已有 Lake 工程目录")
    pull.add_argument("--force-toolchain", action="store_true", help="允许指纹不匹配，仅保存分片，不安装")


def _metadata(row):
    if (not isinstance(row, dict) or not ID.fullmatch(row["snapshot_id"]) or row["slice"] not in SLICES
            or not re.fullmatch(r"[A-Za-z0-9_.+:/-]{1,256}", row["toolchain"])
            or not SHA.fullmatch(row["lake_manifest_sha256"]) or not SHA.fullmatch(row["env_fingerprint_sha256"])
            or type(row["merge_version"]) is not int or row["merge_version"] < 0
            or type(row["module_count"]) is not int or not 0 < row["module_count"] <= 100000
            or type(row["total_bytes"]) is not int or not 0 < row["total_bytes"] <= archive.MAX_EXPANDED):
        raise CacheError("快照元数据无效")
    return {k: row[k] for k in (
        "snapshot_id", "task_id", "project_id", "scope_kind", "merge_version", "slice", "toolchain",
        "lake_manifest_sha256", "env_fingerprint_sha256", "module_count", "total_bytes", "visibility", "access_policy"
    )}


def _select(rows, args):
    if args.task is None:
        # An unscoped list can also include private tasks and project snapshots.
        # Do not select those even when they have the same slice name.
        rows = [s for s in rows if s["scope_kind"] == "base" and s["task_id"] is None
                and s["project_id"] is None and s["visibility"] == "public" and s["slice"] == "base"]
    matches = [s for s in rows if (args.snapshot is None or s["snapshot_id"] == args.snapshot)
               and (args.slice is None or s["slice"] == args.slice)]
    if not matches:
        raise CacheError("没有匹配的授权快照，请用 olean list 核对任务、切片和权限")
    latest = max(s["merge_version"] for s in matches)
    selected = [s for s in matches if s["merge_version"] == latest]
    if len(selected) != 1:
        raise CacheError("匹配到多个同版本快照，请指定 --snapshot")
    return selected[0]


def _assets(grant, selected):
    if _metadata(grant) != selected:
        raise CacheError("签发结果与所选快照不一致，请重新查询")
    assets = grant["assets"]
    if not isinstance(assets, list) or not 1 <= len(assets) <= 64:
        raise CacheError("缺少分片清单")
    names, ids = set(), set()
    for asset in assets:
        name = asset["asset_name"]
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", name)
                or (name != MANIFEST and not name.endswith(".olean.tar.gz"))
                or archive.DEVICE.fullmatch(name.split(".")[0])
                or name.lower() in names or asset["asset_id"] in ids
                or type(asset["asset_id"]) is not int or asset["asset_id"] <= 0
                or type(asset["size_bytes"]) is not int or not 0 < asset["size_bytes"] <= MAX_ASSET
                or not SHA.fullmatch(asset["sha256"])):
            raise CacheError("分片清单无效或重复")
        names.add(name.lower())
        ids.add(asset["asset_id"])
        check_url(asset["url"])
    if not names - {MANIFEST} or sum(a["size_bytes"] for a in assets) != selected["total_bytes"]:
        raise CacheError("分片总大小与快照不符")
    return assets


def _fingerprints(root, selected, force=False):
    try:
        for name in ("lean-toolchain", "lake-manifest.json"):
            if not archive.exists(root / name):
                raise FileNotFoundError
        with (root / "lean-toolchain").open("rb") as src:
            compiler = src.read(1025)
        with (root / "lake-manifest.json").open("rb") as src:
            digest = hashlib.file_digest(src, "sha256").hexdigest()
        matches = (len(compiler) <= 1024 and compiler.strip() == selected["toolchain"].encode()
                   and digest == selected["lake_manifest_sha256"])
    except FileNotFoundError:
        matches = False
    if not matches:
        message = (f"项目指纹不匹配，需 lean-toolchain {selected['toolchain']}，"
                   f"lake-manifest.json SHA-256 {selected['lake_manifest_sha256']}")
        if not force:
            raise CacheError(message)
        print(message, file=sys.stderr)


def _manifest(path, selected, assets, *, download_only):
    """Require the trusted exporter's single-file layout before updating Lake."""
    if not any(a["asset_name"] == MANIFEST for a in assets):
        if download_only:
            return None
        raise CacheError("缺少 v1 模块清单，不能安装。请重新导出，或用 --force-toolchain 仅下载")
    with path.open(encoding="utf-8") as source:
        doc = json.load(source)
    if (not isinstance(doc, dict) or doc["schema_version"] != 1 or doc["lean_toolchain"] != selected["toolchain"]
            or (selected["task_id"] is not None and doc["task_id"] != selected["task_id"])
            or any(doc[k] != selected[k] for k in ("merge_version", "lake_manifest_sha256",
                                                    "env_fingerprint_sha256", "slice", "module_count"))):
        raise CacheError("清单版本或环境与快照不符")
    if doc.get("artifact_layout") != LAYOUT and not (download_only and "artifact_layout" not in doc):
        raise CacheError("需要 single-olean-v1 单文件模块清单，不能安装。请重新导出或在完整工程中构建")

    def shards(items):
        return sorted((a["asset_name"], a["size_bytes"], a["sha256"]) for a in items)

    if shards(doc["shards"]) != shards(a for a in assets if a["asset_name"] != MANIFEST):
        raise CacheError("清单中的分片与授权不符")
    modules = {}
    for m in doc["modules"]:
        key = m["path"]
        if (key in modules or not isinstance(m["module_name"], str)
                or key != m["module_name"].replace(".", "/") + ".olean"
                or not SHA.fullmatch(m["olean_sha256"]) or type(m["size_bytes"]) is not int):
            raise CacheError("模块清单无效或重复")
        modules[key] = (m["size_bytes"], m["olean_sha256"])
    if len(modules) != selected["module_count"]:
        raise CacheError("清单模块数不符")
    return modules


def _download_assets(opener, saved, grant_url, token, selected):
    def issue():
        assets = _assets(host_json(grant_url, token, grant=True), selected)
        # Reordering is harmless. Pin the entire inventory, including the
        # manifest and any assets already verified, while allowing URL rotation.
        return {(a["asset_id"], a["asset_name"], a["size_bytes"], a["sha256"]): a for a in assets}

    original = current = issue()
    for key, asset in original.items():
        dest = saved / asset["asset_name"]
        try:
            download(opener, current[key], dest)
        except TicketRejected:
            if selected["visibility"] != "private":
                raise
            current = issue()
            if current.keys() != original.keys():
                raise CacheError("续签时快照分片清单发生变化，已停止下载")
            # One retry per asset. A second rejection or a denied grant
            # aborts the pull. Subsequent assets use the refreshed links.
            download(opener, current[key], dest)
    return list(original.values())


def _pull(args, token, mode, selected):
    root = archive.directory(args.into.expanduser().absolute())
    _fingerprints(root, selected, args.force_toolchain)
    grant_url = args.url + API + "/" + selected["snapshot_id"] + "/grant"
    opener = network.build_proxy_opener(mode, (stdio.NoRedirect(),))
    with tempfile.TemporaryDirectory(prefix=".pm-olean-", dir=root) as work:
        stage = Path(work)
        saved = archive.directory(stage / "assets", create=True)
        assets = _download_assets(opener, saved, grant_url, token, selected)
        shards = [saved / item["asset_name"] for item in assets if item["asset_name"] != MANIFEST]
        expected = _manifest(saved / MANIFEST, selected, assets, download_only=args.force_toolchain)
        files = archive.unpack(shards, stage, selected["module_count"], expected)
        if args.force_toolchain:
            target = root / (stage.name + "-download")
            saved.rename(target)
            print(f"仅下载并校验，未写入 Lake 缓存。分片目录 {target.name}")
            return
        _fingerprints(root, selected)
        archive.install(root, files, stage)
    print(f"已安装 {selected['snapshot_id']} 的 {selected['module_count']} 个模块至 {archive.LEAN}")


def run(args):
    if not args.url:
        raise CacheError("请指定 --url 或设置 PROOFMESH_URL")
    if args.action == "pull" and args.task is None and not (args.slice == "base" or args.snapshot):
        raise CacheError("请指定 --task，拉取公共基座可单独指定 --slice base 或 --snapshot")
    validate_host_url(args.url, secure_for="olean")
    args.url = args.url.rstrip("/")
    token = stdio.credential(args)
    if not token or not token.isascii() or not token.isprintable() or " " in token:
        raise CacheError("请先登录，并通过 --token-file 或 PROOFMESH_TOKEN 提供成员凭据")
    selection = stdio.configure_network(args.url, args.proxy, quiet=True)
    filters = {key: val for key, val in (("task_id", args.task), ("project_id", getattr(args, "project", None)))
               if val is not None}
    if "" in filters.values():
        raise CacheError("任务或项目编号不能为空")
    try:
        body = host_json(args.url + API + ("?" + urlencode(filters) if filters else ""), token)
        if not isinstance(body["snapshots"], list):
            raise CacheError("快照列表格式无效")
        rows = [_metadata(row) for row in body["snapshots"]]
        if (any(row[k] != v for row in rows for k, v in filters.items())
                or len({row["snapshot_id"] for row in rows}) != len(rows)):
            raise CacheError("快照重复或超出查询范围")
        if args.action == "list":
            print("snapshot_id\tmerge_version\ttoolchain\tmodule_count\ttotal_bytes\tslice")
            for row in rows:
                print(*(row[k] for k in ("snapshot_id", "merge_version", "toolchain",
                                         "module_count", "total_bytes", "slice")), sep="\t")
        else:
            _pull(args, token, selection.effective, _select(rows, args))
        return 0
    except CacheError:
        raise
    except (HTTPException, OSError, EOFError, TarError, zlib.error, KeyError,
            TypeError, ValueError, OverflowError, RecursionError):
        raise CacheError("缓存请求或文件处理失败，请核对网络、快照格式和 Lake 目录权限") from None
