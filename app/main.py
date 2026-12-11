"""教材用リモート接続ポータル（solution：多層修正済み）。

  層1 リモート接続の認証：パスワード＋ワンタイムパスワード（RFC 6238）を必須にし、在籍（active）以外のアカウントを拒否する。
  層2 共有フォルダのアクセス権：すべての共有操作で lab_share_acl を確かめ、ファイルがパスの共有に属することも照合する。
  層3 構成とDB権限：docker-compose.yml / db/init.sql / Dockerfile 側（直通ポート廃止・内部ネットワーク・最小権限・非 root）。
  層4 監査ログの保全：ログインの成否と共有操作の許可・拒否を秘密情報なしで追記し、削除用の保守APIを廃止する。
"""
import hashlib
import logging
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from totp import verify_totp

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-access-lab"
NO_STORE = {"Cache-Control": "no-store"}
MAX_INT32 = 2147483647
DUMMY_BCRYPT_HASH = "$2a$08$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
DUMMY_TOTP_SECRET = "LABDEMODUMMYSECR"

logger = logging.getLogger("lab_app")
app = FastAPI(title="Remote Access Demo Portal", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    otp: Optional[str] = Field(default=None, max_length=12)


class FileWriteIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    content: str = Field(max_length=20000)


@app.middleware("http")
async def no_store_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith(("/remote/", "/api/")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    # 監査ログの書き込みに失敗したときも含め、証跡が欠けたまま処理を続けない（fail-closed）
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def client_ip(request: Request) -> str:
    ip = request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")
    return ip[:64]


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def record_audit(conn, actor: Optional[str], event_kind: str, target_ref: str, decision: str, request: Request) -> None:
    """パスワード・ワンタイムパスワード・トークン・ファイルの中身は記録しない。呼び出し側の変更と同じトランザクションで確定する。"""
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO lab_audit_logs (actor_username, event_kind, target_ref, decision, source_ip) VALUES (%s, %s, %s, %s, %s)",
            (actor[:64] if actor else None, event_kind, target_ref[:160], decision, client_ip(request)),
        )
    conn.commit()


def authenticate(conn, authorization: Optional[str]) -> Optional[dict]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.account_id, a.username, a.group_name
            FROM lab_sessions s JOIN lab_accounts a ON a.account_id = s.account_id
            WHERE s.token_sha256 = %s AND s.expires_at > now() AND a.account_status = 'active'
            """,
            (token_hash(token),),
        )
        return cur.fetchone()


def require_member(conn, authorization: Optional[str], event_kind: str, target_ref: str, request: Request) -> dict:
    member = authenticate(conn, authorization)
    if not member:
        record_audit(conn, None, event_kind, target_ref, "denied_unauthenticated", request)
        raise HTTPException(status_code=401, detail="authentication_required", headers=NO_STORE)
    return member


def share_acl(conn, group_name: str, share_name: str) -> tuple[bool, bool]:
    with conn.cursor() as cur:
        cur.execute(
            "SELECT can_read, can_write FROM lab_share_acl WHERE group_name = %s AND share_name = %s",
            (group_name, share_name),
        )
        row = cur.fetchone()
    if not row:
        return False, False
    return bool(row["can_read"]), bool(row["can_write"])


def deny_forbidden(conn, member: dict, event_kind: str, target_ref: str, request: Request):
    record_audit(conn, member["username"], event_kind, target_ref, "denied_forbidden", request)
    # 権限なし・共有違い・存在しないファイルを同じ応答にして、存在の有無を推測させない
    raise HTTPException(status_code=403, detail="forbidden", headers=NO_STORE)


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_accounts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "hardened-solution", "accounts_seeded": cnt}


@app.post("/remote/login")
def remote_login(body: LoginIn, request: Request):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT account_id, username, group_name, account_status, totp_secret,
                       (password_hash = crypt(%s, password_hash)) AS password_ok
                FROM lab_accounts
                WHERE username = %s
                """,
                (body.password, body.username),
            )
            account = cur.fetchone()

        if not account:
            # アカウントが存在しない場合でも bcrypt と TOTP の計算を実行し、処理時間差を抑える
            with conn.cursor() as cur:
                cur.execute("SELECT crypt(%s, %s)", (body.password, DUMMY_BCRYPT_HASH))
        otp_ok = verify_totp(account["totp_secret"] if account else DUMMY_TOTP_SECRET, body.otp)

        if not account or not account["password_ok"]:
            decision = "denied_password"
        elif account["account_status"] != "active":
            decision = "denied_disabled"
        elif not otp_ok:
            decision = "denied_mfa"
        else:
            decision = "allowed"

        if decision != "allowed":
            record_audit(conn, body.username, "remote_login", "remote_access", decision, request)
            # どの段階で失敗したかは応答で区別しない（アカウントの有無・状態を推測させない）
            raise HTTPException(status_code=401, detail="authentication_failed", headers=NO_STORE)

        token = secrets.token_urlsafe(32)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO lab_sessions (token_sha256, account_id, expires_at) VALUES (%s, %s, now() + interval '8 hours')",
                (token_hash(token), account["account_id"]),
            )
        record_audit(conn, account["username"], "remote_login", "remote_access", "allowed", request)
    return {"session_token": token, "username": account["username"], "group": account["group_name"]}


@app.get("/api/shares")
def list_shares(request: Request, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        member = require_member(conn, authorization, "share_list", "shares", request)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.share_name, s.description
                FROM lab_shares s JOIN lab_share_acl acl ON acl.share_name = s.share_name
                WHERE acl.group_name = %s AND acl.can_read
                ORDER BY s.share_name
                """,
                (member["group_name"],),
            )
            shares = cur.fetchall()
        record_audit(conn, member["username"], "share_list", "shares", "allowed", request)
    return {"shares": shares}


@app.get("/api/shares/{share_name}/files")
def list_files(share_name: str, request: Request, authorization: Optional[str] = Header(default=None)):
    target = f"share:{share_name[:64]}"
    with get_conn() as conn:
        member = require_member(conn, authorization, "file_list", target, request)
        can_read, _ = share_acl(conn, member["group_name"], share_name)
        if not can_read:
            deny_forbidden(conn, member, "file_list", target, request)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT file_id, file_name FROM lab_files WHERE share_name = %s ORDER BY file_id",
                (share_name,),
            )
            files = cur.fetchall()
        record_audit(conn, member["username"], "file_list", target, "allowed", request)
    return {"share": share_name, "files": files}


@app.get("/api/shares/{share_name}/files/{file_id}")
def read_file(share_name: str, file_id: int, request: Request, authorization: Optional[str] = Header(default=None)):
    target = f"share:{share_name[:64]}:file:{file_id}"
    with get_conn() as conn:
        member = require_member(conn, authorization, "file_read", target, request)
        can_read, _ = share_acl(conn, member["group_name"], share_name)
        if not can_read or file_id < 1 or file_id > MAX_INT32:
            deny_forbidden(conn, member, "file_read", target, request)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT file_id, share_name, file_name, content FROM lab_files WHERE file_id = %s AND share_name = %s",
                (file_id, share_name),
            )
            row = cur.fetchone()
        if not row:
            deny_forbidden(conn, member, "file_read", target, request)
        record_audit(conn, member["username"], "file_read", target, "allowed", request)
    return row


@app.put("/api/shares/{share_name}/files/{file_id}")
def write_file(share_name: str, file_id: int, body: FileWriteIn, request: Request, authorization: Optional[str] = Header(default=None)):
    target = f"share:{share_name[:64]}:file:{file_id}"
    with get_conn() as conn:
        member = require_member(conn, authorization, "file_write", target, request)
        _, can_write = share_acl(conn, member["group_name"], share_name)
        if not can_write or file_id < 1 or file_id > MAX_INT32:
            deny_forbidden(conn, member, "file_write", target, request)
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE lab_files SET content = %s, updated_by = %s, updated_at = now()
                WHERE file_id = %s AND share_name = %s
                RETURNING file_id
                """,
                (body.content, member["username"], file_id, share_name),
            )
            row = cur.fetchone()
        if not row:
            conn.rollback()
            deny_forbidden(conn, member, "file_write", target, request)
        # 上書きと監査ログを同じトランザクションで確定する（ログが書けなければ上書きも残らない）
        record_audit(conn, member["username"], "file_write", target, "allowed", request)
    return {"file_id": row["file_id"], "status": "updated"}


# 監査ログを削除する保守API（POST /api/maintenance/purge-logs）は廃止した。
# 保管期間を過ぎたログの整理は、アプリではなくDB管理者が別の権限で行う。
