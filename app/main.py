"""教材用リモート接続ポータル（main：脆弱構成）。

社外からリモート接続（VPN 相当）でログインした利用者が、社内のファイル共有を読み書きする最小のデモ。
意図的に次の不備を含む（演習で修正する対象）:
  1. ログインがID・パスワードだけで通り、登録済みのワンタイムパスワード（totp_secret）を照合しない。退職者のアカウントも使える。
  2. 共有フォルダのアクセス権（lab_share_acl）を確かめず、ログインした誰もが全部門の共有を読み書きできる。
  3. （docker-compose.yml / db/init.sql 側）直通ポートの開放、SUPERUSER のDBロール、root で動くコンテナ。
  4. 監査ログは成功したログインだけを記録し、ログインした誰もが保守用APIで全件削除できる。
"""
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from psycopg.rows import dict_row
from pydantic import BaseModel

from totp import verify_totp  # noqa: F401  MFA の部品は用意されているが、ログイン処理から呼ばれていない

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-remote-access-lab"

app = FastAPI(title="Remote Access Demo Portal")


class LoginIn(BaseModel):
    username: str
    password: str
    otp: Optional[str] = None


class FileWriteIn(BaseModel):
    content: str


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def client_ip(request: Request) -> str:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "unknown")


def record_audit(conn, actor: Optional[str], event_kind: str, target_ref: str, decision: str, source_ip: str) -> None:
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO lab_audit_logs (actor_username, event_kind, target_ref, decision, source_ip) VALUES (%s, %s, %s, %s, %s)",
            (actor, event_kind, target_ref, decision, source_ip),
        )
    conn.commit()


def require_session(conn, authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT a.account_id, a.username, a.group_name
            FROM lab_sessions s JOIN lab_accounts a ON a.account_id = s.account_id
            WHERE s.session_token = %s AND s.expires_at > now()
            """,
            (token,),
        )
        row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="authentication_required")
    return row


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_accounts")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": "vulnerable-main", "accounts_seeded": cnt}


@app.post("/remote/login")
def remote_login(body: LoginIn, request: Request):
    with get_conn() as conn:
        with conn.cursor() as cur:
            # 不備：パスワードだけで照合し、account_status（退職者）も otp も確かめない
            cur.execute(
                """
                SELECT account_id, username, group_name
                FROM lab_accounts
                WHERE username = %s AND password_hash = crypt(%s, password_hash)
                """,
                (body.username, body.password),
            )
            account = cur.fetchone()
        if not account:
            # 不備：失敗したログインは記録されない
            raise HTTPException(status_code=401, detail="authentication_failed")
        token = secrets.token_urlsafe(32)
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO lab_sessions (session_token, account_id, expires_at) VALUES (%s, %s, now() + interval '8 hours')",
                (token, account["account_id"]),
            )
        conn.commit()
        record_audit(conn, account["username"], "remote_login", "remote_access", "allowed", client_ip(request))
    return {"session_token": token, "username": account["username"], "group": account["group_name"]}


@app.get("/api/shares")
def list_shares(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_session(conn, authorization)
        with conn.cursor() as cur:
            # 不備：アクセス権に関係なく全共有を返す
            cur.execute("SELECT share_name, description FROM lab_shares ORDER BY share_name")
            shares = cur.fetchall()
    return {"shares": shares}


@app.get("/api/shares/{share_name}/files")
def list_files(share_name: str, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_session(conn, authorization)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT file_id, file_name FROM lab_files WHERE share_name = %s ORDER BY file_id",
                (share_name,),
            )
            files = cur.fetchall()
    return {"share": share_name, "files": files}


@app.get("/api/shares/{share_name}/files/{file_id}")
def read_file(share_name: str, file_id: int, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_session(conn, authorization)
        with conn.cursor() as cur:
            # 不備：アクセス権も、ファイルがその共有に属するかも確かめない
            cur.execute(
                "SELECT file_id, share_name, file_name, content FROM lab_files WHERE file_id = %s",
                (file_id,),
            )
            row = cur.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return row


@app.put("/api/shares/{share_name}/files/{file_id}")
def write_file(share_name: str, file_id: int, body: FileWriteIn, authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        session = require_session(conn, authorization)
        with conn.cursor() as cur:
            # 不備：書き込み権限を確かめず、どの共有のファイルでも上書きできる（ランサムウェアによる暗号化と同じ形の被害が起きうる）
            cur.execute(
                "UPDATE lab_files SET content = %s, updated_by = %s, updated_at = now() WHERE file_id = %s RETURNING file_id",
                (body.content, session["username"], file_id),
            )
            row = cur.fetchone()
        conn.commit()
    if not row:
        raise HTTPException(status_code=404, detail="not_found")
    return {"file_id": row["file_id"], "status": "updated"}


@app.post("/api/maintenance/purge-logs")
def purge_logs(authorization: Optional[str] = Header(default=None)):
    with get_conn() as conn:
        require_session(conn, authorization)
        with conn.cursor() as cur:
            # 不備：ログインした誰もが監査ログを全件削除できる（DBロールにも DELETE 権限がある）
            cur.execute("DELETE FROM lab_audit_logs")
            purged = cur.rowcount
        conn.commit()
    return {"purged": purged}
