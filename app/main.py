import hashlib
import ipaddress
import logging
import os
import re
from datetime import date
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

DATABASE_URL = os.environ["DATABASE_URL"]
logger = logging.getLogger("lab_app")
app = FastAPI(title="Member Portal Demo API", docs_url=None, redoc_url=None, openapi_url=None)

# 会員番号として受け付ける形（先頭が0でない1〜9桁の数字）。これ以外は「invalid」として扱う
MEMBER_REF_RE = re.compile(r"[1-9][0-9]{0,8}")
NO_STORE = {"Cache-Control": "no-store"}


class MemberProfileOut(BaseModel):
    """層2：本人に返してよい表示用の15項目。ここに無い列（password_digest・staff_memo）は返さない。"""

    model_config = ConfigDict(extra="forbid")
    member_no: int
    email: str
    full_name: str
    full_name_kana: str
    postal_address: Optional[str]
    gender: Optional[str]
    phone: Optional[str]
    fax: Optional[str]
    birth_date: Optional[date]
    company_name: Optional[str]
    job_title: Optional[str]
    department: Optional[str]
    plan_name: str
    registered_on: date
    last_login_on: Optional[date]


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    # DB の失敗（監査記録を書けない場合を含む）は中身を返さず 500 で止める
    logger.error("Database operation error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"}, headers=NO_STORE)


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def authenticate_member(conn: psycopg.Connection, authorization: Optional[str]) -> Optional[dict]:
    """Authorization: Bearer <デモトークン> から会員を特定する（見つからなければ None）。"""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT m.member_no, m.full_name
            FROM lab_api_tokens t
            JOIN lab_members m ON m.member_no = t.member_no
            WHERE t.token_sha256 = %s
            """,
            (token_hash,),
        )
        return cur.fetchone()


def gateway_client_addr(request: Request) -> Optional[str]:
    """監査記録に残す送信元。gateway が上書きする X-Real-IP だけを使い、
    呼び出し元が自由に書ける X-Forwarded-For は使わない。"""
    raw = request.headers.get("x-real-ip") or (request.client.host if request.client else None)
    try:
        return str(ipaddress.ip_address(raw)) if raw else None
    except ValueError:
        return None


def take_rate_slot(conn: psycopg.Connection, member_no: int) -> int:
    """層3：会員ごとの回数制限（10秒に10回）。0＝受け付け、1以上＝待つべき秒数。"""
    with conn.cursor() as cur:
        cur.execute("SELECT lab_rate_take(%s) AS retry_after", (member_no,))
        retry_after = cur.fetchone()["retry_after"]
    conn.commit()
    return int(retry_after)


def record_audit(
    conn: psycopg.Connection,
    actor_member_no: Optional[int],
    target_ref: str,
    decision: str,
    client_addr: Optional[str],
) -> None:
    """層4：監査記録を1行足す（検知は DB 側のトリガーが行う）。書けなければ例外で 500 になる。"""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO lab_access_audit (actor_member_no, endpoint_kind, target_ref, decision, client_addr)
            VALUES (%s, 'member_profile', %s, %s, %s)
            """,
            (actor_member_no, target_ref, decision, client_addr),
        )
    conn.commit()


def fetch_profile(conn: psycopg.Connection, member_no: int) -> Optional[dict]:
    """層2：表示用の15列だけを名指しで読む（SELECT * を使わない）。"""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT member_no, email, full_name, full_name_kana, postal_address, gender, phone, fax,
                   birth_date, company_name, job_title, department, plan_name, registered_on, last_login_on
            FROM lab_members
            WHERE member_no = %s
            """,
            (member_no,),
        )
        row = cur.fetchone()
    conn.commit()
    return MemberProfileOut(**row).model_dump(mode="json") if row else None


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-member-api-lab", "variant": "hardened-solution", "members_seeded": cnt}


@app.get("/api/v1/me")
def who_am_i(authorization: Optional[str] = Header(default=None)):
    """ログイン中の会員番号と表示名を返す（トークンを確認している経路）。"""
    with get_conn() as conn:
        member = authenticate_member(conn, authorization)
    if member is None:
        raise HTTPException(status_code=401, detail="authentication_required", headers=NO_STORE)
    return JSONResponse(
        content={"member_no": member["member_no"], "display_name": member["full_name"]}, headers=NO_STORE
    )


@app.get("/api/v1/members/{member_ref}")
def get_member_profile(member_ref: str, request: Request, authorization: Optional[str] = Header(default=None)):
    """会員情報取得API（マイページの登録情報表示で使う想定の経路）。

    判定の順番：認証（層1）→ 回数制限（層3）→ 本人照合（層1）→ 表示用の項目だけ取得（層2）。
    どの結果も、応答を返す前に監査記録へ残す（層4）。
    """
    target_no = int(member_ref) if MEMBER_REF_RE.fullmatch(member_ref) else None
    # 監査記録には入力の原文を入れない（会員番号として読める場合だけ番号を残す）
    target_ref = f"member:{target_no}" if target_no is not None else "member:invalid"
    client_addr = gateway_client_addr(request)

    with get_conn() as conn:
        member = authenticate_member(conn, authorization)
        conn.commit()
        if member is None:
            record_audit(conn, None, target_ref, "denied_unauthenticated", client_addr)
            return JSONResponse(
                status_code=401,
                content={"detail": "authentication_required"},
                headers={**NO_STORE, "WWW-Authenticate": "Bearer"},
            )
        actor_no = member["member_no"]

        retry_after = take_rate_slot(conn, actor_no)
        if retry_after > 0:
            record_audit(conn, actor_no, target_ref, "throttled", client_addr)
            return JSONResponse(
                status_code=429,
                content={"detail": "rate_limited"},
                headers={**NO_STORE, "Retry-After": str(retry_after)},
            )

        # 本人以外の番号・存在しない番号・数字でない値は、区別のつかない同じ 403 で返す
        if target_no is None or target_no != actor_no:
            record_audit(conn, actor_no, target_ref, "denied_forbidden", client_addr)
            return JSONResponse(status_code=403, content={"detail": "forbidden"}, headers=NO_STORE)

        profile = fetch_profile(conn, actor_no)
        if profile is None:
            record_audit(conn, actor_no, target_ref, "denied_forbidden", client_addr)
            return JSONResponse(status_code=403, content={"detail": "forbidden"}, headers=NO_STORE)

        record_audit(conn, actor_no, target_ref, "allowed", client_addr)
        return JSONResponse(content={"member": profile}, headers=NO_STORE)
