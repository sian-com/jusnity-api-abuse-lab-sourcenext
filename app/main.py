import hashlib
import os
from typing import Optional

import psycopg
from psycopg.rows import dict_row
from fastapi import FastAPI, Header, HTTPException

DATABASE_URL = os.environ["DATABASE_URL"]
app = FastAPI(title="Member Portal Demo API", docs_url=None, redoc_url=None, openapi_url=None)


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


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM lab_members")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-member-api-lab", "variant": "vulnerable-main", "members_seeded": cnt}


@app.get("/api/v1/me")
def who_am_i(authorization: Optional[str] = Header(default=None)):
    """ログイン中の会員番号と表示名を返す（トークンを確認している経路）。"""
    with get_conn() as conn:
        member = authenticate_member(conn, authorization)
    if member is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"member_no": member["member_no"], "display_name": member["full_name"]}


@app.get("/api/v1/members/{member_no}")
def get_member_profile(member_no: int):
    """会員情報取得API（マイページの登録情報表示で使う想定の経路）。"""
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM lab_members WHERE member_no = %s", (member_no,))
        row = cur.fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="member_not_found")
    return {"member": row}
