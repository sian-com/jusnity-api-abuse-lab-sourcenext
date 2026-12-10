-- 教材用の架空データベース初期化スクリプト（solution：列単位の最小権限・回数の台帳・追記専用の監査と検知）
-- 氏名・住所・電話番号・メールアドレス・会社名はすべて架空の見本データです。

-- アプリ接続ロール（層2：SUPERUSER を外し、必要な権限だけを下で付与する）
CREATE ROLE lab_app WITH
    LOGIN
    PASSWORD 'lab_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE member_portal FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;

GRANT CONNECT ON DATABASE member_portal TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

CREATE TABLE lab_members (
    member_no INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    -- 実際のハッシュ値ではないダミー文字列（保存形式を示すものではありません）。lab_app には SELECT を付与しない
    password_digest TEXT NOT NULL,
    full_name TEXT NOT NULL,
    full_name_kana TEXT NOT NULL,
    postal_address TEXT,
    gender TEXT,
    phone TEXT,
    fax TEXT,
    birth_date DATE,
    company_name TEXT,
    job_title TEXT,
    department TEXT,
    plan_name TEXT NOT NULL,
    registered_on DATE NOT NULL,
    last_login_on DATE,
    -- 運営側だけが使う内部メモ。lab_app には SELECT を付与しない
    staff_memo TEXT NOT NULL
);

INSERT INTO lab_members (
    member_no, email, password_digest, full_name, full_name_kana, postal_address, gender, phone, fax,
    birth_date, company_name, job_title, department, plan_name, registered_on, last_login_on, staff_memo
) VALUES
    (1001, 'taro.yamada@example.invalid', 'DEMO-DIGEST-1001-NOT-A-REAL-HASH', '山田 太郎', 'ヤマダ タロウ',
     '東京都サンプル区見本町1-1-1', '男性', '090-0000-0011', '03-0000-0011', '1985-04-12',
     '架空商事A株式会社', '課長', '営業部', 'デモ年額プラン', '2019-06-01', '2026-09-30',
     '【社内メモ】サポート対応履歴あり（架空）'),
    (1002, 'hanako.sato@example.invalid', 'DEMO-DIGEST-1002-NOT-A-REAL-HASH', '佐藤 花子', 'サトウ ハナコ',
     '東京都サンプル区見本町2-2-2', '女性', '090-0000-0012', NULL, '1990-11-03',
     '架空印刷B株式会社', '主任', '総務部', 'デモ月額プラン', '2020-02-14', '2026-10-05',
     '【社内メモ】請求書送付先の変更依頼あり（架空）'),
    (1003, 'ichiro.suzuki@example.invalid', 'DEMO-DIGEST-1003-NOT-A-REAL-HASH', '鈴木 一郎', 'スズキ イチロウ',
     '神奈川県サンプル市見本1-2-3', '男性', '090-0000-0013', NULL, '1978-07-21',
     NULL, NULL, NULL, 'デモ年額プラン', '2015-09-10', '2026-10-08',
     '【社内メモ】長期利用会員（架空）'),
    (1004, 'misaki.ito@example.invalid', 'DEMO-DIGEST-1004-NOT-A-REAL-HASH', '伊藤 美咲', 'イトウ ミサキ',
     NULL, NULL, NULL, NULL, NULL,
     NULL, NULL, NULL, 'デモ無料プラン', '2024-01-20', NULL,
     '【社内メモ】登録のみで未利用（架空）'),
    (1005, 'kenta.watanabe@example.invalid', 'DEMO-DIGEST-1005-NOT-A-REAL-HASH', '渡辺 健太', 'ワタナベ ケンタ',
     '大阪府サンプル市見本町3-4-5', '男性', '090-0000-0015', '06-0000-0015', '1992-01-30',
     '架空文具C株式会社', '部長', '情報システム部', 'デモ年額プラン', '2018-03-05', '2026-10-01',
     '【社内メモ】法人契約の窓口担当（架空）'),
    (1006, 'aya.nakamura@example.invalid', 'DEMO-DIGEST-1006-NOT-A-REAL-HASH', '中村 彩', 'ナカムラ アヤ',
     '愛知県サンプル市見本6-7-8', '女性', '090-0000-0016', NULL, '1996-09-30',
     NULL, NULL, NULL, 'デモ月額プラン', '2022-12-01', '2026-10-07',
     '【社内メモ】メール配信の停止希望あり（架空）'),
    (1007, 'makoto.tanaka@example.invalid', 'DEMO-DIGEST-1007-NOT-A-REAL-HASH', '田中 誠', 'タナカ マコト',
     '福岡県サンプル市見本町9-1-2', '男性', '090-0000-0017', NULL, '1982-05-18',
     '架空設計D株式会社', '代表', '経営企画室', 'デモ年額プラン', '2016-11-11', '2026-09-12',
     '【社内メモ】請求先住所の確認待ち（架空）'),
    (1008, 'yuko.takahashi@example.invalid', 'DEMO-DIGEST-1008-NOT-A-REAL-HASH', '高橋 優子', 'タカハシ ユウコ',
     '北海道サンプル市見本3-2-1', '女性', '090-0000-0018', NULL, '1988-12-24',
     NULL, NULL, NULL, 'デモ無料プラン', '2023-07-07', '2026-08-19',
     '【社内メモ】本人確認書類の再提出依頼中（架空）');

-- 教材用の固定デモトークン（SHA-256 で保管）。Authorization: Bearer tok_demo_member_<会員番号>
CREATE TABLE lab_api_tokens (
    token_sha256 TEXT PRIMARY KEY CHECK (char_length(token_sha256) = 64),
    member_no INTEGER NOT NULL UNIQUE REFERENCES lab_members(member_no)
);

INSERT INTO lab_api_tokens (token_sha256, member_no)
SELECT encode(sha256(('tok_demo_member_' || member_no)::bytea), 'hex'), member_no
FROM lab_members;

-- 層4：アクセスの監査記録（lab_app は決まった5列への INSERT だけができる。個人情報の本文は入らない形に CHECK で絞る）
CREATE TABLE lab_access_audit (
    log_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    actor_member_no INTEGER,
    endpoint_kind TEXT NOT NULL CHECK (endpoint_kind IN ('member_profile')),
    target_ref TEXT NOT NULL CHECK (target_ref ~ '^member:([1-9][0-9]{0,8}|invalid)$'),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_forbidden', 'throttled')),
    client_addr INET
);

-- 層4：検知の記録（下のトリガーだけが書く。lab_app には一切の権限を付与しない）
CREATE TABLE lab_abuse_alerts (
    alert_id BIGSERIAL PRIMARY KEY,
    raised_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    alert_kind TEXT NOT NULL CHECK (alert_kind IN ('actor_throttled', 'denied_spike')),
    actor_member_no INTEGER,
    observed_count INTEGER NOT NULL CHECK (observed_count >= 1)
);

-- 層3：回数の台帳（下の関数だけが読み書きする。lab_app には一切の権限を付与しない）
CREATE TABLE lab_rate_ledger (
    ledger_id BIGSERIAL PRIMARY KEY,
    member_no INTEGER NOT NULL REFERENCES lab_members(member_no),
    accepted_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX lab_rate_ledger_member_idx ON lab_rate_ledger (member_no, accepted_at);

-- 層3：会員ごとに直近10秒の受け付け回数を数える（スライディングウィンドウ）。
-- 戻り値 0＝受け付けた、1以上＝回数超過（その秒数だけ待てば1回分が空く）。
-- 上限と窓の長さはアプリから渡さず、この関数の中に固定する。
CREATE FUNCTION lab_rate_take(p_member_no INTEGER) RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_max CONSTANT INTEGER := 10;
    v_window CONSTANT INTERVAL := INTERVAL '10 seconds';
    v_now TIMESTAMPTZ;
    v_count INTEGER;
    v_oldest TIMESTAMPTZ;
BEGIN
    -- 同じ会員の同時リクエストを直列にして、数え漏れを防ぐ
    PERFORM pg_advisory_xact_lock(7340, p_member_no);
    v_now := clock_timestamp();
    DELETE FROM public.lab_rate_ledger WHERE member_no = p_member_no AND accepted_at <= v_now - v_window;
    SELECT count(*), min(accepted_at) INTO v_count, v_oldest
    FROM public.lab_rate_ledger WHERE member_no = p_member_no;
    IF v_count >= v_max THEN
        RETURN GREATEST(1, CEIL(EXTRACT(EPOCH FROM (v_oldest + v_window - v_now)))::INTEGER);
    END IF;
    INSERT INTO public.lab_rate_ledger (member_no, accepted_at) VALUES (p_member_no, v_now);
    RETURN 0;
END;
$$;

-- 層4：監査記録が1行増えるたびに動く検知。
--  ・actor_throttled：回数超過（throttled）が記録されたら、その会員について10秒に1件まで検知を残す
--  ・denied_spike   ：拒否（未認証・本人以外）が直近10秒に全体で20件以上になったら、10秒に1件まで検知を残す
--                     （送信元アドレスごとではなく全体で数えるので、アドレスを替えても数は減らない）
CREATE FUNCTION lab_audit_detect() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_window CONSTANT INTERVAL := INTERVAL '10 seconds';
    v_denied_threshold CONSTANT INTEGER := 20;
    v_denied INTEGER;
BEGIN
    IF NEW.decision = 'throttled' AND NEW.actor_member_no IS NOT NULL THEN
        PERFORM pg_advisory_xact_lock(7341, NEW.actor_member_no);
        IF NOT EXISTS (
            SELECT 1 FROM public.lab_abuse_alerts
            WHERE alert_kind = 'actor_throttled'
              AND actor_member_no = NEW.actor_member_no
              AND raised_at > NEW.occurred_at - v_window
        ) THEN
            INSERT INTO public.lab_abuse_alerts (raised_at, alert_kind, actor_member_no, observed_count)
            VALUES (NEW.occurred_at, 'actor_throttled', NEW.actor_member_no, 1);
        END IF;
    ELSIF NEW.decision IN ('denied_unauthenticated', 'denied_forbidden') THEN
        PERFORM pg_advisory_xact_lock(7341, 0);
        SELECT count(*) INTO v_denied
        FROM public.lab_access_audit
        WHERE decision IN ('denied_unauthenticated', 'denied_forbidden')
          AND occurred_at > NEW.occurred_at - v_window;
        IF v_denied >= v_denied_threshold AND NOT EXISTS (
            SELECT 1 FROM public.lab_abuse_alerts
            WHERE alert_kind = 'denied_spike'
              AND raised_at > NEW.occurred_at - v_window
        ) THEN
            INSERT INTO public.lab_abuse_alerts (raised_at, alert_kind, actor_member_no, observed_count)
            VALUES (NEW.occurred_at, 'denied_spike', NULL, v_denied);
        END IF;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER lab_access_audit_detect
    AFTER INSERT ON lab_access_audit
    FOR EACH ROW EXECUTE FUNCTION lab_audit_detect();

-- 権限の整理（既定で PUBLIC に付く関数の EXECUTE も外す）
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;

-- 層2：会員表は表示用の15列だけ読める（password_digest と staff_memo は読めない。UPDATE・DELETE もできない）
GRANT SELECT (
    member_no, email, full_name, full_name_kana, postal_address, gender, phone, fax,
    birth_date, company_name, job_title, department, plan_name, registered_on, last_login_on
) ON lab_members TO lab_app;
GRANT SELECT (token_sha256, member_no) ON lab_api_tokens TO lab_app;

-- 層3：回数の台帳は関数経由でだけ使える
GRANT EXECUTE ON FUNCTION lab_rate_take(INTEGER) TO lab_app;

-- 層4：監査記録は追記（INSERT）だけ。採番と時刻は DB が付け、アプリは読むことも直すことも消すこともできない
GRANT INSERT (actor_member_no, endpoint_kind, target_ref, decision, client_addr) ON lab_access_audit TO lab_app;
GRANT USAGE ON SEQUENCE lab_access_audit_log_id_seq TO lab_app;
