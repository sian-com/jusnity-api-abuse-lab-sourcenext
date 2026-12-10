-- 教材用の架空データベース初期化スクリプト（main：脆弱性のある構成）
-- 氏名・住所・電話番号・メールアドレス・会社名はすべて架空の見本データです。

-- アプリ接続ロール（教材用の課題：過大な権限のまま接続している）
CREATE ROLE lab_app WITH LOGIN PASSWORD 'lab_app_demo_pass' SUPERUSER;

CREATE TABLE lab_members (
    member_no INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    -- 実際のハッシュ値ではないダミー文字列（保存形式を示すものではありません）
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
    -- 運営側だけが使う内部メモ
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

-- アクセスの監査記録（main ではどこからも書き込まれない）
CREATE TABLE lab_access_audit (
    log_id BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    actor_member_no INTEGER,
    endpoint_kind TEXT NOT NULL CHECK (endpoint_kind IN ('member_profile')),
    target_ref TEXT NOT NULL CHECK (target_ref ~ '^member:([1-9][0-9]{0,8}|invalid)$'),
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied_unauthenticated', 'denied_forbidden', 'throttled')),
    client_addr INET
);

-- 検知の記録（main ではどこからも書き込まれない）
CREATE TABLE lab_abuse_alerts (
    alert_id BIGSERIAL PRIMARY KEY,
    raised_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    alert_kind TEXT NOT NULL CHECK (alert_kind IN ('actor_throttled', 'denied_spike')),
    actor_member_no INTEGER,
    observed_count INTEGER NOT NULL CHECK (observed_count >= 1)
);
