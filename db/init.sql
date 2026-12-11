-- 教材用の架空データベース初期化スクリプト（solution：最小権限・セッショントークンのハッシュ保管・追記専用の監査ログ）
-- 社外からのリモート接続（VPN 相当）で入った利用者が、社内のファイル共有（部門別の共有フォルダ）を読み書きする構成を模した最小のデモ。
-- 氏名・住所・電話・メールはすべて架空データ。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- アプリ接続ロールは SUPERUSER にせず、必要な表・列・操作だけを末尾で許可する
CREATE ROLE lab_app WITH
    LOGIN
    PASSWORD 'lab_app_demo_pass'
    NOSUPERUSER
    NOCREATEDB
    NOCREATEROLE
    NOINHERIT
    NOREPLICATION
    NOBYPASSRLS;

REVOKE ALL ON DATABASE remote_lab FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE remote_lab TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;

-- リモート接続アカウント（solution のログインはパスワード・totp_secret によるワンタイムパスワード・account_status をすべて確かめる）
CREATE TABLE lab_accounts (
    account_id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    group_name TEXT NOT NULL,
    account_status TEXT NOT NULL CHECK (account_status IN ('active', 'retired')),
    password_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL
);

INSERT INTO lab_accounts (account_id, username, display_name, group_name, account_status, password_hash, totp_secret) VALUES
    (1, 'yamada.taro',    '山田 太郎（営業部）',         'staff_sales', 'active',  crypt('demo-pass-yamada',  gen_salt('bf', 8)), 'LABDEMOYAMADA234'),
    (2, 'sato.hanako',    '佐藤 花子（人事部）',         'staff_hr',    'active',  crypt('demo-pass-sato',    gen_salt('bf', 8)), 'LABDEMOSATOHANA2'),
    (3, 'retired.suzuki', '鈴木 一郎（2025年退職）',     'staff_sales', 'retired', crypt('demo-pass-retired', gen_salt('bf', 8)), 'LABDEMORETIRED23'),
    (4, 'vendor.maint',   '高橋 健一（協力会社・保守）', 'vendor',      'active',  crypt('demo-pass-vendor',  gen_salt('bf', 8)), 'LABDEMOVENDOR234');

-- セッショントークンは SHA-256 のハッシュだけを保管する
CREATE TABLE lab_sessions (
    token_sha256 TEXT PRIMARY KEY CHECK (char_length(token_sha256) = 64),
    account_id INTEGER NOT NULL REFERENCES lab_accounts(account_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- 部門別の共有フォルダと、グループごとのアクセス権（solution のアプリはすべての共有操作でこの表を確かめる）
CREATE TABLE lab_shares (
    share_name TEXT PRIMARY KEY,
    description TEXT NOT NULL
);

INSERT INTO lab_shares (share_name, description) VALUES
    ('common', '全社共有'),
    ('sales', '営業部の共有'),
    ('hr_confidential', '人事部の共有（健康情報・福利厚生を含む）');

CREATE TABLE lab_share_acl (
    group_name TEXT NOT NULL,
    share_name TEXT NOT NULL REFERENCES lab_shares(share_name),
    can_read BOOLEAN NOT NULL,
    can_write BOOLEAN NOT NULL,
    PRIMARY KEY (group_name, share_name)
);

INSERT INTO lab_share_acl (group_name, share_name, can_read, can_write) VALUES
    ('staff_sales', 'common', TRUE, TRUE),
    ('staff_sales', 'sales', TRUE, TRUE),
    ('staff_hr', 'common', TRUE, TRUE),
    ('staff_hr', 'hr_confidential', TRUE, TRUE),
    ('vendor', 'common', TRUE, FALSE);

CREATE TABLE lab_files (
    file_id INTEGER PRIMARY KEY,
    share_name TEXT NOT NULL REFERENCES lab_shares(share_name),
    file_name TEXT NOT NULL,
    content TEXT NOT NULL,
    updated_by TEXT NOT NULL DEFAULT 'seed',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_files (file_id, share_name, file_name, content) VALUES
    (101, 'common', 'notice_2026.txt',
     '全社連絡（架空）：来週土曜日に定期メンテナンスを行います。'),
    (201, 'sales', 'partner_contacts.csv',
     E'取引先（架空）,担当者,電話,メール\n架空商事株式会社,伊藤 美咲,090-0000-0031,misaki.ito@example.invalid'),
    (301, 'hr_confidential', 'health_check_2026.csv',
     E'社員番号,氏名,生年月日,住所,電話,健康情報（架空）\nE-0001,山田 太郎,1990-04-01,東京都サンプル区1-2-3,090-0000-0011,要再検査（架空データ）'),
    (302, 'hr_confidential', 'welfare_records.csv',
     E'社員番号,氏名,住所,電話,福利厚生（架空）\nE-0002,佐藤 花子,東京都サンプル区4-5-6,090-0000-0012,社宅入居（架空データ）');

-- バックアップの暗号鍵（アプリから参照する必要のない内部情報。lab_app には権限を与えない）
CREATE TABLE lab_backup_keys (
    key_id INTEGER PRIMARY KEY,
    key_label TEXT NOT NULL,
    key_material TEXT NOT NULL
);

INSERT INTO lab_backup_keys (key_id, key_label, key_material) VALUES
    (1, 'nightly-backup', 'demo-backup-key-not-real-0001');

-- 監査ログ（lab_app は INSERT だけ。参照・更新・削除・TRUNCATE はできない）
CREATE TABLE lab_audit_logs (
    log_id BIGSERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_username TEXT CHECK (actor_username IS NULL OR char_length(actor_username) <= 64),
    event_kind TEXT NOT NULL CHECK (event_kind IN ('remote_login', 'share_list', 'file_list', 'file_read', 'file_write')),
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) <= 160),
    decision TEXT NOT NULL CHECK (decision IN (
        'allowed', 'denied_password', 'denied_mfa', 'denied_disabled', 'denied_unauthenticated', 'denied_forbidden'
    )),
    source_ip TEXT CHECK (source_ip IS NULL OR char_length(source_ip) <= 64)
);

-- 最小権限（ログインの照合・セッション発行・共有の読み書き・監査ログの追記に必要な分だけ）
GRANT SELECT (account_id, username, display_name, group_name, account_status, password_hash, totp_secret) ON lab_accounts TO lab_app;
GRANT SELECT, INSERT ON lab_sessions TO lab_app;
GRANT SELECT ON lab_shares, lab_share_acl TO lab_app;
GRANT SELECT (file_id, share_name, file_name, content, updated_by, updated_at) ON lab_files TO lab_app;
GRANT UPDATE (content, updated_by, updated_at) ON lab_files TO lab_app;
GRANT INSERT ON lab_audit_logs TO lab_app;
GRANT USAGE ON SEQUENCE lab_audit_logs_log_id_seq TO lab_app;
