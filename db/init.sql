-- 教材用の架空データベース初期化スクリプト（main：脆弱構成）
-- 社外からのリモート接続（VPN 相当）で入った利用者が、社内のファイル共有（部門別の共有フォルダ）を読み書きする構成を模した最小のデモ。
-- 氏名・住所・電話・メールはすべて架空データ。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 設定不備：アプリ接続ロールが SUPERUSER（侵入されたアプリからDB全体・監査ログ・バックアップ鍵まで操作できる）
CREATE ROLE lab_app WITH LOGIN SUPERUSER PASSWORD 'lab_app_demo_pass';

-- リモート接続アカウント（totp_secret は登録済みだが、main のログイン処理では照合されない）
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

CREATE TABLE lab_sessions (
    session_token TEXT PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES lab_accounts(account_id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- 部門別の共有フォルダと、グループごとのアクセス権（表はあるが main のアプリは参照しない）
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

-- バックアップの暗号鍵（アプリから参照する必要のない内部情報）
CREATE TABLE lab_backup_keys (
    key_id INTEGER PRIMARY KEY,
    key_label TEXT NOT NULL,
    key_material TEXT NOT NULL
);

INSERT INTO lab_backup_keys (key_id, key_label, key_material) VALUES
    (1, 'nightly-backup', 'demo-backup-key-not-real-0001');

-- 監査ログ（main では成功したログインしか記録されず、アプリから削除もできる）
CREATE TABLE lab_audit_logs (
    log_id BIGSERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_username TEXT,
    event_kind TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    source_ip TEXT
);
