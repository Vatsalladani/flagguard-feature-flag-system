-- FlagGuard: Feature Flag & Rollout Management System
-- Complete PostgreSQL DDL Schema (Production Grade)

-- Enable UUID extension if UUIDs are used
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. USERS TABLE
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    full_name VARCHAR(120) NOT NULL,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'developer' CHECK (role IN ('admin', 'developer')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role);

-- 2. PROJECTS TABLE
CREATE TABLE IF NOT EXISTS projects (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    environment VARCHAR(20) NOT NULL DEFAULT 'dev' CHECK (environment IN ('dev', 'prod')),
    api_key VARCHAR(64) NOT NULL UNIQUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_projects_user_id ON projects(user_id);
CREATE INDEX IF NOT EXISTS idx_projects_api_key ON projects(api_key);

-- 3. FEATURE FLAGS TABLE
CREATE TABLE IF NOT EXISTS feature_flags (
    id SERIAL PRIMARY KEY,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    flag_key VARCHAR(100) NOT NULL,
    description TEXT,
    is_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    rollout_percentage INTEGER NOT NULL DEFAULT 0 CHECK (rollout_percentage >= 0 AND rollout_percentage <= 100),
    start_time TIMESTAMP WITH TIME ZONE NULL,
    end_time TIMESTAMP WITH TIME ZONE NULL,
    error_threshold INTEGER NOT NULL DEFAULT 5 CHECK (error_threshold >= 1),
    auto_disabled BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_project_flag_key UNIQUE (project_id, flag_key)
);

CREATE INDEX IF NOT EXISTS idx_feature_flags_project_id ON feature_flags(project_id);
CREATE INDEX IF NOT EXISTS idx_feature_flags_flag_key ON feature_flags(flag_key);
CREATE INDEX IF NOT EXISTS idx_feature_flags_enabled ON feature_flags(is_enabled);

-- 4. FLAG ERRORS TABLE
-- Optimized for fast 1-minute time window auto-kill switch queries
CREATE TABLE IF NOT EXISTS flag_errors (
    id SERIAL PRIMARY KEY,
    flag_id INTEGER NOT NULL REFERENCES feature_flags(id) ON DELETE CASCADE,
    error_message TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_flag_errors_flag_id ON flag_errors(flag_id);
CREATE INDEX IF NOT EXISTS idx_flag_errors_created_at ON flag_errors(created_at);
-- Composite index for fast 1-minute window counting
CREATE INDEX IF NOT EXISTS idx_flag_errors_flag_window ON flag_errors(flag_id, created_at DESC);

-- 5. AUDIT LOGS TABLE
CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
    action VARCHAR(100) NOT NULL,
    details TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_project_id ON audit_logs(project_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);

-- 6. DEFAULT SEED DATA
-- Default Admin: admin@flagguard.io / Admin@123
-- Bcrypt hash for 'Admin@123'
INSERT INTO users (full_name, email, password_hash, role, is_active)
VALUES (
    'System Admin',
    'admin@flagguard.io',
    '$2b$12$e68Y2kH9Y5JpI7h3n02Zfe7nB0l9.bO1lq82tF1/2U6o56Osl8QO2',
    'admin',
    TRUE
)
ON CONFLICT (email) DO NOTHING;
