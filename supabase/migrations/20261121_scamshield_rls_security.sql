-- ==============================================================================
-- SCAMSHIELD AI: POSTGRESQL & SUPABASE ROW LEVEL SECURITY (RLS) MIGRATION
-- Migration Name: 20261121_scamshield_rls_security.sql
-- Purpose: Locks down database tables and evidence storage with Zero-Trust RLS.
-- ==============================================================================

-- 1. EXTENSIONS
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 2. USERS TABLE
CREATE TABLE IF NOT EXISTS public.users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now()),
    last_login TIMESTAMPTZ,
    is_active BOOLEAN NOT NULL DEFAULT true
);

-- 3. SCANS TABLE (Multi-tenant isolated by user_id)
CREATE TABLE IF NOT EXISTS public.scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES public.users(id) ON DELETE CASCADE,
    modality TEXT NOT NULL,
    content_preview TEXT NOT NULL,
    risk_score NUMERIC(5,2) NOT NULL,
    risk_level TEXT NOT NULL,
    indicators_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidences_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    explanation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now()),
    client_ip_hash TEXT NOT NULL
);

-- 4. AUDIT LOGS TABLE
CREATE TABLE IF NOT EXISTS public.audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES public.users(id) ON DELETE SET NULL,
    action TEXT NOT NULL,
    ip_hash TEXT NOT NULL,
    status_code INTEGER DEFAULT 200,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now()),
    metadata_json JSONB DEFAULT '{}'::jsonb
);

-- Indices for high performance
CREATE INDEX IF NOT EXISTS idx_scans_user_id ON public.scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON public.scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON public.audit_logs(timestamp DESC);

-- ==============================================================================
-- 5. ENABLE ROW LEVEL SECURITY (RLS) ON ALL TABLES
-- ==============================================================================
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;

-- ==============================================================================
-- 6. USERS TABLE RLS POLICIES
-- ==============================================================================
-- Policy: Users can view only their own user profile
CREATE POLICY "Users can view own profile"
    ON public.users
    FOR SELECT
    USING (auth.uid() = id);

-- Policy: Users can update only their own profile
CREATE POLICY "Users can update own profile"
    ON public.users
    FOR UPDATE
    USING (auth.uid() = id)
    WITH CHECK (auth.uid() = id);

-- Policy: Admin role can view all users
CREATE POLICY "Admins can view all users"
    ON public.users
    FOR ALL
    USING ((auth.jwt() ->> 'role') = 'admin');

-- ==============================================================================
-- 7. SCANS TABLE RLS POLICIES (Strict Tenant Isolation)
-- ==============================================================================
-- Policy: Users can query only their own forensic scans
CREATE POLICY "Users can query only own scans"
    ON public.scans
    FOR SELECT
    USING (auth.uid() = user_id);

-- Policy: Users can insert scans strictly mapped to their own authenticated UID
CREATE POLICY "Users can insert only own scans"
    ON public.scans
    FOR INSERT
    WITH CHECK (auth.uid() = user_id);

-- Policy: Users can delete their own scans (DPDP Act Right to Erasure)
CREATE POLICY "Users can delete only own scans"
    ON public.scans
    FOR DELETE
    USING (auth.uid() = user_id);

-- Policy: Admins can view all scans for threat telemetry
CREATE POLICY "Admins can view all scans"
    ON public.scans
    FOR SELECT
    USING ((auth.jwt() ->> 'role') = 'admin');

-- ==============================================================================
-- 8. AUDIT LOGS RLS POLICIES
-- ==============================================================================
-- Policy: Only Admins can inspect audit trails
CREATE POLICY "Admins can view audit logs"
    ON public.audit_logs
    FOR SELECT
    USING ((auth.jwt() ->> 'role') = 'admin');

-- Policy: Server-side insertion of audit events
CREATE POLICY "Allow server insertion into audit logs"
    ON public.audit_logs
    FOR INSERT
    WITH CHECK (true);

-- ==============================================================================
-- 9. SECURE STORAGE BUCKET CONFIGURATION (Supabase Storage)
-- ==============================================================================
-- Create private storage bucket for uploaded screenshots
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
    'scamshield-evidence',
    'scamshield-evidence',
    false, -- Private: zero public read access
    5242880, -- Strict 5 MB limit
    ARRAY['image/png', 'image/jpeg', 'image/webp']
)
ON CONFLICT (id) DO UPDATE SET
    public = false,
    file_size_limit = 5242880,
    allowed_mime_types = ARRAY['image/png', 'image/jpeg', 'image/webp'];

-- Storage RLS: Users can upload strictly to their own folder: user_id/*
CREATE POLICY "Users can upload evidence to own folder"
    ON storage.objects
    FOR INSERT
    WITH CHECK (
        bucket_id = 'scamshield-evidence' AND
        auth.uid()::text = (storage.foldername(name))[1]
    );

-- Storage RLS: Users can read strictly their own uploaded evidence files
CREATE POLICY "Users can read own evidence files"
    ON storage.objects
    FOR SELECT
    USING (
        bucket_id = 'scamshield-evidence' AND
        auth.uid()::text = (storage.foldername(name))[1]
    );

-- Storage RLS: Admins can review flagged evidence files
CREATE POLICY "Admins can review evidence files"
    ON storage.objects
    FOR SELECT
    USING (
        bucket_id = 'scamshield-evidence' AND
        (auth.jwt() ->> 'role') = 'admin'
    );

