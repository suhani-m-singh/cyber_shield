-- ====================================================================
-- CyberShield Enterprise Security Operations Center (SOC) Database Schema
-- Supabase PostgreSQL Migrations with Strict Row Level Security (RLS)
-- ====================================================================

-- 1. Enable Required Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- 2. Create User Profiles Table
CREATE TABLE IF NOT EXISTS public.profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  full_name TEXT,
  role TEXT NOT NULL DEFAULT 'user',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Index for fast user lookup
CREATE INDEX IF NOT EXISTS idx_profiles_user_id ON public.profiles(user_id);

-- 3. Create Scans Table
CREATE TABLE IF NOT EXISTS public.scans (
  id TEXT PRIMARY KEY,
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  target TEXT NOT NULL,
  scan_type TEXT NOT NULL,
  verdict TEXT NOT NULL,
  severity TEXT NOT NULL,
  risk_score INT NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  confidence INT NOT NULL CHECK (confidence >= 0 AND confidence <= 100),
  threat_type TEXT NOT NULL,
  analysis_source TEXT NOT NULL DEFAULT 'local_heuristics',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scans_user_id ON public.scans(user_id);
CREATE INDEX IF NOT EXISTS idx_scans_created_at ON public.scans(created_at DESC);

-- 4. Create Threat Analyses Table
CREATE TABLE IF NOT EXISTS public.threat_analyses (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id TEXT NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
  summary TEXT NOT NULL,
  actions JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_analyses_scan_id ON public.threat_analyses(scan_id);

-- 5. Create Threat Indicators Table
CREATE TABLE IF NOT EXISTS public.threat_indicators (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id TEXT NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  name TEXT NOT NULL,
  severity TEXT NOT NULL,
  score_impact INT NOT NULL,
  explanation TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_scan_id ON public.threat_indicators(scan_id);

-- 6. Create Reports Table
CREATE TABLE IF NOT EXISTS public.reports (
  id TEXT PRIMARY KEY,
  scan_id TEXT REFERENCES public.scans(id) ON DELETE SET NULL,
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  content JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_reports_user_id ON public.reports(user_id);

-- 7. Create Alerts Table
CREATE TABLE IF NOT EXISTS public.alerts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  severity TEXT NOT NULL,
  read BOOLEAN NOT NULL DEFAULT FALSE,
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_alerts_user_id ON public.alerts(user_id);



-- 11. Create Seed Demo Scans Table
CREATE TABLE IF NOT EXISTS public.demo_scans (
  id TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  verdict TEXT NOT NULL,
  severity TEXT NOT NULL,
  risk_score INT NOT NULL,
  threat_type TEXT NOT NULL,
  summary TEXT NOT NULL
);

-- ====================================================================
-- AUTOMATIC PROFILE PROVISIONING TRIGGER ON USER REGISTRATION
-- ====================================================================
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger AS $$
BEGIN
  INSERT INTO public.profiles (user_id, email, full_name, role)
  VALUES (
    new.id,
    new.email,
    COALESCE(new.raw_user_meta_data->>'full_name', 'Analyst'),
    'user'
  );
  
  RETURN new;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Drop trigger if exists and recreate
DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- Prevent users from self-promoting their role column
CREATE OR REPLACE FUNCTION public.prevent_role_change()
RETURNS trigger AS $$
BEGIN
  IF NEW.role IS DISTINCT FROM OLD.role AND current_setting('request.jwt.claims', true)::jsonb->>'role' != 'service_role' THEN
    RAISE EXCEPTION 'Role elevation is restricted to system administrators.';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS enforce_profile_role_lock ON public.profiles;
CREATE TRIGGER enforce_profile_role_lock
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.prevent_role_change();

-- ====================================================================
-- ROW LEVEL SECURITY (RLS) POLICIES — CRITICAL PROTECTION
-- ====================================================================

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.alerts ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.demo_scans ENABLE ROW LEVEL SECURITY;

-- PROFILES POLICIES
DROP POLICY IF EXISTS "Users can view own profile" ON public.profiles;
CREATE POLICY "Users can view own profile" ON public.profiles
  FOR SELECT USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "Users can update own profile" ON public.profiles;
CREATE POLICY "Users can update own profile" ON public.profiles
  FOR UPDATE USING (auth.uid() = user_id);

-- SCANS POLICIES
DROP POLICY IF EXISTS "Users can view own scans" ON public.scans;
CREATE POLICY "Users can view own scans" ON public.scans
  FOR SELECT USING (auth.uid() = user_id OR user_id IS NULL);

DROP POLICY IF EXISTS "Users can insert own scans" ON public.scans;
CREATE POLICY "Users can insert own scans" ON public.scans
  FOR INSERT WITH CHECK (auth.uid() = user_id OR user_id IS NULL);

DROP POLICY IF EXISTS "Users can delete own scans" ON public.scans;
CREATE POLICY "Users can delete own scans" ON public.scans
  FOR DELETE USING (auth.uid() = user_id);

-- THREAT ANALYSES POLICIES
DROP POLICY IF EXISTS "Users can view threat analyses of own scans" ON public.threat_analyses;
CREATE POLICY "Users can view threat analyses of own scans" ON public.threat_analyses
  FOR SELECT USING (
    EXISTS (
      SELECT 1 FROM public.scans
      WHERE scans.id = threat_analyses.scan_id
      AND (scans.user_id = auth.uid() OR scans.user_id IS NULL)
    )
  );

DROP POLICY IF EXISTS "Users can insert threat analyses" ON public.threat_analyses;
CREATE POLICY "Users can insert threat analyses" ON public.threat_analyses
  FOR INSERT WITH CHECK (
    EXISTS (
      SELECT 1 FROM public.scans
      WHERE scans.id = threat_analyses.scan_id
      AND (scans.user_id = auth.uid() OR scans.user_id IS NULL)
    )
  );

-- THREAT INDICATORS POLICIES
DROP POLICY IF EXISTS "Users can view threat indicators of own scans" ON public.threat_indicators;
CREATE POLICY "Users can view threat indicators of own scans" ON public.threat_indicators
  FOR SELECT USING (
    EXISTS (
      SELECT 1 FROM public.scans
      WHERE scans.id = threat_indicators.scan_id
      AND (scans.user_id = auth.uid() OR scans.user_id IS NULL)
    )
  );

DROP POLICY IF EXISTS "Users can insert threat indicators" ON public.threat_indicators;
CREATE POLICY "Users can insert threat indicators" ON public.threat_indicators
  FOR INSERT WITH CHECK (
    EXISTS (
      SELECT 1 FROM public.scans
      WHERE scans.id = threat_indicators.scan_id
      AND (scans.user_id = auth.uid() OR scans.user_id IS NULL)
    )
  );

-- REPORTS POLICIES
DROP POLICY IF EXISTS "Users can view own reports" ON public.reports;
CREATE POLICY "Users can view own reports" ON public.reports
  FOR SELECT USING (auth.uid() = user_id OR user_id IS NULL);

DROP POLICY IF EXISTS "Users can insert own reports" ON public.reports;
CREATE POLICY "Users can insert own reports" ON public.reports
  FOR INSERT WITH CHECK (auth.uid() = user_id OR user_id IS NULL);

-- ALERTS POLICIES
DROP POLICY IF EXISTS "Users can view own alerts" ON public.alerts;
CREATE POLICY "Users can view own alerts" ON public.alerts
  FOR SELECT USING (auth.uid() = user_id OR user_id IS NULL);

DROP POLICY IF EXISTS "Users can insert own alerts" ON public.alerts;
CREATE POLICY "Users can insert own alerts" ON public.alerts
  FOR INSERT WITH CHECK (auth.uid() = user_id OR user_id IS NULL);

-- PUBLIC READ POLICY FOR DEMO SCANS
DROP POLICY IF EXISTS "Anyone can read demo scans" ON public.demo_scans;
CREATE POLICY "Anyone can read demo scans" ON public.demo_scans
  FOR SELECT USING (true);

-- ====================================================================
-- PRIVATE STORAGE BUCKET CONFIGURATION & RLS POLICIES
-- ====================================================================
INSERT INTO storage.buckets (id, name, public)
VALUES ('scan-uploads', 'scan-uploads', false)
ON CONFLICT (id) DO NOTHING;

DROP POLICY IF EXISTS "Users can upload scan files to own folder" ON storage.objects;
CREATE POLICY "Users can upload scan files to own folder" ON storage.objects
  FOR INSERT WITH CHECK (
    bucket_id = 'scan-uploads'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "Users can view own scan uploads" ON storage.objects;
CREATE POLICY "Users can view own scan uploads" ON storage.objects
  FOR SELECT USING (
    bucket_id = 'scan-uploads'
    AND (storage.foldername(name))[1] = auth.uid()::text
  );
