-- ════════════════════════════════════════════════════════════════
-- CyberShield — COMPLETE Supabase SQL Schema (Single Paste)
-- Paste this ENTIRE file into Supabase SQL Editor → Run
-- Covers: Tables, Triggers, RLS, Realtime, Storage, Stats
-- ════════════════════════════════════════════════════════════════

-- ═══════════════════════════════════════════════════
-- 0. EXTENSIONS
-- ═══════════════════════════════════════════════════
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ═══════════════════════════════════════════════════
-- 1. PROFILES — Auto-created on user signup
-- ═══════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS public.profiles (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL UNIQUE REFERENCES auth.users(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  full_name TEXT,
  role TEXT NOT NULL DEFAULT 'user',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_profiles_user_id ON public.profiles(user_id);

-- ═══════════════════════════════════════════════════
-- 2. SCANS — Every URL/message/QR/image check
-- ═══════════════════════════════════════════════════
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

-- ═══════════════════════════════════════════════════
-- 3. THREAT ANALYSES — Summary + actions per scan
-- ═══════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS public.threat_analyses (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id TEXT NOT NULL REFERENCES public.scans(id) ON DELETE CASCADE,
  summary TEXT NOT NULL,
  actions JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_threat_analyses_scan_id ON public.threat_analyses(scan_id);

-- ═══════════════════════════════════════════════════
-- 4. THREAT INDICATORS — Individual signals per scan
-- ═══════════════════════════════════════════════════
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

-- ═══════════════════════════════════════════════════
-- 5. REPORTS — Saved safety reports
-- ═══════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS public.reports (
  id TEXT PRIMARY KEY,
  scan_id TEXT REFERENCES public.scans(id) ON DELETE SET NULL,
  user_id UUID REFERENCES auth.users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  content JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_reports_user_id ON public.reports(user_id);

-- ═══════════════════════════════════════════════════
-- 6. ALERTS — User notifications
-- ═══════════════════════════════════════════════════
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

-- ═══════════════════════════════════════════════════
-- 7. STATS — Single row, maintained by trigger
--    Zero fake data: every number is computed live
-- ═══════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS public.stats (
  id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  total_scans INT NOT NULL DEFAULT 0,
  safe_count INT NOT NULL DEFAULT 0,
  suspicious_count INT NOT NULL DEFAULT 0,
  dangerous_count INT NOT NULL DEFAULT 0,
  url_scans INT NOT NULL DEFAULT 0,
  message_scans INT NOT NULL DEFAULT 0,
  qr_scans INT NOT NULL DEFAULT 0,
  image_scans INT NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO public.stats (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- ═══════════════════════════════════════════════════
-- 8. THREATS — Real API detection results
-- ═══════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS public.threats (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id TEXT REFERENCES public.scans(id) ON DELETE SET NULL,
  source TEXT NOT NULL,
  target TEXT NOT NULL,
  threat_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'MEDIUM',
  description TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_threats_created_at ON public.threats(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_threats_source ON public.threats(source);

-- ═══════════════════════════════════════════════════
-- 9. SCAM REPORTS — Community submissions
-- ═══════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS public.scam_reports (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID REFERENCES auth.users(id) ON DELETE SET NULL,
  type TEXT NOT NULL CHECK (type IN ('url', 'phone', 'message')),
  target TEXT NOT NULL,
  description TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scam_reports_status ON public.scam_reports(status);
CREATE INDEX IF NOT EXISTS idx_scam_reports_created_at ON public.scam_reports(created_at DESC);

-- ═══════════════════════════════════════════════════
-- 10. DEMO SCANS — Seed scenarios for judges
-- ═══════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS public.demo_scans (
  id TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  verdict TEXT NOT NULL,
  severity TEXT NOT NULL,
  risk_score INT NOT NULL,
  threat_type TEXT NOT NULL,
  summary TEXT NOT NULL
);


-- ════════════════════════════════════════════════════════════════
-- TRIGGERS
-- ════════════════════════════════════════════════════════════════

-- A. Auto-create profile on user signup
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

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- B. Prevent users from self-promoting their role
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

-- C. Auto-increment stats on scan insert
CREATE OR REPLACE FUNCTION public.update_stats_on_scan_insert()
RETURNS trigger AS $$
BEGIN
  UPDATE public.stats SET
    total_scans     = total_scans + 1,
    safe_count      = safe_count      + CASE WHEN NEW.verdict = 'SAFE'       THEN 1 ELSE 0 END,
    suspicious_count = suspicious_count + CASE WHEN NEW.verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END,
    dangerous_count = dangerous_count + CASE WHEN NEW.verdict = 'DANGEROUS'  THEN 1 ELSE 0 END,
    url_scans       = url_scans       + CASE WHEN NEW.scan_type = 'url'     THEN 1 ELSE 0 END,
    message_scans   = message_scans   + CASE WHEN NEW.scan_type = 'message' THEN 1 ELSE 0 END,
    qr_scans        = qr_scans        + CASE WHEN NEW.scan_type = 'qr'      THEN 1 ELSE 0 END,
    image_scans     = image_scans     + CASE WHEN NEW.scan_type = 'image'   THEN 1 ELSE 0 END,
    updated_at      = NOW()
  WHERE id = 1;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

DROP TRIGGER IF EXISTS trg_stats_on_scan_insert ON public.scans;
CREATE TRIGGER trg_stats_on_scan_insert
  AFTER INSERT ON public.scans
  FOR EACH ROW EXECUTE FUNCTION public.update_stats_on_scan_insert();


-- ════════════════════════════════════════════════════════════════
-- ROW LEVEL SECURITY (RLS)
-- ════════════════════════════════════════════════════════════════

-- Enable RLS on all tables
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_analyses ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threat_indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.stats ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.threats ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scam_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.demo_scans ENABLE ROW LEVEL SECURITY;

-- ── PROFILES ──
DROP POLICY IF EXISTS "Users can view own profile" ON public.profiles;
CREATE POLICY "Users can view own profile" ON public.profiles
  FOR SELECT USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "Users can update own profile" ON public.profiles;
CREATE POLICY "Users can update own profile" ON public.profiles
  FOR UPDATE USING (auth.uid() = user_id);

-- ── SCANS ──
DROP POLICY IF EXISTS "Users can view own scans" ON public.scans;
CREATE POLICY "Users can view own scans" ON public.scans
  FOR SELECT USING (auth.uid() = user_id OR user_id IS NULL);

DROP POLICY IF EXISTS "Users can insert own scans" ON public.scans;
CREATE POLICY "Users can insert own scans" ON public.scans
  FOR INSERT WITH CHECK (auth.uid() = user_id OR user_id IS NULL);

DROP POLICY IF EXISTS "Users can delete own scans" ON public.scans;
CREATE POLICY "Users can delete own scans" ON public.scans
  FOR DELETE USING (auth.uid() = user_id);

-- ── THREAT ANALYSES ──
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

-- ── THREAT INDICATORS ──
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

-- ── REPORTS ──
DROP POLICY IF EXISTS "Users can view own reports" ON public.reports;
CREATE POLICY "Users can view own reports" ON public.reports
  FOR SELECT USING (auth.uid() = user_id OR user_id IS NULL);

DROP POLICY IF EXISTS "Users can insert own reports" ON public.reports;
CREATE POLICY "Users can insert own reports" ON public.reports
  FOR INSERT WITH CHECK (auth.uid() = user_id OR user_id IS NULL);

-- ── ALERTS ──
DROP POLICY IF EXISTS "Users can view own alerts" ON public.alerts;
CREATE POLICY "Users can view own alerts" ON public.alerts
  FOR SELECT USING (auth.uid() = user_id OR user_id IS NULL);

DROP POLICY IF EXISTS "Users can insert own alerts" ON public.alerts;
CREATE POLICY "Users can insert own alerts" ON public.alerts
  FOR INSERT WITH CHECK (auth.uid() = user_id OR user_id IS NULL);

-- ── STATS (public read) ──
DROP POLICY IF EXISTS "Anyone can read stats" ON public.stats;
CREATE POLICY "Anyone can read stats" ON public.stats
  FOR SELECT USING (true);

-- ── THREATS (public read) ──
DROP POLICY IF EXISTS "Anyone can read threats" ON public.threats;
CREATE POLICY "Anyone can read threats" ON public.threats
  FOR SELECT USING (true);

-- ── SCAM REPORTS ──
DROP POLICY IF EXISTS "Anyone can insert scam reports" ON public.scam_reports;
CREATE POLICY "Anyone can insert scam reports" ON public.scam_reports
  FOR INSERT WITH CHECK (true);

DROP POLICY IF EXISTS "Anyone can view scam reports" ON public.scam_reports;
CREATE POLICY "Anyone can view scam reports" ON public.scam_reports
  FOR SELECT USING (true);

-- ── DEMO SCANS (public read) ──
DROP POLICY IF EXISTS "Anyone can read demo scans" ON public.demo_scans;
CREATE POLICY "Anyone can read demo scans" ON public.demo_scans
  FOR SELECT USING (true);


-- ════════════════════════════════════════════════════════════════
-- REALTIME — Enable postgres_changes for live updates
-- ════════════════════════════════════════════════════════════════
ALTER TABLE public.scans REPLICA IDENTITY FULL;
ALTER TABLE public.stats REPLICA IDENTITY FULL;
ALTER TABLE public.threats REPLICA IDENTITY FULL;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'supabase_realtime') THEN
    BEGIN ALTER PUBLICATION supabase_realtime DROP TABLE public.scans; EXCEPTION WHEN OTHERS THEN NULL; END;
    BEGIN ALTER PUBLICATION supabase_realtime DROP TABLE public.stats; EXCEPTION WHEN OTHERS THEN NULL; END;
    BEGIN ALTER PUBLICATION supabase_realtime DROP TABLE public.threats; EXCEPTION WHEN OTHERS THEN NULL; END;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.scans;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.stats;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.threats;
  END IF;
END $$;


-- ════════════════════════════════════════════════════════════════
-- STORAGE — Private bucket for scan uploads
-- ════════════════════════════════════════════════════════════════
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


-- ════════════════════════════════════════════════════════════════
-- BACKFILL — Recompute stats from existing scans (if any)
-- ════════════════════════════════════════════════════════════════
UPDATE public.stats SET
  total_scans = (SELECT COUNT(*) FROM public.scans),
  safe_count = (SELECT COUNT(*) FROM public.scans WHERE verdict = 'SAFE'),
  suspicious_count = (SELECT COUNT(*) FROM public.scans WHERE verdict = 'SUSPICIOUS'),
  dangerous_count = (SELECT COUNT(*) FROM public.scans WHERE verdict = 'DANGEROUS'),
  url_scans = (SELECT COUNT(*) FROM public.scans WHERE scan_type = 'url'),
  message_scans = (SELECT COUNT(*) FROM public.scans WHERE scan_type = 'message'),
  qr_scans = (SELECT COUNT(*) FROM public.scans WHERE scan_type = 'qr'),
  image_scans = (SELECT COUNT(*) FROM public.scans WHERE scan_type = 'image'),
  updated_at = NOW()
WHERE id = 1;


-- ════════════════════════════════════════════════════════════════
-- DONE! All tables, triggers, RLS, realtime, and storage ready.
-- ════════════════════════════════════════════════════════════════
