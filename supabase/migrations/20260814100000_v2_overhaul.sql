-- ====================================================================
-- CyberShield v2 — Stats, Threats, Scam Reports, Realtime
-- Run AFTER the initial schema migration
-- ====================================================================

-- ═══════════════════════════════════════════════════
-- 1. STATS TABLE — Single row, maintained by trigger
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

ALTER TABLE public.stats ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Anyone can read stats" ON public.stats;
CREATE POLICY "Anyone can read stats" ON public.stats FOR SELECT USING (true);

-- ═══════════════════════════════════════════════════
-- 2. TRIGGER — Auto-increment stats on scan INSERT
-- ═══════════════════════════════════════════════════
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

-- ═══════════════════════════════════════════════════
-- 3. THREATS TABLE — Real API detection results
-- ═══════════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS public.threats (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_id TEXT REFERENCES public.scans(id) ON DELETE SET NULL,
  source TEXT NOT NULL,           -- 'google_safe_browsing', 'virustotal', 'local_heuristics', 'user_report'
  target TEXT NOT NULL,
  threat_type TEXT NOT NULL,      -- 'PHISHING', 'MALWARE', 'SOCIAL_ENGINEERING', etc.
  severity TEXT NOT NULL DEFAULT 'MEDIUM',
  description TEXT,
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_threats_created_at ON public.threats(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_threats_source ON public.threats(source);

ALTER TABLE public.threats ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Anyone can read threats" ON public.threats;
CREATE POLICY "Anyone can read threats" ON public.threats FOR SELECT USING (true);
-- Server inserts via service_role key, so no INSERT policy needed for anon

-- ═══════════════════════════════════════════════════
-- 4. SCAM REPORTS TABLE — Community submissions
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

ALTER TABLE public.scam_reports ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "Anyone can insert scam reports" ON public.scam_reports;
CREATE POLICY "Anyone can insert scam reports" ON public.scam_reports FOR INSERT WITH CHECK (true);
DROP POLICY IF EXISTS "Anyone can view scam reports" ON public.scam_reports;
CREATE POLICY "Anyone can view scam reports" ON public.scam_reports FOR SELECT USING (true);

-- ═══════════════════════════════════════════════════
-- 5. ENABLE REALTIME on key tables
--    NOTE: You must also toggle these ON in the Supabase
--    Dashboard → Database → Replication
-- ═══════════════════════════════════════════════════
ALTER TABLE public.scans REPLICA IDENTITY FULL;
ALTER TABLE public.stats REPLICA IDENTITY FULL;
ALTER TABLE public.threats REPLICA IDENTITY FULL;

-- Add tables to the supabase_realtime publication if it exists
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_publication WHERE pubname = 'supabase_realtime') THEN
    ALTER PUBLICATION supabase_realtime ADD TABLE public.scans;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.stats;
    ALTER PUBLICATION supabase_realtime ADD TABLE public.threats;
  END IF;
EXCEPTION WHEN duplicate_object THEN
  NULL; -- tables already in publication
END $$;

-- ═══════════════════════════════════════════════════
-- 6. BACKFILL stats from existing scans (if any)
-- ═══════════════════════════════════════════════════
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
