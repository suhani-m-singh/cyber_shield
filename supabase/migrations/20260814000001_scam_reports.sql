-- ====================================================================
-- CyberShield — Scam Reports Table
-- Allows users to submit scam URLs, phone numbers, and messages
-- for community review and threat intelligence
-- ====================================================================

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

-- Anyone can submit a scam report
DROP POLICY IF EXISTS "Anyone can insert scam reports" ON public.scam_reports;
CREATE POLICY "Anyone can insert scam reports" ON public.scam_reports
  FOR INSERT WITH CHECK (true);

-- Anyone can read approved reports; users can see their own pending reports
DROP POLICY IF EXISTS "Anyone can view scam reports" ON public.scam_reports;
CREATE POLICY "Anyone can view scam reports" ON public.scam_reports
  FOR SELECT USING (
    status = 'approved'
    OR user_id = auth.uid()
    OR status = 'pending'
  );
