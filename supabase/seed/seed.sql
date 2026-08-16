-- ========================================================
-- CyberShield Supabase Seed Data — Initial Production Dataset
-- ========================================================

-- SEED DEMO SCENARIOS FOR JUDGES
INSERT INTO public.demo_scans (scenario_name, scan_type, sample_input, expected_risk_level, expected_score, expected_threat_type, indicators, explanation, recommended_actions)
VALUES
(
  'Fake Bank Login',
  'url',
  'https://sbi-netbanking-verification-online.xyz/login.php',
  'CRITICAL',
  94,
  'PHISHING',
  '[{"category": "URL Signals", "name": "Lookalike Brand Domain", "contribution": 28, "severity": "CRITICAL", "explanation": "Mimics SBI netbanking portal."}, {"category": "URL Signals", "name": "Suspicious TLD (.xyz)", "contribution": 18, "severity": "HIGH", "explanation": "Low cost domain correlated with fraud."}]'::jsonb,
  'Spoofed State Bank of India login portal collecting netbanking passwords & OTPs.',
  '["DO NOT ENTER PASSWORDS", "VERIFY ON OFFICIAL APP (sbi.co.in)", "REPORT TO CYBER CELL"]'::jsonb
),
(
  'UPI Reverse QR Scam',
  'qr',
  'upi://pay?pa=refund-desk-sbi@ybl&pn=SBI%20Refund%20Service&am=15000&cu=INR',
  'SUSPICIOUS',
  68,
  'UPI PAY SCAM',
  '[{"category": "Behavior Signals", "name": "Reverse Debit Trigger", "contribution": 30, "severity": "CRITICAL", "explanation": "Requests a DEBIT transaction of Rs 15,000 masquerading as refund."}]'::jsonb,
  'Reverse payment QR trap designed to deduct funds upon PIN entry.',
  '["YOU NEVER NEED PIN TO RECEIVE MONEY", "DECLINE PAYMENT REQUEST", "REPORT VPA HANDLE"]'::jsonb
),
(
  'Parcel Delivery Scam',
  'message',
  'India Post: Your package 4920** is on hold due to wrong address. Pay Rs 48 redelivery fee: http://indpost-tracking-parcel.xyz',
  'HIGH',
  82,
  'SMS SCAM',
  '[{"category": "Language Signals", "name": "Fake Delivery Bait", "contribution": 24, "severity": "HIGH", "explanation": "Poses as India Post requesting small payment to harvest card details."}]'::jsonb,
  'Phishing SMS targeting credit/debit card numbers under the guise of parcel redelivery.',
  '["NEVER ENTER CARD DETAILS ON SMS LINKS", "VERIFY ON INDAPOST.GOV.IN", "REPORT SPAM TO 1909"]'::jsonb
),
(
  'Legitimate Website',
  'url',
  'https://www.irctc.co.in/nget/train-search',
  'SAFE',
  4,
  'LEGITIMATE WEBSITE',
  '[{"category": "Domain Signals", "name": "Verified Official Domain", "contribution": 0, "severity": "SAFE", "explanation": "Official IRCTC portal."}]'::jsonb,
  'Official Indian Railways ticketing website with valid EV SSL certificate.',
  '["SAFE TO PROCEED", "VERIFY HTTPS ENCRYPTION ICON IN BROWSER ADDRESS BAR"]'::jsonb
);

-- SEED EDUCATION MODULES
INSERT INTO public.education_modules (id, title, description, category, content, difficulty)
VALUES
(
  'd01a95e0-0001-4000-8000-000000000001',
  'Mastering Phishing & Lookalike Domains',
  'Learn how attackers craft spoofed URLs with homoglyphs and suspicious TLDs.',
  'Phishing',
  'Phishing attacks rely on deceiving users into mistaking malicious websites for trusted institutions. Attackers use lookalike domains (e.g., sbl.com using l instead of i), subdomains, and urgent wording in SMS to bypass suspicion.',
  'Beginner'
),
(
  'd01a95e0-0002-4000-8000-000000000002',
  'Decoding Reverse UPI QR Code Fraud',
  'Understand why entering a UPI PIN on a QR code ALWAYS deducts money.',
  'UPI Scams',
  'A cardinal rule of Unified Payments Interface (UPI) is: YOU ONLY NEED A PIN TO SEND MONEY, NEVER TO RECEIVE IT. Scammers send QR codes claiming scanning them will credit money into your account.',
  'Intermediate'
);

-- SEED QUIZZES
INSERT INTO public.quizzes (module_id, question, options, correct_answer, explanation)
VALUES
(
  'd01a95e0-0001-4000-8000-000000000001',
  'You receive an SMS: "Your bank account is locked. Update KYC at http://sbi.kyc-verification.top". What is the primary indicator of fraud?',
  '["The domain uses .top and is not official sbi.co.in", "The SMS mentions KYC", "The link opens in a browser", "The bank sent an SMS"]'::jsonb,
  0,
  'Official State Bank of India portals operate on sbi.co.in or bank.sbi. Non-official TLDs like .top are classic phishing setups.'
),
(
  'd01a95e0-0002-4000-8000-000000000002',
  'A buyer sends you a QR code claiming scanning it will transfer Rs 5,000 into your account. What happens if you scan and enter your UPI PIN?',
  '["Rs 5,000 will be credited into your account", "Rs 5,000 will be DEDUCTED from your account", "The request will be canceled", "Your app will block the buyer"]'::jsonb,
  1,
  'Entering your UPI PIN authorizes a payment OUT of your bank account. You never need a PIN to receive funds.'
);
