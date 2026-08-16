/**
 * CyberShield v2 — SIH Hackathon Prototype
 * Real APIs (Google Safe Browsing + VirusTotal) | Supabase Auth | Realtime | i18n
 * ZERO fake data — every number comes from actual scans
 */
const { useState, useEffect, useRef, useCallback, useMemo } = React;
const h = React.createElement;
const API_BASE = '/api';

// ── Supabase Client ──
const SB_URL = window.VITE_SUPABASE_URL || '';
const SB_ANON = window.VITE_SUPABASE_PUBLISHABLE_KEY || '';
let sb = null;
if (window.supabase && SB_URL && SB_URL.includes('supabase.co')) {
  try { sb = window.supabase.createClient(SB_URL, SB_ANON); } catch(e){}
}

// ── Helpers ──
const BADGES = { CRITICAL:'badge-critical', HIGH:'badge-high', SUSPICIOUS:'badge-suspicious', LOW:'badge-low', SAFE:'badge-safe' };
function getTheme() { return localStorage.getItem('cybershield_theme') || 'dark'; }
function getLang() { return localStorage.getItem('cybershield_lang') || 'en'; }
function setThemeCls(t) {
  document.documentElement.classList.remove('light','dark');
  document.documentElement.classList.add(t);
  localStorage.setItem('cybershield_theme', t);
  const m = document.getElementById('meta-theme-color');
  if (m) m.content = t === 'light' ? '#f0f2f5' : '#0f1419';
}

function authHeaders(token) {
  const h = { 'Content-Type': 'application/json' };
  if (token) h['Authorization'] = `Bearer ${token}`;
  return h;
}

// ── i18n ──
const T = {
en: {
  check:'Check',history:'History',howWorks:'How it works',threats:'Threats',reports:'Reports',
  admin:'Admin',settings:'Settings',heroTitle:'Think before you click.',
  heroSub:'Got a suspicious link, message, or QR code? Paste it here — we\'ll check it using real security databases.',
  checkLink:'Check a link',checkLinkD:'Paste a URL to check against Google Safe Browsing & VirusTotal.',
  checkMsg:'Check a message',checkMsgD:'Paste a suspicious SMS or WhatsApp message.',
  checkQR:'Scan QR code',checkQRD:'Scan or paste QR content to verify.',
  checkImg:'Check screenshot',checkImgD:'Upload a screenshot — we\'ll extract and analyze the text.',
  tryEx:'Try an example:',checkNow:'Check now',checking:'Checking...',
  lastScan:'Your last check',viewResult:'View →',
  pasteUrl:'Paste URL here...',pasteMsg:'Paste message here...',qrHere:'QR content here...',imgHere:'Extracted text here...',
  waTip:'Tip: In WhatsApp, tap and hold the suspicious message → Copy → Paste here.',
  openCam:'Open camera',stopCam:'Stop camera',uploadImg:'Upload screenshot',
  safe:'Looks safe',safeD:'No threats found by any source.',
  careful:'Be careful',carefulD:'Suspicious patterns detected.',
  danger:'Don\'t open this',dangerD:'Multiple sources flagged this as a threat.',
  checked:'What was checked:',why:'Why?',whatDo:'What should I do?',
  techDetails:'Technical details',apiSources:'API Sources Used',
  backHist:'Back to history',newCheck:'Check something else',fullReport:'View report',
  riskScore:'Risk score',confidence:'Confidence',
  histTitle:'Scan History',histSub:'Your past checks (saved when logged in)',
  total:'Total',safeLbl:'Safe',susLbl:'Suspicious',dangLbl:'Dangerous',
  recent:'Recent checks',noScans:'No scans yet',noScansD:'Check a link or message to see results here.',
  checkNowBtn:'Check something',details:'Details',
  howTitle:'How CyberShield Decides',howSub:'See how each detection signal contributes to the final risk score.',
  score:'Combined score',says:'CyberShield says:',
  wouldDanger:'Dangerous',wouldSus:'Suspicious',wouldSafe:'Safe',
  fakeBrand:'Brand impersonation?',fakeBrandD:'Checks if it mimics a real bank or company',
  badTLD:'Suspicious web address?',badTLDD:'Some domains (.xyz, .top) are common in scams',
  scare:'Urgency/scare tactics?',scareD:'Scammers pressure you with "blocked", "immediately"',
  askPwd:'Asks for passwords?',askPwdD:'Detects login forms stealing credentials',
  askMoney:'Asks for money/OTP?',askMoneyD:'Requests payment, UPI PIN, or OTP',
  reported:'Previously reported?',reportedD:'Checks known scam databases',
  techScore:'Technical scoring',
  threatsTitle:'Detected Threats',threatsSub:'Real threats detected from your scans and community reports — no fabricated data.',
  howWorks2:'How it works',warnSigns:'Warning signs',scamSites:'Known scam domains',protect:'How to protect yourself',
  affected:'affected',comReports:'Community Reports',reportScam:'Report a scam',
  underReview:'Under review',noThreats:'No threats detected yet. Run scans to populate this page.',
  rptTitle:'Report a Scam',rptSub:'Help protect others by reporting suspicious URLs, phone numbers, or messages.',
  rptType:'What are you reporting?',rptUrl:'Suspicious URL',rptPhone:'Phone number',rptMessage:'Suspicious message',
  rptTarget:'The URL, phone number, or message',rptDesc:'What happened? (optional)',
  submit:'Submit report',submitted:'Thank you! Report submitted for review.',
  reportTitle:'Safety Report',found:'What we found',serious:'How serious?',shouldDo:'What should you do?',
  techReport:'Technical report',print:'Print / PDF',
  adminTitle:'Admin Dashboard',adminSub:'Real-time statistics from Postgres trigger — zero hardcoded data',
  totalScans:'Total Scans',threatsFound:'Threats Found',safeScans:'Safe Scans',susScans:'Suspicious',
  scanTypes:'Scans by Type',urlScans:'URL',msgScans:'Message',qrScans:'QR Code',imgScans:'Screenshot',
  noData:'No data yet. Run scans to populate.',
  settTitle:'Settings',settSub:'Account & preferences',
  appearance:'Appearance',theme:'Theme',language:'Language',light:'Light',dark:'Dark',
  account:'Account',email:'Email',acctType:'Account type',userId:'User ID',
  privacy:'Privacy',p1:'Passwords & OTPs are never stored',p2:'Scan history is private to you',p3:'Screenshots use encrypted storage',
  signOut:'Sign out',endSession:'End session',
  alerts:'Notifications',noAlerts:'No notifications.',
  welcome:'Welcome back',createAcct:'Create account',
  signInD:'Sign in to save scan history and get alerts',joinD:'Join CyberShield for free',
  tryDemo:'Try without account',orSign:'or sign in',name:'Your name',
  signing:'Signing in...',signIn:'Sign in',noAcct:'No account?',create:'Create one',
  hasAcct:'Already have an account?',forgotPwd:'Forgot password?',
  forgotTitle:'Reset Password',forgotD:'Enter your email — we\'ll send a reset link.',
  sendReset:'Send reset link',resetSent:'Password reset email sent. Check your inbox.',
  needVerify:'Check your email to verify your account before signing in.',
  brandTitle:'Your digital safety companion',
  brandD:'CyberShield checks links, messages, and QR codes against Google Safe Browsing, VirusTotal, and local threat intelligence.',
  pFakeSBI:'Fake SBI page',pRealIRCTC:'Real IRCTC',pFakeHDFC:'Fake HDFC page',
  pFakeBank:'Fake bank SMS',pWorkScam:'Work-from-home scam',
  pRefundQR:'Fake refund QR',pArmyQR:'Fake army QR',
  footer:'CyberShield v2 — SIH Prototype | Google Safe Browsing + VirusTotal + Supabase',
  loginRequired:'Sign in to view this page',
  gsbActive:'Google Safe Browsing',vtActive:'VirusTotal',localH:'Local Heuristics',
  notChecked:'Not configured',apiChecked:'Checked',apiMatch:'Threat found!',apiClear:'No threats',
},
hi: {
  check:'जाँचें',history:'इतिहास',howWorks:'कैसे काम करता है',threats:'खतरे',reports:'रिपोर्ट',
  admin:'एडमिन',settings:'सेटिंग्स',heroTitle:'क्लिक करने से पहले सोचें।',
  heroSub:'कोई संदिग्ध लिंक, संदेश या QR कोड मिला? यहाँ पेस्ट करें — हम असली सुरक्षा डेटाबेस से जाँचेंगे।',
  checkLink:'लिंक जाँचें',checkLinkD:'Google Safe Browsing और VirusTotal से जाँच के लिए URL पेस्ट करें।',
  checkMsg:'संदेश जाँचें',checkMsgD:'संदिग्ध SMS या WhatsApp संदेश पेस्ट करें।',
  checkQR:'QR स्कैन करें',checkQRD:'QR कोड स्कैन या पेस्ट करें।',
  checkImg:'स्क्रीनशॉट जाँचें',checkImgD:'स्क्रीनशॉट अपलोड करें — हम टेक्स्ट निकालकर जाँचेंगे।',
  tryEx:'उदाहरण:',checkNow:'अभी जाँचें',checking:'जाँच हो रही है...',
  lastScan:'आपकी आखिरी जाँच',viewResult:'देखें →',
  pasteUrl:'URL यहाँ पेस्ट करें...',pasteMsg:'संदेश यहाँ पेस्ट करें...',qrHere:'QR कंटेंट...',imgHere:'निकाला गया टेक्स्ट...',
  waTip:'टिप: WhatsApp में संदेश दबाकर कॉपी करें → यहाँ पेस्ट करें।',
  openCam:'कैमरा खोलें',stopCam:'बंद करें',uploadImg:'स्क्रीनशॉट अपलोड',
  safe:'सुरक्षित',safeD:'किसी स्रोत ने कोई खतरा नहीं पाया।',
  careful:'सावधान रहें',carefulD:'संदिग्ध पैटर्न मिले।',
  danger:'न खोलें',dangerD:'कई स्रोतों ने इसे खतरे के रूप में चिह्नित किया।',
  checked:'क्या जाँचा:',why:'क्यों?',whatDo:'क्या करें?',
  techDetails:'तकनीकी विवरण',apiSources:'उपयोग किए गए API स्रोत',
  backHist:'इतिहास',newCheck:'और जाँचें',fullReport:'रिपोर्ट देखें',
  riskScore:'जोखिम',confidence:'विश्वसनीयता',
  histTitle:'स्कैन इतिहास',histSub:'आपकी पिछली जाँचें (लॉगिन पर सेव होती हैं)',
  total:'कुल',safeLbl:'सुरक्षित',susLbl:'संदिग्ध',dangLbl:'खतरनाक',
  recent:'हाल की जाँचें',noScans:'अभी कोई स्कैन नहीं',noScansD:'लिंक या संदेश जाँचें।',
  checkNowBtn:'कुछ जाँचें',details:'विवरण',
  howTitle:'CyberShield कैसे फैसला करता है',howSub:'हर सिग्नल अंतिम जोखिम स्कोर में कैसे योगदान करता है।',
  score:'संयुक्त स्कोर',says:'CyberShield कहेगा:',
  wouldDanger:'खतरनाक',wouldSus:'संदिग्ध',wouldSafe:'सुरक्षित',
  fakeBrand:'ब्रांड नकल?',fakeBrandD:'जाँचता है कि यह किसी बैंक/कंपनी की नकल तो नहीं',
  badTLD:'संदिग्ध वेब पता?',badTLDD:'.xyz, .top जैसे डोमेन घोटालों में आम हैं',
  scare:'डराने की रणनीति?',scareD:'"ब्लॉक", "तुरंत" जैसी भाषा',
  askPwd:'पासवर्ड माँगता है?',askPwdD:'क्रेडेंशियल चुराने वाले लॉगिन फॉर्म',
  askMoney:'पैसे/OTP माँगता है?',askMoneyD:'भुगतान, UPI PIN, या OTP अनुरोध',
  reported:'पहले रिपोर्ट?',reportedD:'ज्ञात स्कैम डेटाबेस से जाँच',
  techScore:'तकनीकी स्कोरिंग',
  threatsTitle:'पाए गए खतरे',threatsSub:'आपके स्कैन और समुदाय की रिपोर्ट से पाए गए वास्तविक खतरे।',
  howWorks2:'कैसे काम करता है',warnSigns:'चेतावनी',scamSites:'स्कैम डोमेन',protect:'सुरक्षा कैसे करें',
  affected:'प्रभावित',comReports:'समुदाय रिपोर्ट',reportScam:'स्कैम रिपोर्ट करें',
  underReview:'समीक्षाधीन',noThreats:'अभी कोई खतरा नहीं। जाँच चलाएं।',
  rptTitle:'स्कैम रिपोर्ट करें',rptSub:'संदिग्ध URL, फोन या संदेश रिपोर्ट करें।',
  rptType:'क्या रिपोर्ट कर रहे हैं?',rptUrl:'संदिग्ध URL',rptPhone:'फोन नंबर',rptMessage:'संदिग्ध संदेश',
  rptTarget:'URL, फोन, या संदेश',rptDesc:'क्या हुआ? (वैकल्पिक)',
  submit:'जमा करें',submitted:'धन्यवाद! समीक्षा के लिए जमा।',
  reportTitle:'सुरक्षा रिपोर्ट',found:'क्या मिला',serious:'कितना गंभीर?',shouldDo:'क्या करें?',
  techReport:'तकनीकी रिपोर्ट',print:'प्रिंट / PDF',
  adminTitle:'एडमिन डैशबोर्ड',adminSub:'Postgres ट्रिगर से रियल-टाइम आँकड़े',
  totalScans:'कुल स्कैन',threatsFound:'खतरे',safeScans:'सुरक्षित',susScans:'संदिग्ध',
  scanTypes:'स्कैन प्रकार',urlScans:'URL',msgScans:'संदेश',qrScans:'QR',imgScans:'स्क्रीनशॉट',
  noData:'डेटा नहीं। स्कैन चलाएं।',
  settTitle:'सेटिंग्स',settSub:'खाता और प्राथमिकताएं',
  appearance:'दिखावट',theme:'थीम',language:'भाषा',light:'लाइट',dark:'डार्क',
  account:'खाता',email:'ईमेल',acctType:'खाता प्रकार',userId:'यूजर ID',
  privacy:'गोपनीयता',p1:'पासवर्ड/OTP कभी सेव नहीं',p2:'स्कैन इतिहास निजी',p3:'एन्क्रिप्टेड स्टोरेज',
  signOut:'साइन आउट',endSession:'सत्र समाप्त',
  alerts:'सूचनाएं',noAlerts:'कोई सूचना नहीं।',
  welcome:'वापस स्वागत',createAcct:'खाता बनाएं',
  signInD:'इतिहास सेव करने और अलर्ट पाने के लिए साइन इन करें',joinD:'CyberShield में मुफ्त जुड़ें',
  tryDemo:'बिना खाते आज़माएं',orSign:'या साइन इन',name:'आपका नाम',
  signing:'साइन इन हो रहा...',signIn:'साइन इन',noAcct:'खाता नहीं?',create:'बनाएं',
  hasAcct:'खाता है?',forgotPwd:'पासवर्ड भूले?',
  forgotTitle:'पासवर्ड रीसेट',forgotD:'ईमेल डालें — रीसेट लिंक भेजेंगे।',
  sendReset:'लिंक भेजें',resetSent:'रीसेट ईमेल भेजा गया।',
  needVerify:'साइन इन से पहले अपना ईमेल सत्यापित करें।',
  brandTitle:'आपका डिजिटल सुरक्षा साथी',
  brandD:'CyberShield लिंक, संदेश और QR कोड को Google Safe Browsing, VirusTotal और स्थानीय खतरे की खुफिया जानकारी से जाँचता है।',
  pFakeSBI:'नकली SBI पेज',pRealIRCTC:'असली IRCTC',pFakeHDFC:'नकली HDFC पेज',
  pFakeBank:'नकली बैंक SMS',pWorkScam:'वर्क-फ्रॉम-होम घोटाला',
  pRefundQR:'नकली रिफंड QR',pArmyQR:'नकली सेना QR',
  footer:'CyberShield v2 — SIH प्रोटोटाइप | Google Safe Browsing + VirusTotal + Supabase',
  loginRequired:'इस पेज के लिए साइन इन करें',
  gsbActive:'Google Safe Browsing',vtActive:'VirusTotal',localH:'स्थानीय विश्लेषण',
  notChecked:'कॉन्फ़िगर नहीं',apiChecked:'जाँचा गया',apiMatch:'खतरा मिला!',apiClear:'सुरक्षित',
}};

// ── API ──
const api = {
  login: (e,p) => fetch(`${API_BASE}/auth/login`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:e,password:p})}).then(r=>r.json()),
  signup: (e,p,n) => fetch(`${API_BASE}/auth/signup`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:e,password:p,fullName:n})}).then(r=>r.json()),
  forgotPwd: (e) => fetch(`${API_BASE}/auth/forgot-password`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:e})}).then(r=>r.json()),
  getUser: (tk) => fetch(`${API_BASE}/auth/user`,{headers:authHeaders(tk)}).then(r=>r.json()),
  scanURL: (u,tk) => fetch(`${API_BASE}/scan/url`,{method:'POST',headers:authHeaders(tk),body:JSON.stringify({url:u})}).then(r=>r.json()),
  scanMsg: (m,tk) => fetch(`${API_BASE}/scan/message`,{method:'POST',headers:authHeaders(tk),body:JSON.stringify({message:m})}).then(r=>r.json()),
  scanQR: (p,tk) => fetch(`${API_BASE}/scan/qr`,{method:'POST',headers:authHeaders(tk),body:JSON.stringify({payload:p})}).then(r=>r.json()),
  scanImg: (t,tk) => fetch(`${API_BASE}/scan/image`,{method:'POST',headers:authHeaders(tk),body:JSON.stringify({extractedText:t})}).then(r=>r.json()),
  getScans: (tk) => fetch(`${API_BASE}/scans`,{headers:authHeaders(tk)}).then(r=>r.json()),
  getStats: () => fetch(`${API_BASE}/stats`).then(r=>r.json()),
  getThreats: () => fetch(`${API_BASE}/threats`).then(r=>r.json()),
  getAlerts: (tk) => fetch(`${API_BASE}/alerts`,{headers:authHeaders(tk)}).then(r=>r.json()),
  reportScam: (d,tk) => fetch(`${API_BASE}/reports/scam`,{method:'POST',headers:authHeaders(tk),body:JSON.stringify(d)}).then(r=>r.json()),
  getReports: () => fetch(`${API_BASE}/reports/scam`).then(r=>r.json()),
};

// ═══════════ AUTH VIEW ═══════════
function AuthView({ onAuth, t }) {
  const [mode, setMode] = useState('login'); // login|signup|forgot
  const [email, setEmail] = useState('');
  const [pwd, setPwd] = useState('');
  const [name, setName] = useState('');
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  const submit = async (e) => {
    e.preventDefault(); setErr(''); setMsg(''); setLoading(true);
    try {
      if (mode === 'forgot') {
        await api.forgotPwd(email);
        setMsg(t('resetSent'));
      } else if (mode === 'signup') {
        const d = await api.signup(email, pwd, name);
        if (d.error) { setErr(d.error); }
        else if (d.needsVerification) { setMsg(t('needVerify')); setMode('login'); }
        else { onAuth(d.user, d.token || 'local'); }
      } else {
        const d = await api.login(email, pwd);
        if (!d.success) { setErr(d.error || 'Login failed'); }
        else { localStorage.setItem('cs_token', d.token); localStorage.setItem('cs_user', JSON.stringify(d.user)); onAuth(d.user, d.token); }
      }
    } catch(er) { setErr(er.message); }
    finally { setLoading(false); }
  };

  const demo = () => {
    const u = { email:'demo@cybershield.sih', id:'demo', name:'Demo User' };
    localStorage.setItem('cs_user', JSON.stringify(u)); localStorage.setItem('cs_token', 'demo');
    onAuth(u, 'demo');
  };

  return h('div', { className: 'auth-container' },
    h('div', { className: 'auth-brand' },
      h('div', { className: 'relative z-10 space-y-8' },
        h('div', { className: 'flex items-center gap-3' },
          h('div', { className: 'cs-icon-box' }, h('i', { 'data-lucide': 'shield-check', className: 'w-5 h-5', style:{color:'var(--accent-primary)'} })),
          h('span', { className: 'text-xl font-bold', style:{color:'var(--text-primary)'} }, 'CyberShield')),
        h('h2', { className: 'text-3xl font-extrabold leading-tight', style:{color:'var(--text-primary)'} }, t('brandTitle')),
        h('p', { className: 'text-base', style:{color:'var(--text-secondary)'} }, t('brandD')),
        h('div', { className: 'pt-6 text-xs font-mono', style:{color:'var(--text-muted)'} }, 'SIH Hackathon Prototype'))),
    h('div', { className: 'auth-form-panel' },
      h('div', { className: 'w-full max-w-sm space-y-5' },
        h('div', { className: 'md:hidden flex items-center gap-2 mb-2' },
          h('div', { className: 'cs-icon-box-sm' }, h('i', { 'data-lucide': 'shield-check', className: 'w-4 h-4', style:{color:'var(--accent-primary)'} })),
          h('span', { className: 'font-bold', style:{color:'var(--text-primary)'} }, 'CyberShield')),
        h('h1', { className: 'text-2xl font-bold', style:{color:'var(--text-primary)'} },
          mode === 'forgot' ? t('forgotTitle') : mode === 'signup' ? t('createAcct') : t('welcome')),
        h('p', { className: 'text-sm', style:{color:'var(--text-secondary)'} },
          mode === 'forgot' ? t('forgotD') : mode === 'signup' ? t('joinD') : t('signInD')),
        mode === 'login' ? h('button', { onClick: demo, className: 'w-full btn-cs-cta justify-center py-3 text-sm' },
          h('i', { 'data-lucide': 'sparkles', className: 'w-4 h-4' }), t('tryDemo')) : null,
        mode === 'login' ? h('div', { className: 'divider-text' },
          h('div', { className: 'divider-line' }), h('span', null, t('orSign')), h('div', { className: 'divider-line' })) : null,
        err ? h('div', { className: 'alert-error' }, err) : null,
        msg ? h('div', { className: 'alert-success' }, msg) : null,
        h('form', { onSubmit: submit, className: 'space-y-3' },
          mode === 'signup' ? h('input', { type:'text', value:name, onChange:e=>setName(e.target.value), placeholder:t('name'), className:'cs-input', required:true }) : null,
          h('input', { type:'email', value:email, onChange:e=>setEmail(e.target.value), placeholder:t('email'), className:'cs-input', required:true }),
          mode !== 'forgot' ? h('input', { type:'password', value:pwd, onChange:e=>setPwd(e.target.value), placeholder:'••••••••', className:'cs-input', required:true }) : null,
          mode === 'login' ? h('button', { type:'button', onClick:()=>setMode('forgot'), className:'text-xs block', style:{color:'var(--accent-primary)'} }, t('forgotPwd')) : null,
          h('button', { type:'submit', disabled:loading, className:'w-full btn-soc-primary justify-center py-3 text-sm font-semibold' },
            loading ? t('signing') : mode === 'forgot' ? t('sendReset') : mode === 'signup' ? t('createAcct') : t('signIn'))),
        h('div', { className: 'text-center text-sm', style:{color:'var(--text-secondary)'} },
          mode === 'signup' ? h('span', null, t('hasAcct'), ' ', h('button', { onClick:()=>{setMode('login');setErr('');setMsg('');}, style:{color:'var(--accent-primary)'}, className:'font-semibold' }, t('signIn')))
          : mode === 'forgot' ? h('button', { onClick:()=>{setMode('login');setErr('');setMsg('');}, style:{color:'var(--accent-primary)'}, className:'font-semibold' }, '← ' + t('signIn'))
          : h('span', null, t('noAcct'), ' ', h('button', { onClick:()=>{setMode('signup');setErr('');setMsg('');}, style:{color:'var(--accent-primary)'}, className:'font-semibold' }, t('create')))))));
}

// ═══════════ LOGIN GATE ═══════════
function LoginGate({ t, setView }) {
  return h('div', { className: 'max-w-md mx-auto text-center py-16 fade-in' },
    h('i', { 'data-lucide': 'lock', className: 'w-12 h-12 mx-auto mb-4', style:{color:'var(--text-muted)'} }),
    h('h2', { className: 'text-xl font-bold mb-2', style:{color:'var(--text-primary)'} }, t('loginRequired')),
    h('button', { onClick: ()=>setView('auth'), className: 'btn-soc-primary text-sm mt-4' }, t('signIn')));
}

// ═══════════ NAVBAR ═══════════
function Navbar({ view, setView, user, logout, theme, setTheme, lang, setLang, alerts, t, isAdmin }) {
  const items = [
    { id:'landing', label:t('check'), icon:'search' },
    { id:'dashboard', label:t('history'), icon:'clock' },
    { id:'threats', label:t('threats'), icon:'alert-triangle' },
    { id:'reports', label:t('reports'), icon:'file-text' },
  ];
  if (isAdmin) items.push({ id:'admin', label:t('admin'), icon:'bar-chart-3' });

  const unread = alerts.filter(a=>!a.read).length;
  const [alertsOpen, setAlertsOpen] = useState(false);

  return h('header', { className: 'navbar' },
    h('div', { className: 'max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-14 flex items-center justify-between' },
      h('div', { className: 'flex items-center gap-3 cursor-pointer', onClick:()=>setView('landing') },
        h('div', { className: 'cs-icon-box-sm' }, h('i', { 'data-lucide': 'shield-check', className: 'w-4 h-4', style:{color:'var(--accent-primary)'} })),
        h('span', { className: 'font-bold text-base', style:{color:'var(--text-primary)'} }, 'CyberShield')),
      user ? h('nav', { className: 'hidden md:flex items-center gap-1' },
        items.map(i => h('button', { key:i.id, onClick:()=>setView(i.id), className:`nav-item ${view===i.id?'active':''}` },
          h('i', { 'data-lucide': i.icon, className: 'w-4 h-4' }), i.label))) : null,
      h('div', { className: 'flex items-center gap-1.5' },
        h('button', { onClick:()=>{const n=lang==='en'?'hi':'en';setLang(n);localStorage.setItem('cybershield_lang',n);}, className:'theme-toggle text-xs font-bold' }, lang==='en'?'हि':'EN'),
        user ? h('div', { className: 'relative' },
          h('button', { onClick:()=>setAlertsOpen(!alertsOpen), className:'theme-toggle relative' },
            h('i', { 'data-lucide': 'bell', className: 'w-4 h-4' }),
            unread > 0 ? h('span', { className: 'notif-badge' }, unread > 9 ? '9+' : unread) : null),
          alertsOpen ? h('div', { className: 'dropdown-panel right-0 w-72' },
            h('div', { className: 'p-3 font-semibold text-sm', style:{borderBottom:'1px solid var(--border-default)', color:'var(--text-primary)'} }, t('alerts')),
            alerts.length === 0 ? h('div', { className: 'p-4 text-center text-xs', style:{color:'var(--text-muted)'} }, t('noAlerts'))
            : alerts.slice(0,6).map((a,i) => h('div', { key:i, className: 'p-3 text-xs', style:{borderBottom:'1px solid var(--border-muted)'} },
                h('div', { className: 'flex items-center gap-2 mb-1' },
                  h('span', { className: BADGES[a.severity]||'badge-safe' }, a.severity),
                  h('span', { className: 'font-semibold', style:{color:'var(--text-primary)'} }, a.title)),
                h('p', { style:{color:'var(--text-secondary)'} }, a.message)))) : null) : null,
        h('button', { onClick:()=>{const n=theme==='dark'?'light':'dark';setTheme(n);setThemeCls(n);setTimeout(()=>{if(window.lucide)window.lucide.createIcons();},100);}, className:'theme-toggle' },
          h('i', { 'data-lucide': theme==='dark'?'sun':'moon', className: 'w-4 h-4' })),
        user ? h('button', { onClick:()=>setView('settings'), className:`nav-item ${view==='settings'?'active':''}` },
          h('i', { 'data-lucide': 'settings', className: 'w-4 h-4' })) : null,
        user ? h('button', { onClick:logout, className:'theme-toggle', style:{color:'var(--severity-critical-text)'} },
          h('i', { 'data-lucide': 'log-out', className: 'w-4 h-4' })) : null)));
}

function MobileNav({ view, setView, t }) {
  const items = [
    { id:'landing', label:t('check'), icon:'search' },
    { id:'dashboard', label:t('history'), icon:'clock' },
    { id:'threats', label:t('threats'), icon:'alert-triangle' },
    { id:'settings', label:t('settings'), icon:'settings' }
  ];
  return h('nav', { className: 'md:hidden mobile-nav' },
    items.map(i => h('button', { key:i.id, onClick:()=>setView(i.id), className:`mobile-nav__item ${view===i.id?'active':''}` },
      h('i', { 'data-lucide': i.icon, className: 'w-5 h-5 mb-0.5' }), i.label)));
}

// ═══════════ SCANNER ═══════════
function ScannerView({ setView, setScan, setScans, scans, token, t }) {
  const [tab, setTab] = useState('url');
  const [val, setVal] = useState('');
  const [scanning, setScanning] = useState(false);
  const [step, setStep] = useState('');
  const qrRef = useRef(null);
  const fileRef = useRef(null);
  const types = [
    { id:'url', title:t('checkLink'), desc:t('checkLinkD'), icon:'link', cls:'scanner-card--url' },
    { id:'message', title:t('checkMsg'), desc:t('checkMsgD'), icon:'message-square', cls:'scanner-card--msg' },
    { id:'qr', title:t('checkQR'), desc:t('checkQRD'), icon:'qr-code', cls:'scanner-card--qr' },
    { id:'image', title:t('checkImg'), desc:t('checkImgD'), icon:'image', cls:'scanner-card--img' },
  ];
  const presets = {
    url: [{ l:t('pFakeSBI'), v:'https://sbi-netbanking-verification-online.xyz/login.php' },
      { l:t('pRealIRCTC'), v:'https://www.irctc.co.in/nget/train-search' },
      { l:t('pFakeHDFC'), v:'https://hdfc-security-update-portal.top/auth' }],
    message: [{ l:t('pFakeBank'), v:'URGENT! SBI Account Notice: Your account 3094** will be BLOCKED today. Update PAN immediately to avoid fine of Rs 10,000: http://sbi-pan-update.top/auth' },
      { l:t('pWorkScam'), v:'Congratulations! You are selected for Youtube Video Like task. Earn Rs 5000 daily from home. Join Telegram: t.me/task_vip_pay' }],
    qr: [{ l:t('pRefundQR'), v:'upi://pay?pa=refund-desk-sbi@ybl&pn=SBI%20Refund%20Service&am=15000&cu=INR' },
      { l:t('pArmyQR'), v:'upi://pay?pa=army-canteen-pay@paytm&pn=Army%20Canteen%20Advance&am=8500&cu=INR' }]
  };

  const scan = async () => {
    if (!val.trim()) return;
    setScanning(true); setStep(t('checking'));
    try {
      let d;
      if (tab === 'url') d = await api.scanURL(val, token);
      else if (tab === 'message') d = await api.scanMsg(val, token);
      else if (tab === 'qr') d = await api.scanQR(val, token);
      else d = await api.scanImg(val, token);
      if (d && d.scan) { setScan(d.scan); setScans(p => [d.scan, ...p]); setView('result'); }
    } catch(e) { console.error(e); }
    finally { setScanning(false); setStep(''); }
  };

  const startQR = () => {
    if (qrRef.current) return;
    setTimeout(() => {
      try {
        const s = new Html5Qrcode('qr-reader');
        qrRef.current = s;
        s.start({ facingMode:'environment' }, { fps:10, qrbox:{width:250,height:250} },
          (decoded) => { setVal(decoded); s.stop().then(()=>{qrRef.current=null;}).catch(()=>{}); }, ()=>{}).catch(()=>{});
      } catch(e){}
    }, 200);
  };
  const stopQR = () => { if(qrRef.current) { qrRef.current.stop().then(()=>{qrRef.current=null;}).catch(()=>{}); }};

  const handleImg = async (e) => {
    const f = e.target.files[0]; if (!f) return;
    setScanning(true); setStep(t('checking'));
    try {
      const r = await Tesseract.recognize(f, 'eng');
      const txt = r.data.text.trim();
      if (txt) { setVal(txt); setStep(''); } else { setStep('No text found.'); }
    } catch(err) { setStep('Could not read image.'); }
    finally { setScanning(false); }
  };

  useEffect(() => () => stopQR(), []);
  useEffect(() => { stopQR(); setVal(''); setStep(''); }, [tab]);

  const last = scans[0];
  const ph = { url:t('pasteUrl'), message:t('pasteMsg'), qr:t('qrHere'), image:t('imgHere') };

  if (scanning && tab !== 'image') {
    return h('div', { className: 'max-w-3xl mx-auto py-12 fade-in' },
      h('div', { className: 'soc-panel p-8' },
        h('div', { className: 'scanning-indicator' },
          h('div', { className: 'scanning-dots' }, h('span'), h('span'), h('span')),
          h('div', { className: 'scanning-text' }, step || t('checking')))));
  }

  return h('div', { className: 'space-y-6 py-6 max-w-3xl mx-auto fade-in' },
    h('div', { className: 'text-center space-y-2' },
      h('h1', { className: 'text-3xl md:text-4xl font-extrabold', style:{color:'var(--text-primary)'} }, t('heroTitle')),
      h('p', { className: 'text-base md:text-lg max-w-xl mx-auto', style:{color:'var(--text-secondary)'} }, t('heroSub'))),
    last ? h('div', { className: 'soc-panel p-4 cursor-pointer', onClick:()=>{setScan(last);setView('result');} },
      h('div', { className: 'flex items-center justify-between' },
        h('div', { className: 'flex items-center gap-3 min-w-0' },
          h('i', { 'data-lucide': last.verdict==='SAFE'?'check-circle':last.verdict==='DANGEROUS'?'shield-x':'alert-triangle', className:'w-5 h-5 flex-shrink-0',
            style:{color: last.verdict==='SAFE'?'var(--verdict-safe)':last.verdict==='DANGEROUS'?'var(--verdict-dangerous)':'var(--verdict-suspicious)'} }),
          h('div', { className: 'min-w-0' },
            h('div', { className: 'text-xs', style:{color:'var(--text-muted)'} }, t('lastScan')),
            h('div', { className: 'text-sm font-mono truncate', style:{color:'var(--text-primary)'} }, last.target))),
        h('div', { className: 'flex items-center gap-2 flex-shrink-0' },
          h('span', { className: BADGES[last.severity]||'badge-safe' }, last.verdict),
          h('span', { className: 'text-xs', style:{color:'var(--accent-primary)'} }, t('viewResult'))))) : null,
    h('div', { className: 'grid grid-cols-2 md:grid-cols-4 gap-3' },
      types.map(s => h('button', { key:s.id, onClick:()=>setTab(s.id), className:`scanner-card ${s.cls} ${tab===s.id?'active':''}`, style:{textAlign:'left'} },
        h('div', { className: 'scanner-card__icon' }, h('i', { 'data-lucide': s.icon, className: 'w-5 h-5' })),
        h('div', { className: 'scanner-card__title' }, s.title),
        h('div', { className: 'scanner-card__desc hide-mobile' }, s.desc)))),
    h('div', { className: 'soc-panel p-5 space-y-4' },
      tab === 'message' ? h('div', { className: 'p-3 rounded-lg text-sm flex items-start gap-2', style:{background:'var(--accent-primary-subtle)', border:'1px solid var(--accent-primary-muted)', color:'var(--accent-primary)'} },
        h('i', { 'data-lucide': 'message-circle', className: 'w-4 h-4 mt-0.5 flex-shrink-0' }), t('waTip')) : null,
      presets[tab] ? h('div', { className: 'space-y-2' },
        h('span', { className: 'text-xs font-medium', style:{color:'var(--text-muted)'} }, t('tryEx')),
        h('div', { className: 'flex flex-wrap gap-2' },
          presets[tab].map((p,i) => h('button', { key:i, onClick:()=>setVal(p.v), className:'preset-btn' }, p.l)))) : null,
      tab === 'qr' ? h('div', { className: 'space-y-3' },
        h('div', { className: 'flex gap-2' },
          h('button', { onClick:startQR, className:'btn-soc-primary text-sm' }, h('i', { 'data-lucide':'camera', className:'w-4 h-4' }), t('openCam')),
          h('button', { onClick:stopQR, className:'btn-cs-secondary text-sm' }, t('stopCam'))),
        h('div', { id:'qr-reader', style:{width:'100%',maxWidth:400,margin:'0 auto',borderRadius:'var(--radius-md)',overflow:'hidden'} })) : null,
      tab === 'image' ? h('div', { className: 'space-y-3' },
        h('button', { onClick:()=>fileRef.current&&fileRef.current.click(), className:'btn-soc-primary text-sm' }, h('i', { 'data-lucide':'upload', className:'w-4 h-4' }), t('uploadImg')),
        h('input', { type:'file', accept:'image/*', ref:fileRef, onChange:handleImg, style:{display:'none'} }),
        step ? h('div', { className: 'text-sm p-3 rounded-lg', style:{background:'var(--bg-surface)', color:'var(--text-secondary)'} }, step) : null) : null,
      (tab === 'message' || (tab === 'image' && val)) ? h('textarea', { rows:4, value:val, onChange:e=>setVal(e.target.value), placeholder:ph[tab], className:'cs-input' })
        : tab !== 'image' ? h('input', { type:'text', value:val, onChange:e=>setVal(e.target.value), placeholder:ph[tab], className:'cs-input' }) : null,
      h('button', { onClick:scan, disabled:scanning||!val.trim(), className:'w-full btn-soc-primary justify-center py-3 text-sm font-semibold disabled:opacity-50' },
        h('i', { 'data-lucide':'shield-check', className:'w-4 h-4' }), scanning ? t('checking') : t('checkNow'))),
    h('div', { className: 'text-center' },
      h('button', { onClick:()=>setView('report-scam'), className:'btn-ghost text-sm' },
        h('i', { 'data-lucide':'flag', className:'w-4 h-4' }), t('reportScam'))));
}

// ═══════════ RESULT ═══════════
function ResultView({ scan, setView, t }) {
  const [showTech, setShowTech] = useState(false);
  const [showActions, setShowActions] = useState(true);
  if (!scan) return h('div', { className: 'text-center py-12', style:{color:'var(--text-muted)'} }, 'No scan.');

  const vc = scan.verdict === 'SAFE' ? { t:t('safe'), d:t('safeD'), ic:'check-circle', cls:'verdict-card--safe' }
    : scan.verdict === 'DANGEROUS' ? { t:t('danger'), d:t('dangerD'), ic:'shield-x', cls:'verdict-card--dangerous' }
    : { t:t('careful'), d:t('carefulD'), ic:'alert-triangle', cls:'verdict-card--suspicious' };

  return h('div', { className: 'max-w-3xl mx-auto space-y-5 py-6 fade-in' },
    h('div', { className: 'flex justify-between items-center' },
      h('button', { onClick:()=>setView('dashboard'), className:'btn-ghost text-sm' }, h('i', { 'data-lucide':'arrow-left', className:'w-4 h-4' }), t('backHist')),
      h('button', { onClick:()=>setView('landing'), className:'btn-soc-primary text-sm' }, h('i', { 'data-lucide':'plus', className:'w-4 h-4' }), t('newCheck'))),
    h('div', { className: `verdict-card ${vc.cls}` },
      h('div', { className: 'verdict-card__icon' }, h('i', { 'data-lucide': vc.ic, className: 'w-8 h-8' })),
      h('div', { className: 'verdict-card__title' }, vc.t),
      h('div', { className: 'verdict-card__subtitle' }, vc.d),
      h('div', { className: 'mt-3 text-xs font-mono', style:{color:'var(--text-muted)'} }, `${t('riskScore')}: ${scan.riskScore}/100 · ${t('confidence')}: ${scan.confidence}%`)),
    // API sources used
    scan.apiResults ? h('div', { className: 'soc-panel p-4' },
      h('div', { className: 'text-xs font-semibold uppercase tracking-wide mb-2', style:{color:'var(--accent-primary)'} }, t('apiSources')),
      h('div', { className: 'flex flex-wrap gap-2' },
        scan.apiResults.googleSafeBrowsing ? h('div', { className: `api-badge ${scan.apiResults.googleSafeBrowsing.matched ? 'api-badge--danger' : scan.apiResults.googleSafeBrowsing.checked ? 'api-badge--safe' : 'api-badge--off'}` },
          h('i', { 'data-lucide': scan.apiResults.googleSafeBrowsing.matched ? 'alert-circle' : scan.apiResults.googleSafeBrowsing.checked ? 'check-circle' : 'circle', className: 'w-3.5 h-3.5' }),
          t('gsbActive'), ' — ', scan.apiResults.googleSafeBrowsing.matched ? t('apiMatch') : scan.apiResults.googleSafeBrowsing.checked ? t('apiClear') : t('notChecked')) : null,
        scan.apiResults.virusTotal ? h('div', { className: `api-badge ${scan.apiResults.virusTotal.matched ? 'api-badge--danger' : scan.apiResults.virusTotal.checked ? 'api-badge--safe' : 'api-badge--off'}` },
          h('i', { 'data-lucide': scan.apiResults.virusTotal.matched ? 'alert-circle' : scan.apiResults.virusTotal.checked ? 'check-circle' : 'circle', className: 'w-3.5 h-3.5' }),
          t('vtActive'), ' — ', scan.apiResults.virusTotal.matched ? t('apiMatch') : scan.apiResults.virusTotal.checked ? t('apiClear') : t('notChecked')) : null)) : null,
    h('div', { className: 'soc-panel p-4' },
      h('div', { className: 'text-xs font-medium mb-2', style:{color:'var(--text-muted)'} }, t('checked')),
      h('div', { className: 'text-sm font-mono break-all p-3 rounded-lg', style:{background:'var(--bg-surface)', color:'var(--text-secondary)'} }, scan.target)),
    h('div', { className: 'expandable open' },
      h('button', { className: 'expandable__header' }, h('div', { className: 'flex items-center gap-2' }, h('i', { 'data-lucide':'help-circle', className:'w-4 h-4', style:{color:'var(--accent-primary)'} }), t('why'))),
      h('div', { className: 'expandable__body' }, h('p', { className: 'text-sm', style:{color:'var(--text-secondary)'} }, scan.summary))),
    scan.actions && scan.actions.length > 0 ? h('div', { className: `expandable ${showActions?'open':''}` },
      h('button', { className: 'expandable__header', onClick:()=>setShowActions(!showActions) },
        h('div', { className: 'flex items-center gap-2' }, h('i', { 'data-lucide':'list-checks', className:'w-4 h-4', style:{color:'var(--accent-primary)'} }), t('whatDo')),
        h('i', { 'data-lucide':'chevron-down', className:'w-4 h-4 expandable__chevron' })),
      h('div', { className: 'expandable__body space-y-2' }, scan.actions.map((a,i) =>
        h('div', { key:i, className: 'action-item' }, h('div', { className: 'action-item__number' }, i+1), h('div', null, a))))) : null,
    scan.signals && scan.signals.length > 0 ? h('div', { className: `expandable ${showTech?'open':''}` },
      h('button', { className: 'expandable__header', onClick:()=>setShowTech(!showTech) },
        h('div', { className: 'flex items-center gap-2' }, h('i', { 'data-lucide':'code', className:'w-4 h-4', style:{color:'var(--text-muted)'} }), t('techDetails')),
        h('i', { 'data-lucide':'chevron-down', className:'w-4 h-4 expandable__chevron' })),
      h('div', { className: 'expandable__body' }, scan.signals.map((s,i) =>
        h('div', { key:i, className: 'signal-row' },
          h('div', { className: 'signal-impact' }, `+${s.scoreImpact}`),
          h('div', { className: 'flex-1' },
            h('div', { className: 'flex items-center gap-2 mb-1' },
              h('span', { className: 'text-sm font-semibold', style:{color:'var(--text-primary)'} }, s.name),
              h('span', { className: BADGES[s.severity]||'badge-safe' }, s.severity),
              h('span', { className: 'text-xs font-mono', style:{color:'var(--text-muted)'} }, s.source)),
            h('div', { className: 'text-xs', style:{color:'var(--text-secondary)'} }, s.explanation)))))) : null,
    h('div', { className: 'flex justify-between items-center pt-2' },
      h('span', { className: 'text-xs font-mono', style:{color:'var(--text-muted)'} }, scan.id),
      h('div', { className: 'flex gap-2' },
        scan.verdict !== 'SAFE' ? h('button', { onClick:()=>setView('report-scam'), className:'btn-ghost text-xs', style:{color:'var(--severity-critical-text)'} }, h('i', { 'data-lucide':'flag', className:'w-3.5 h-3.5' }), t('reportScam')) : null,
        h('button', { onClick:()=>setView('reports'), className:'btn-ghost text-xs' }, h('i', { 'data-lucide':'file-text', className:'w-3.5 h-3.5' }), t('fullReport')))));
}

// ═══════════ DASHBOARD ═══════════
function DashboardView({ setView, scans, setScan, user, t }) {
  if (!user) return h(LoginGate, { t, setView });
  const s = scans.length, safe = scans.filter(x=>x.verdict==='SAFE').length, sus = scans.filter(x=>x.verdict==='SUSPICIOUS').length, dang = scans.filter(x=>x.verdict==='DANGEROUS').length;
  return h('div', { className: 'space-y-6 py-6 max-w-5xl mx-auto fade-in' },
    h('div', { className: 'flex justify-between items-center' },
      h('div', null, h('h1', { className: 'text-2xl font-bold', style:{color:'var(--text-primary)'} }, t('histTitle')), h('p', { className: 'text-sm mt-1', style:{color:'var(--text-secondary)'} }, t('histSub'))),
      h('button', { onClick:()=>setView('landing'), className:'btn-soc-primary text-sm' }, h('i', { 'data-lucide':'plus', className:'w-4 h-4' }), t('checkNowBtn'))),
    h('div', { className: 'grid grid-cols-2 md:grid-cols-4 gap-3' },
      h('div', { className: 'stat-card stat-card--accent' }, h('div', { className: 'stat-card__label' }, t('total')), h('div', { className: 'stat-card__value' }, s)),
      h('div', { className: 'stat-card stat-card--safe' }, h('div', { className: 'stat-card__label' }, t('safeLbl')), h('div', { className: 'stat-card__value' }, safe)),
      h('div', { className: 'stat-card stat-card--warning' }, h('div', { className: 'stat-card__label' }, t('susLbl')), h('div', { className: 'stat-card__value' }, sus)),
      h('div', { className: 'stat-card stat-card--danger' }, h('div', { className: 'stat-card__label' }, t('dangLbl')), h('div', { className: 'stat-card__value' }, dang))),
    h('div', { className: 'soc-panel' },
      h('div', { className: 'p-4', style:{borderBottom:'1px solid var(--border-default)'} }, h('h3', { className: 'text-sm font-semibold', style:{color:'var(--text-primary)'} }, t('recent'))),
      s === 0 ? h('div', { className: 'text-center py-12' },
        h('i', { 'data-lucide':'search', className:'w-10 h-10 mx-auto mb-3', style:{color:'var(--text-muted)'} }),
        h('p', { className: 'text-sm', style:{color:'var(--text-secondary)'} }, t('noScans')),
        h('button', { onClick:()=>setView('landing'), className:'btn-soc-primary text-sm mt-4' }, t('checkNowBtn')))
      : h('div', { className: 'overflow-x-auto' },
          h('table', { className: 'w-full text-left table-dense' },
            h('thead', null, h('tr', null, h('th',null,'ID'), h('th',null,'Target'), h('th',null,t('riskScore')), h('th',null,'Result'), h('th',null,''))),
            h('tbody', null, scans.map((sc,i) => h('tr', { key:i },
              h('td', { className: 'font-mono text-xs font-semibold', style:{color:'var(--accent-primary)'} }, sc.id),
              h('td', { className: 'max-w-[200px] truncate text-sm', style:{color:'var(--text-secondary)'} }, sc.target),
              h('td', { className: 'font-mono text-sm font-bold' }, `${sc.riskScore || sc.risk_score || 0}/100`),
              h('td', null, h('span', { className: BADGES[sc.severity]||'badge-safe' }, sc.verdict)),
              h('td', null, h('button', { onClick:()=>{setScan(sc);setView('result');}, className:'btn-ghost text-xs' }, t('details'))))))))));
}

// ═══════════ EXPLAINABLE AI ═══════════
function ExplainableAIView({ t }) {
  const [w, setW] = useState({ a:28, b:18, c:24, d:16, e:20, f:10 });
  const total = Math.min(Object.values(w).reduce((a,c)=>a+c,0), 100);
  const v = total >= 75 ? 'DANGEROUS' : total >= 45 ? 'SUSPICIOUS' : 'SAFE';
  const color = v==='DANGEROUS'?'var(--verdict-dangerous)':v==='SUSPICIOUS'?'var(--verdict-suspicious)':'var(--verdict-safe)';
  const sliders = [
    { k:'a', l:t('fakeBrand'), d:t('fakeBrandD'), max:35, ic:'building-2' },
    { k:'b', l:t('badTLD'), d:t('badTLDD'), max:25, ic:'globe' },
    { k:'c', l:t('scare'), d:t('scareD'), max:30, ic:'alert-triangle' },
    { k:'d', l:t('askPwd'), d:t('askPwdD'), max:25, ic:'key' },
    { k:'e', l:t('askMoney'), d:t('askMoneyD'), max:25, ic:'credit-card' },
    { k:'f', l:t('reported'), d:t('reportedD'), max:25, ic:'database' }
  ];
  return h('div', { className: 'max-w-3xl mx-auto space-y-6 py-6 fade-in' },
    h('div', null, h('h1', { className: 'text-2xl font-bold', style:{color:'var(--text-primary)'} }, t('howTitle')), h('p', { className: 'text-sm', style:{color:'var(--text-secondary)'} }, t('howSub'))),
    h('div', { className: 'soc-panel p-5' },
      h('div', { className: 'flex items-center justify-between mb-3' },
        h('div', null, h('div', { className: 'text-xs', style:{color:'var(--text-muted)'} }, t('score')), h('div', { className: 'text-3xl font-bold mt-1', style:{color} }, `${total}/100`)),
        h('div', { className: 'text-right' }, h('div', { className: 'text-xs', style:{color:'var(--text-muted)'} }, t('says')), h('div', { className: 'text-base font-bold mt-1', style:{color} }, v==='DANGEROUS'?t('wouldDanger'):v==='SUSPICIOUS'?t('wouldSus'):t('wouldSafe')))),
      h('div', { className: 'progress-bar' }, h('div', { className: 'progress-bar__fill', style:{width:`${total}%`,background:color} }))),
    h('div', { className: 'space-y-3' }, sliders.map(s =>
      h('div', { key:s.k, className: 'soc-panel p-4' },
        h('div', { className: 'flex items-start gap-3 mb-3' },
          h('i', { 'data-lucide': s.ic, className: 'w-4 h-4 mt-0.5', style:{color:'var(--accent-primary)'} }),
          h('div', { className: 'flex-1' },
            h('div', { className: 'flex justify-between' }, h('span', { className: 'text-sm font-semibold', style:{color:'var(--text-primary)'} }, s.l), h('span', { className: 'text-sm font-bold font-mono', style:{color} }, `+${w[s.k]}`)),
            h('div', { className: 'text-xs', style:{color:'var(--text-muted)'} }, s.d))),
        h('input', { type:'range', min:0, max:s.max, value:w[s.k], onChange:e=>setW({...w,[s.k]:Number(e.target.value)}) })))));
}

// ═══════════ THREATS ═══════════
function ThreatsView({ setView, t }) {
  const [threats, setThreats] = useState([]);
  const [reports, setReports] = useState([]);
  useEffect(() => { api.getThreats().then(r=>{if(r.threats)setThreats(r.threats);}); api.getReports().then(r=>{if(r.reports)setReports(r.reports);}); }, []);

  return h('div', { className: 'max-w-3xl mx-auto space-y-6 py-6 fade-in' },
    h('div', { className: 'flex justify-between items-center' },
      h('div', null, h('h1', { className: 'text-2xl font-bold', style:{color:'var(--text-primary)'} }, t('threatsTitle')), h('p', { className: 'text-sm mt-1', style:{color:'var(--text-secondary)'} }, t('threatsSub'))),
      h('button', { onClick:()=>setView('report-scam'), className:'btn-soc-primary text-sm' }, h('i', { 'data-lucide':'flag', className:'w-4 h-4' }), t('reportScam'))),
    threats.length === 0 && reports.length === 0 ? h('div', { className: 'soc-panel p-8 text-center', style:{color:'var(--text-muted)'} },
      h('i', { 'data-lucide':'shield', className:'w-10 h-10 mx-auto mb-3' }), h('p', null, t('noThreats'))) : null,
    threats.map((thr,i) => h('div', { key:i, className: 'threat-card space-y-3' },
      h('div', { className: 'flex items-start justify-between gap-3' },
        h('div', null,
          h('div', { className: 'text-sm font-mono break-all font-semibold', style:{color:'var(--text-primary)'} }, thr.target),
          h('div', { className: 'flex items-center gap-2 mt-1' },
            h('span', { className: BADGES[thr.severity]||'badge-suspicious' }, thr.severity),
            h('span', { className: 'text-xs font-mono', style:{color:'var(--accent-primary)'} }, thr.source),
            h('span', { className: 'text-xs', style:{color:'var(--text-muted)'} }, thr.threat_type)))),
      thr.description ? h('p', { className: 'text-sm', style:{color:'var(--text-secondary)'} }, thr.description) : null,
      h('div', { className: 'text-xs', style:{color:'var(--text-muted)'} }, new Date(thr.created_at).toLocaleString()))),
    reports.length > 0 ? h('div', { className: 'space-y-3' },
      h('h2', { className: 'text-lg font-bold', style:{color:'var(--text-primary)'} }, t('comReports')),
      reports.slice(0,10).map((r,i) => h('div', { key:i, className: 'soc-panel p-4' },
        h('div', { className: 'flex items-center justify-between' },
          h('div', { className: 'min-w-0' },
            h('div', { className: 'text-sm font-mono break-all', style:{color:'var(--text-primary)'} }, r.target),
            r.description ? h('p', { className: 'text-xs mt-1', style:{color:'var(--text-secondary)'} }, r.description) : null),
          h('span', { className: 'badge-suspicious text-xs flex-shrink-0' }, t('underReview')))))) : null);
}

// ═══════════ REPORT SCAM ═══════════
function ReportScamView({ setView, token, t }) {
  const [type, setType] = useState('url');
  const [target, setTarget] = useState('');
  const [desc, setDesc] = useState('');
  const [done, setDone] = useState(false);
  const [loading, setLoading] = useState(false);
  const submit = async () => {
    if (!target.trim()) return;
    setLoading(true);
    try { await api.reportScam({ type, target, description: desc }, token); setDone(true); } catch(e){}
    finally { setLoading(false); }
  };
  if (done) return h('div', { className: 'max-w-xl mx-auto py-12 text-center fade-in' },
    h('div', { className: 'soc-panel p-8' },
      h('i', { 'data-lucide':'check-circle', className:'w-12 h-12 mx-auto mb-4 text-safe' }),
      h('h2', { className: 'text-xl font-bold mb-2', style:{color:'var(--text-primary)'} }, t('submitted')),
      h('button', { onClick:()=>setView('landing'), className:'btn-soc-primary text-sm mt-4' }, t('newCheck'))));
  return h('div', { className: 'max-w-xl mx-auto space-y-5 py-6 fade-in' },
    h('h1', { className: 'text-2xl font-bold', style:{color:'var(--text-primary)'} }, t('rptTitle')),
    h('p', { className: 'text-sm', style:{color:'var(--text-secondary)'} }, t('rptSub')),
    h('div', { className: 'soc-panel p-5 space-y-4' },
      h('div', { className: 'space-y-2' },
        h('label', { className: 'text-sm font-medium', style:{color:'var(--text-primary)'} }, t('rptType')),
        h('div', { className: 'flex gap-2' },
          [{v:'url',l:t('rptUrl')},{v:'phone',l:t('rptPhone')},{v:'message',l:t('rptMessage')}].map(o =>
            h('button', { key:o.v, onClick:()=>setType(o.v), className:`nav-item ${type===o.v?'active':''}` }, o.l)))),
      h(type === 'message' ? 'textarea' : 'input', { type:'text', rows:type==='message'?4:undefined, value:target, onChange:e=>setTarget(e.target.value), className:'cs-input', placeholder:t('rptTarget') }),
      h('textarea', { rows:3, value:desc, onChange:e=>setDesc(e.target.value), className:'cs-input', placeholder:t('rptDesc') }),
      h('button', { onClick:submit, disabled:loading||!target.trim(), className:'w-full btn-soc-primary justify-center py-3 text-sm font-semibold disabled:opacity-50' },
        h('i', { 'data-lucide':'flag', className:'w-4 h-4' }), loading ? t('checking') : t('submit'))));
}

// ═══════════ REPORTS ═══════════
function ReportsView({ scan, t }) {
  const r = scan || { id:'N/A', target:'N/A', verdict:'N/A', severity:'N/A', riskScore:0, confidence:0, summary:'No data.', signals:[], actions:[] };
  return h('div', { className: 'max-w-3xl mx-auto space-y-5 py-6 fade-in' },
    h('div', { className: 'flex justify-between items-center' },
      h('div', null, h('h1', { className: 'text-2xl font-bold', style:{color:'var(--text-primary)'} }, t('reportTitle')), h('p', { className: 'text-sm mt-1', style:{color:'var(--text-secondary)'} }, r.id)),
      h('button', { onClick:()=>window.print(), className:'btn-soc-primary text-sm' }, h('i', { 'data-lucide':'printer', className:'w-4 h-4' }), t('print'))),
    h('div', { className: 'soc-panel p-5 space-y-3' },
      h('h2', { className: 'text-sm font-bold uppercase tracking-wide', style:{color:'var(--accent-primary)'} }, t('found')),
      h('div', { className: 'p-3 rounded-lg', style:{background:'var(--bg-surface)'} }, h('div', { className: 'text-sm font-mono break-all', style:{color:'var(--text-primary)'} }, r.target)),
      h('p', { className: 'text-sm', style:{color:'var(--text-secondary)'} }, r.summary)),
    h('div', { className: 'soc-panel p-5' },
      h('h2', { className: 'text-sm font-bold uppercase tracking-wide mb-2', style:{color:'var(--accent-primary)'} }, t('serious')),
      h('div', { className: 'flex items-center gap-3' }, h('span', { className: `${BADGES[r.severity]||'badge-safe'} text-sm px-3 py-1` }, r.verdict),
        h('span', { className: 'text-sm font-mono', style:{color:'var(--text-muted)'} }, `${r.riskScore}/100 · ${r.confidence}%`))),
    r.actions && r.actions.length > 0 ? h('div', { className: 'soc-panel p-5' },
      h('h2', { className: 'text-sm font-bold uppercase tracking-wide mb-2', style:{color:'var(--accent-primary)'} }, t('shouldDo')),
      h('div', { className: 'space-y-2' }, r.actions.map((a,i) => h('div', { key:i, className: 'action-item' }, h('div', { className: 'action-item__number' }, i+1), h('div', { className: 'text-sm' }, a))))) : null);
}

// ═══════════ ADMIN (Real data from stats table) ═══════════
function AdminView({ t, isAdmin, setView }) {
  const [stats, setStats] = useState(null);
  const chartRef = useRef(null);
  const chartInst = useRef(null);

  if (!isAdmin) return h(LoginGate, { t, setView });

  useEffect(() => {
    api.getStats().then(r => { if(r.stats) setStats(r.stats); });
    // Realtime subscription for stats
    if (sb) {
      const chan = sb.channel('stats-live').on('postgres_changes', { event:'UPDATE', schema:'public', table:'stats' }, payload => {
        setStats(payload.new);
      }).subscribe();
      return () => { sb.removeChannel(chan); };
    }
  }, []);

  useEffect(() => {
    if (!chartRef.current || !stats || !window.Chart) return;
    if (chartInst.current) chartInst.current.destroy();
    const root = getComputedStyle(document.documentElement);
    const data = [
      { label: 'URL', value: stats.url_scans || 0, color: root.getPropertyValue('--accent-primary').trim() || '#58a6ff' },
      { label: 'Message', value: stats.message_scans || 0, color: root.getPropertyValue('--accent-secondary').trim() || '#a371f7' },
      { label: 'QR', value: stats.qr_scans || 0, color: root.getPropertyValue('--verdict-safe').trim() || '#3fb950' },
      { label: 'Image', value: stats.image_scans || 0, color: root.getPropertyValue('--verdict-suspicious').trim() || '#d29922' },
    ];
    chartInst.current = new Chart(chartRef.current.getContext('2d'), {
      type: 'doughnut',
      data: { labels: data.map(d=>d.label), datasets: [{ data: data.map(d=>d.value), backgroundColor: data.map(d=>d.color+'88'), borderColor: data.map(d=>d.color), borderWidth: 2 }] },
      options: { responsive:true, maintainAspectRatio:false, cutout:'65%',
        plugins: { tooltip: { enabled:true, padding:10, cornerRadius:8 }, legend: { position:'bottom', labels: { color: root.getPropertyValue('--text-secondary').trim(), font: { family:'Inter', size:11 } } } } }
    });
    return () => { if(chartInst.current) chartInst.current.destroy(); };
  }, [stats]);

  if (!stats) return h('div', { className: 'max-w-5xl mx-auto py-12 text-center', style:{color:'var(--text-muted)'} }, 'Loading...');

  return h('div', { className: 'space-y-6 py-6 max-w-5xl mx-auto fade-in' },
    h('div', null, h('h1', { className: 'text-2xl font-bold', style:{color:'var(--text-primary)'} }, t('adminTitle')), h('p', { className: 'text-sm', style:{color:'var(--text-secondary)'} }, t('adminSub'))),
    stats.total_scans === 0 ? h('div', { className: 'soc-panel p-8 text-center' },
      h('i', { 'data-lucide':'bar-chart-3', className:'w-10 h-10 mx-auto mb-3', style:{color:'var(--text-muted)'} }),
      h('p', { className: 'text-sm', style:{color:'var(--text-muted)'} }, t('noData')))
    : h('div', { className: 'space-y-4' },
        h('div', { className: 'grid grid-cols-2 md:grid-cols-4 gap-3' },
          h('div', { className: 'stat-card stat-card--accent' }, h('div', { className: 'stat-card__label' }, t('totalScans')), h('div', { className: 'stat-card__value' }, stats.total_scans)),
          h('div', { className: 'stat-card stat-card--danger' }, h('div', { className: 'stat-card__label' }, t('threatsFound')), h('div', { className: 'stat-card__value' }, stats.dangerous_count)),
          h('div', { className: 'stat-card stat-card--safe' }, h('div', { className: 'stat-card__label' }, t('safeScans')), h('div', { className: 'stat-card__value' }, stats.safe_count)),
          h('div', { className: 'stat-card stat-card--warning' }, h('div', { className: 'stat-card__label' }, t('susScans')), h('div', { className: 'stat-card__value' }, stats.suspicious_count))),
        h('div', { className: 'soc-panel p-5' },
          h('h3', { className: 'text-sm font-bold mb-3', style:{color:'var(--text-primary)'} }, t('scanTypes')),
          h('div', { style:{height:250} }, h('canvas', { ref:chartRef })))));
}

// ═══════════ SETTINGS ═══════════
function SettingsView({ user, logout, theme, setTheme, lang, setLang, t }) {
  if (!user) return h(LoginGate, { t, setView: ()=>{} });
  return h('div', { className: 'max-w-3xl mx-auto space-y-5 py-6 fade-in' },
    h('h1', { className: 'text-2xl font-bold', style:{color:'var(--text-primary)'} }, t('settTitle')),
    h('div', { className: 'soc-panel p-5' },
      h('h3', { className: 'text-sm font-bold mb-4', style:{color:'var(--text-primary)'} }, t('appearance')),
      h('div', { className: 'flex items-center justify-between mb-3' },
        h('span', { className: 'text-sm', style:{color:'var(--text-primary)'} }, t('theme')),
        h('div', { className: 'flex gap-2' },
          h('button', { onClick:()=>{setThemeCls('light');setTheme('light');}, className:`nav-item ${theme==='light'?'active':''}` }, t('light')),
          h('button', { onClick:()=>{setThemeCls('dark');setTheme('dark');}, className:`nav-item ${theme==='dark'?'active':''}` }, t('dark')))),
      h('div', { className: 'flex items-center justify-between' },
        h('span', { className: 'text-sm', style:{color:'var(--text-primary)'} }, t('language')),
        h('div', { className: 'flex gap-2' },
          h('button', { onClick:()=>{setLang('en');localStorage.setItem('cybershield_lang','en');}, className:`nav-item ${lang==='en'?'active':''}` }, 'English'),
          h('button', { onClick:()=>{setLang('hi');localStorage.setItem('cybershield_lang','hi');}, className:`nav-item ${lang==='hi'?'active':''}` }, 'हिन्दी')))),
    h('div', { className: 'soc-panel p-5' },
      h('h3', { className: 'text-sm font-bold mb-3', style:{color:'var(--text-primary)'} }, t('account')),
      h('div', { className: 'grid grid-cols-1 sm:grid-cols-2 gap-3' },
        h('div', { className: 'info-cell' }, h('div', { className: 'info-cell__label' }, t('email')), h('div', { className: 'info-cell__value' }, user.email)),
        h('div', { className: 'info-cell' }, h('div', { className: 'info-cell__label' }, t('userId')), h('div', { className: 'info-cell__value font-mono text-xs break-all' }, user.id)))),
    h('div', { className: 'soc-panel p-5' },
      h('h3', { className: 'text-sm font-bold mb-2', style:{color:'var(--text-primary)'} }, t('privacy')),
      [t('p1'),t('p2'),t('p3')].map((p,i) => h('div', { key:i, className: 'flex items-start gap-2 text-sm mb-1', style:{color:'var(--text-secondary)'} },
        h('i', { 'data-lucide':'check-circle', className:'w-4 h-4 mt-0.5 text-safe flex-shrink-0' }), p))),
    h('div', { className: 'soc-panel p-5 flex justify-between items-center' },
      h('div', null, h('div', { className: 'text-sm font-medium', style:{color:'var(--text-primary)'} }, t('signOut'))),
      h('button', { onClick:logout, className:'btn-cs-secondary text-sm', style:{color:'var(--severity-critical-text)'} }, h('i', { 'data-lucide':'log-out', className:'w-4 h-4' }), t('signOut'))));
}

// ═══════════ MAIN APP ═══════════
function App() {
  const [view, setView] = useState(() => { try { return JSON.parse(localStorage.getItem('cs_user')) ? 'landing' : 'auth'; } catch(e) { return 'auth'; } });
  const [theme, setTheme] = useState(getTheme);
  const [lang, setLang] = useState(getLang);
  const [user, setUser] = useState(() => { try { return JSON.parse(localStorage.getItem('cs_user')); } catch(e) { return null; }});
  const [token, setToken] = useState(() => localStorage.getItem('cs_token') || null);
  const [scans, setScans] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [scan, setScan] = useState(null);
  const [admin, setAdmin] = useState(false);

  const t = useCallback(k => (T[lang] && T[lang][k]) || T.en[k] || k, [lang]);

  useEffect(() => {
    if (user && token && token !== 'demo') {
      api.getUser(token).then(r => { if (r.isAdmin) setAdmin(true); }).catch(()=>{});
      api.getScans(token).then(r => { if (r.scans) { setScans(r.scans); setScan(r.scans[0]); }}).catch(()=>{});
      api.getAlerts(token).then(r => { if (r.alerts) setAlerts(r.alerts); }).catch(()=>{});
      // Realtime scan updates
      if (sb) {
        const chan = sb.channel('my-scans').on('postgres_changes',
          { event:'INSERT', schema:'public', table:'scans', filter:`user_id=eq.${user.id}` },
          payload => { setScans(prev => [payload.new, ...prev]); }
        ).subscribe();
        return () => { sb.removeChannel(chan); };
      }
    } else if (user && token === 'demo') {
      // Demo mode — load from local API
      api.getScans('').then(r => { if (r.scans) { setScans(r.scans); setScan(r.scans[0]); }}).catch(()=>{});
      setAdmin(true); // demo gets admin access
    }
  }, [user, token]);

  useEffect(() => { if (window.lucide) setTimeout(()=>window.lucide.createIcons(), 50); }, [view, user, theme, lang]);

  const onAuth = (u, tk) => { setUser(u); setToken(tk); setView('landing'); };
  const logout = async () => {
    if (sb) try { await sb.auth.signOut(); } catch(e){}
    localStorage.removeItem('cs_token'); localStorage.removeItem('cs_user');
    setUser(null); setToken(null); setScans([]); setAlerts([]); setAdmin(false); setView('auth');
  };

  if (!user) return h(AuthView, { onAuth, t });

  return h('div', { className: 'min-h-screen flex flex-col', style:{background:'var(--bg-page)'} },
    h(Navbar, { view, setView, user, logout, theme, setTheme, lang, setLang, alerts, t, isAdmin: admin }),
    h('main', { className: 'flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 lg:px-8 pb-20 md:pb-12' },
      view === 'auth' ? h(AuthView, { onAuth, t }) : null,
      view === 'landing' ? h(ScannerView, { setView, setScan, setScans, scans, token, t }) : null,
      view === 'dashboard' ? h(DashboardView, { setView, scans, setScan, user, t }) : null,
      view === 'result' ? h(ResultView, { scan, setView, t }) : null,

      view === 'threats' ? h(ThreatsView, { setView, t }) : null,
      view === 'reports' ? h(ReportsView, { scan, t }) : null,
      view === 'admin' ? h(AdminView, { t, isAdmin: admin, setView }) : null,
      view === 'settings' ? h(SettingsView, { user, logout, theme, setTheme, lang, setLang, t }) : null,
      view === 'report-scam' ? h(ReportScamView, { setView, token, t }) : null),
    user ? h(MobileNav, { view, setView, t }) : null,
    h('footer', { className: 'hidden md:block py-4 text-center text-xs', style:{borderTop:'1px solid var(--border-default)', background:'var(--bg-secondary)', color:'var(--text-muted)'} }, t('footer')));
}

ReactDOM.createRoot(document.getElementById('root')).render(h(App));
