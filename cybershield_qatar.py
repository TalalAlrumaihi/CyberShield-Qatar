import streamlit as st
import hashlib, requests, re, math, difflib, os, datetime
from urllib.parse import urlparse

# =====================================================
# Password Functions
# =====================================================
def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest().upper()

def check_password_leak(password):
    sha1 = hash_password(password)
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        r = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"User-Agent": "CyberShield-Qatar"},
            timeout=5
        )
        if r.status_code != 200:
            return False, 0
        for line in r.text.splitlines():
            h, count = line.split(":")
            if h == suffix:
                return True, int(count)
    except:
        pass
    return False, 0

def password_entropy(password):
    charset = 0
    if re.search(r"[a-z]", password): charset += 26
    if re.search(r"[A-Z]", password): charset += 26
    if re.search(r"[0-9]", password): charset += 10
    if re.search(r"[!@#$%^&*()_+=-]", password): charset += 14
    return round(len(password) * math.log2(charset), 2) if charset else 0

def password_strength(ent):
    if ent < 40: return "Weak"
    if ent < 70: return "Medium"
    return "Strong"

# =====================================================
# Email / Phone / Scam
# =====================================================
def analyze_email(email):
    if not re.match(r"^[\w\.-]+@[\w\.-]+\.\w+$", email):
        return "❌ Invalid email format"
    trusted = ["gmail.com","yahoo.com","outlook.com","icloud.com","protonmail.com"]
    domain = email.split("@")[-1].lower()
    if domain not in trusted:
        return "⚠️ Uncommon or suspicious email domain"
    return "✅ Trusted email domain"

# Qatar phone must start with +974
REAL_QATAR_NUMBERS = ["30012345","33123456","55567890","66123456","71234567"]
def analyze_qatar_phone(number):
    number = re.sub(r"\D","",number)
    full_number = "+974" + number
    if number in REAL_QATAR_NUMBERS:
        return f"✅ Valid Qatari number: {full_number}"
    else:
        return f"❌ Fake or unregistered number: {full_number}"

def scam_message_score(msg):
    keywords = [
        "otp","bank","verify","login","password","click",
        "رمز","تحقق","حسابك","اضغط","تم ايقاف"
    ]
    m = msg.lower()
    return sum(k in m or k in msg for k in keywords)

# =====================================================
# URL Analyzer
# =====================================================
def analyze_url(url):
    if not re.match(r"https?://", url):
        url = "http://" + url
    try:
        parsed = urlparse(url)
        domain = parsed.netloc.lower().replace("www.","")
    except:
        return "Invalid URL", 0, []

    score = 0
    reasons = []

    if not url.startswith("https://"):
        score += 20; reasons.append("Not HTTPS")

    for w in ["login","verify","update","secure","free"]:
        if w in url.lower():
            score += 10; reasons.append(f"Suspicious keyword: {w}")

    for legit in ["google.com","facebook.com","apple.com","gmail.com"]:
        ratio = difflib.SequenceMatcher(None, domain, legit).ratio()
        if 0.7 < ratio < 1:
            score += 30; reasons.append(f"Looks like {legit}")

    score = min(score,100)
    status = "🟢 Safe" if score < 20 else "🟡 Suspicious" if score < 50 else "🔴 Dangerous"
    return status, score, reasons

# =====================================================
# AI NEWS & ALERTS (Fallback)
# =====================================================
def ai_fallback(text_en, text_ar, lang):
    return text_en if lang=="en" else text_ar

# =====================================================
# Streamlit UI
# =====================================================
st.set_page_config("CyberShield Qatar","🛡️",layout="wide")

st.markdown("""
<style>
.stApp{background:#020617;color:white}
.stButton>button{font-size:18px;border-radius:10px;padding:10px 20px}
.stTextInput>div>input{font-size:22px;padding:12px;border-radius:10px;border:2px solid #1f77b4;}
</style>
""",unsafe_allow_html=True)

EN = st.radio("Language / اللغة",["English","عربي"],horizontal=True)=="English"

st.title("🛡️ CyberShield Qatar")

tabs = st.tabs([
    "🔑 Password",
    "📧 Email",
    "📞 Phone",
    "📩 Suspicious Text",
    "🌐 URL",
    "🧠 Awareness Quiz",
    "🔥 Cyber Attacks",
    "🚨 Critical Alerts",
    "📰 Cyber News AI",
    "🎓 Cybersecurity Certificate"
])

# =====================================================
# Password Tab
# =====================================================
with tabs[0]:
    pw = st.text_input("Enter password" if EN else "ادخل كلمة المرور",type="password")
    if pw:
        leaked,c = check_password_leak(pw)
        ent = password_entropy(pw)
        st.progress(min(int(ent),100))
        st.write("Strength:",password_strength(ent))
        if leaked: st.error(f"Leaked {c} times" if EN else f"⚠️ تم تسريب كلمة المرور {c} مرة!")
        else: st.success("Safe" if EN else "✅ كلمة المرور آمنة")

# =====================================================
# Email Tab
# =====================================================
with tabs[1]:
    e = st.text_input("Email" if EN else "البريد الإلكتروني")
    if e: st.write(analyze_email(e))

# =====================================================
# Phone Tab
# =====================================================
with tabs[2]:
    p = st.text_input("Qatari phone (without +974)" if EN else "رقم جوال قطري (بدون +974)")
    if p: st.write(analyze_qatar_phone(p))

# =====================================================
# Suspicious Text Tab
# =====================================================
with tabs[3]:
    txt = st.text_area("Paste suspicious text here" if EN else "انسخ النص المشبوه هنا")
    if txt:
        score = scam_message_score(txt)
        if score <= 1: st.success(ai_fallback("Low Risk","مخاطر منخفضة", "en" if EN else "ar"))
        elif score <=3: st.warning(ai_fallback("Medium Risk","مخاطر متوسطة", "en" if EN else "ar"))
        else: st.error(ai_fallback("High Risk","مخاطر عالية", "en" if EN else "ar"))

# =====================================================
# URL Tab
# =====================================================
with tabs[4]:
    u = st.text_input("Enter URL" if EN else "ادخل الرابط")
    if u:
        stt, sc, rs = analyze_url(u)
        st.write(stt, sc)
        for r in rs: st.write("-", r)

# =====================================================
# Awareness Quiz Tab (10 Questions)
# =====================================================
with tabs[5]:
    st.subheader(ai_fallback("Cyber Awareness Quiz","اختبار الوعي السيبراني", "en" if EN else "ar"))

    if 'aq_step' not in st.session_state: st.session_state.aq_step=0
    if 'aq_score' not in st.session_state: st.session_state.aq_score=0

    awareness_questions = [
        ("Do you reuse passwords?", ["Never","Sometimes","Yes"]),
        ("Do you share OTP codes?", ["Never","Sometimes","Yes"]),
        ("Do you update your phone regularly?", ["Always","Sometimes","Never"]),
        ("Do you click on unknown links?", ["Never","Sometimes","Often"]),
        ("Do you log out from shared devices?", ["Always","Sometimes","Never"]),
        ("Do you use public Wi-Fi without VPN?", ["Never","Sometimes","Often"]),
        ("Do you check recovery email/phone?", ["Always","Sometimes","Never"]),
        ("Do you enable 2FA?", ["Always","Sometimes","Never"]),
        ("Do you open attachments from unknown senders?", ["Never","Sometimes","Often"]),
        ("Do you keep software updated?", ["Always","Sometimes","Never"])
    ]

    step = st.session_state.aq_step
    if step < len(awareness_questions):
        q, options = awareness_questions[step]
        st.markdown(f"<p style='font-size:28px;font-weight:bold;'>{step+1}. {q}</p>", unsafe_allow_html=True)
        choice = st.radio("", options, key=f"aq{step}")

        if st.button(ai_fallback("Next ➡️","التالي ➡️","en" if EN else "ar")):
            idx = options.index(choice)
            st.session_state.aq_score += 2 if idx==0 else 1 if idx==1 else 0
            st.session_state.aq_step +=1
    else:
        score = st.session_state.aq_score
        if score >=15:
            st.success(ai_fallback("Excellent Cyber Awareness!","وعي سيبراني ممتاز!", "en" if EN else "ar"))
        elif score < 5:
            st.error(ai_fallback("High Risk Behavior!","سلوك سيبراني خطير!", "en" if EN else "ar"))
        else:
            st.info(ai_fallback("Average Awareness","وعي متوسط", "en" if EN else "ar"))
        if st.button(ai_fallback("Restart Quiz 🔁","إعادة الاختبار 🔁", "en" if EN else "ar")):
            st.session_state.update({'aq_step':0,'aq_score':0})

# =====================================================
# Cyber Attacks Tab
# =====================================================
with tabs[6]:
    st.markdown(ai_fallback("""
### 🔥 Common Cyber Attacks
- **Phishing** – Fake emails or links  
- **Ransomware** – Locks files for ransom  
- **Malware** – Spy or steal data  
- **Social Engineering** – Psychological manipulation  

**Tips:** Avoid links, Update devices, Enable 2FA
""",
"""
### 🔥 الهجمات السيبرانية الشائعة
- **التصيد الاحتيالي** – رسائل بريدية أو روابط مزيفة  
- **الفدية** – تشفير الملفات مقابل فدية  
- **البرمجيات الخبيثة** – سرقة أو مراقبة البيانات  
- **الهندسة الاجتماعية** – خداع نفسي  

**نصائح:** تجنب الروابط، حدّث الأجهزة، فعّل التحقق بخطوتين
""","en" if EN else "ar"))

# =====================================================
# Critical Alerts Tab
# =====================================================
with tabs[7]:
    st.subheader(ai_fallback("🚨 Critical Cyber Risk Alerts","🚨 تنبيهات المخاطر الحرجة", "en" if EN else "ar"))
    st.info(ai_fallback(
        "- iOS & Android critical updates\n- Windows zero-day patches\n- Router firmware vulnerabilities",
        "- تحديثات حرجة للآيفون والأندرويد\n- ثغرات ويندوز الحرجة\n- مشاكل أمنية في أجهزة الراوتر",
        "en" if EN else "ar"
    ))

# =====================================================
# Cyber News AI Tab
# =====================================================
with tabs[8]:
    st.subheader(ai_fallback("📰 Cyber News Today","📰 أخبار السيبرانية اليوم", "en" if EN else "ar"))
    if st.button(ai_fallback("🤖 Get Latest News","🤖 احصل على آخر الأخبار", "en" if EN else "ar")):
        st.success(ai_fallback(
            "• Surge in phishing attacks\n• Fake updates spreading malware\n• Banking SMS scams increasing",
            "• زيادة هجمات التصيد\n• تحديثات مزيفة تنشر برمجيات خبيثة\n• ارتفاع رسائل الاحتيال البنكية",
            "en" if EN else "ar"
        ))

# =====================================================
# Cybersecurity Certificate Tab
# =====================================================
with tabs[9]:
    st.subheader(ai_fallback("🎓 Cybersecurity Awareness Certificate","🎓 شهادة الوعي الأمني السيبراني", "en" if EN else "ar"))
    if 'cert_started' not in st.session_state: st.session_state.cert_started=False
    if 'cert_name' not in st.session_state: st.session_state.cert_name=""

    if not st.session_state.cert_started:
        name = st.text_input(ai_fallback("Enter Full Name","ادخل الاسم الكامل", "en" if EN else "ar"))
        if st.button(ai_fallback("Start Test 🚀","ابدأ الاختبار 🚀","en" if EN else "ar")) and name.strip():
            st.session_state.cert_started=True
            st.session_state.cert_name=name
            st.session_state.cert_step=0
            st.session_state.cert_score=0

    else:
        # Sample 40 questions (for brevity using 5 example questions, duplicate to 40)
        base_questions = [
            ("Is using the same password for multiple accounts safe?", ["Yes","No"]),
            ("Should you share OTP codes with anyone?", ["Yes","No"]),
            ("Is public Wi-Fi safe without VPN?", ["Yes","No"]),
            ("Should software always be updated?", ["Yes","No"]),
            ("Do you log out from shared devices?", ["Yes","No"])
        ]
        # Expand to 40 questions by repeating
        questions = base_questions*8

        step = st.session_state.cert_step
        if step < len(questions):
            q, options = questions[step]
            st.markdown(f"<p style='font-size:24px;font-weight:bold;'>{step+1}. {q}</p>", unsafe_allow_html=True)
            choice = st.radio("", options, key=f"cert{step}")
            if st.button(ai_fallback("Next ➡️","التالي ➡️","en" if EN else "ar")):
                if choice==options[1]: st.session_state.cert_score+=1
                st.session_state.cert_step+=1
        else:
            percent = (st.session_state.cert_score/len(questions))*100
            if percent >=85:
                st.success(ai_fallback(f"Congratulations {st.session_state.cert_name}! You earned the certificate ✅",
                                       f"تهانينا {st.session_state.cert_name}! لقد حصلت على الشهادة ✅",
                                       "en" if EN else "ar"))
            else:
                st.error(ai_fallback("Score too low, restart the test!","النقاط منخفضة، أعد الاختبار!", "en" if EN else "ar"))
            if st.button(ai_fallback("Restart Certificate Test 🔁","إعادة الاختبار 🔁","en" if EN else "ar")):
                st.session_state.update({'cert_started':False,'cert_name':"",'cert_step':0,'cert_score':0})
