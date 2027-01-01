"""Cyber Fraud Shield - Streamlit website. Run: streamlit run app.py"""
import base64
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import sqlite3

import pandas as pd
import streamlit as st

DB = "fraud.db"
JSON_FILE = "data.json"
TYPES = ["UPI", "OTP", "Phishing", "Job", "Lottery", "Loan",
         "WhatsApp", "Other"]


def query(sql, values=()):
    """Run one SQL command safely and return any rows."""
    con = sqlite3.connect(DB, timeout=10)
    con.row_factory = sqlite3.Row
    try:
        with con:
            rows = [dict(r) for r in con.execute(sql, values).fetchall()]
    finally:
        con.close()
    if sql.startswith(("INSERT", "UPDATE", "DELETE")):
        save_json()                     # keep the JSON copy up to date
    return rows


def save_json():
    """Copy all records to a JSON file (passwords are left out)."""
    data = {
        "complaints": query("SELECT * FROM cases"),
        "experts": query("SELECT email, name, proof, approved FROM experts"),
        "working": query("SELECT * FROM claims"),
        "findings": query("SELECT * FROM tips"),
    }
    temp = f"{JSON_FILE}.{secrets.token_hex(4)}.tmp"
    with open(temp, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)
    os.replace(temp, JSON_FILE)


def setup():
    query("""CREATE TABLE IF NOT EXISTS cases(
        code TEXT PRIMARY KEY, name TEXT, mobile TEXT, city TEXT, type TEXT,
        amount REAL, story TEXT, suspect TEXT, public_story TEXT DEFAULT '',
        status TEXT DEFAULT 'Pending', created TEXT DEFAULT CURRENT_DATE)""")
    query("""CREATE TABLE IF NOT EXISTS experts(
        email TEXT PRIMARY KEY, name TEXT, proof TEXT, salt TEXT,
        password TEXT, approved INTEGER DEFAULT 0)""")
    query("""CREATE TABLE IF NOT EXISTS claims(
        code TEXT, expert TEXT, UNIQUE(code, expert))""")
    query("""CREATE TABLE IF NOT EXISTS tips(
        id INTEGER PRIMARY KEY, code TEXT, expert TEXT, tip TEXT,
        approved INTEGER DEFAULT 0)""")


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(),
                               bytes.fromhex(salt), 200_000).hex()


def redact(text):
    """Hide links, emails, UPI IDs and long numbers."""
    text = re.sub(r"(https?://|www\.)\S+", "[link]", text)
    text = re.sub(r"\S+@\S+", "[id]", text)
    return re.sub(r"\+?\d[\d\s-]{4,}\d", "[number]", text)


RISK_WORDS = {"otp": 25, "urgent": 15, "lottery": 30, "winner": 25,
              "prize": 25, "kyc": 20, "blocked": 20, "click": 10,
              "verify": 10, "password": 20, "refund": 15, "loan": 10,
              "job": 5, "pin": 20, "arrest": 30, "code": 10, "invest": 20}


def show_risk(score, reasons):
    score = min(score, 100)
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    st.metric("Risk score", f"{score}/100", level, delta_color="off")
    for reason in reasons:
        st.text("- " + reason)
    st.caption("These are simple rules. A low score does not prove it is safe.")


def check_message():
    st.subheader("SMS / WhatsApp message")
    message = st.text_area("Paste the message")
    if not st.button("Check message") or not message.strip():
        return
    words = set(re.findall(r"[a-z]+", message.lower()))
    found = sorted(words & set(RISK_WORDS))
    score = sum(RISK_WORDS[word] for word in found)
    reasons = [f"Warning word: {word}" for word in found]
    if re.search(r"https?://|www\.", message):
        score += 20
        reasons.append("Contains a link")
    if re.search(r"\b[6-9]\d{9}\b", message):
        score += 10
        reasons.append("Contains a mobile number")
    show_risk(score, reasons)


def check_link():
    st.subheader("Link safety")
    url = st.text_input("Paste the link").strip().lower()
    if not st.button("Check link") or not url:
        return
    rest = re.sub(r"^https?://", "", url)
    domain = re.split(r"[/?#]", rest)[0]
    domain = domain[4:] if domain.startswith("www.") else domain
    rules = (
        (not url.startswith("https://"), 20, "Does not start with https://"),
        ("@" in url, 30, "Contains @, which can hide the real site"),
        (domain in ("bit.ly", "tinyurl.com", "cutt.ly", "is.gd"), 30,
         "Shortened link"),
        (re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", domain), 35, "IP address"),
        (domain.count("-") >= 2, 15, "Many hyphens"),
        (not domain.isascii(), 40, "Look-alike foreign characters"),
        (re.search(r"kyc|reward|prize|verify|free|login", domain), 25,
         "Bait word in the domain"),
    )
    hits = [(points, text) for bad, points, text in rules if bad]
    show_risk(sum(p for p, _ in hits), [text for _, text in hits])


def check_password():
    st.subheader("Password strength")
    st.caption("Use a similar practice password, not your real one.")
    password = st.text_input("Practice password", type="password")
    if not password:
        return
    kinds = sum(bool(re.search(p, password))
                for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if password.lower() in ("123456", "password", "qwerty", "india123"):
        st.error("Very weak: common password")
    elif len(password) >= 12 and kinds >= 3:
        st.success("Strong")
    elif len(password) >= 8 and kinds >= 2:
        st.warning("Medium")
    else:
        st.error("Weak")


def fraud_checks():
    st.header("Check for fraud")
    message_tab, link_tab, password_tab = st.tabs(
        ["Message", "Link", "Password"])
    with message_tab:
        check_message()
    with link_tab:
        check_link()
    with password_tab:
        check_password()


GUIDE = {
    "Golden rules": [
        "Never share an OTP, PIN, password or CVV, even with 'bank staff'.",
        "A UPI PIN is for paying. You never need it to receive money.",
        "Pause if a message is urgent, frightening or too good to be true.",
        "Open official websites and apps yourself, not through links."],
    "Digital arrest calls": [
        "Police and courts do not arrest anyone over a video call.",
        "Hang up. Do not transfer money to 'verify' it. Tell your family."],
    "WhatsApp scams": [
        "Never forward a verification code, even to a friend who asks.",
        "Turn on two-step verification in WhatsApp settings.",
        "If a relative asks for money from a new number, call the old one."],
    "UPI and shopping": [
        "Check the receiver's name before you pay.",
        "Do not scan a QR code to 'receive' a refund or payment."],
    "Job, loan and investment offers": [
        "Do not pay a fee to get a job, loan or prize.",
        "Guaranteed high returns are a warning sign."],
    "Apps and passwords": [
        "Do not install screen-sharing or unknown APK files for a caller.",
        "Use a different strong password for each important account."],
    "If you are cheated": [
        "Call 1930 at once. Quick reporting gives a better chance.",
        "Tell your bank and report at cybercrime.gov.in.",
        "Keep screenshots, numbers and transaction IDs.",
        "Report suspicious calls or messages at sancharsaathi.gov.in."],
}

QUIZ = [  # question, options, correct answer, explanation
    ("To receive money on UPI, do you enter your PIN?", ["Yes", "No"], "No",
     "The PIN is only for paying."),
    ("A 'police officer' on video says you are under digital arrest.",
     ["Pay the fine", "Hang up and report", "Stay on the call"],
     "Hang up and report", "Digital arrest is a scam."),
    ("A friend's WhatsApp asks for the code you just received.",
     ["Send it", "Do not share; call the friend"],
     "Do not share; call the friend", "It can hand over your account."),
    ("A bank caller asks for your OTP to stop a block.",
     ["Share it", "Refuse and call the bank yourself"],
     "Refuse and call the bank yourself", "Never share an OTP."),
    ("A job offer asks for a registration fee first.",
     ["Pay it", "Treat it as a likely scam"], "Treat it as a likely scam",
     "Paying first for a job is a warning sign."),
    ("A caller asks you to install a screen-sharing app.",
     ["Install it", "Refuse"], "Refuse",
     "They could see your screen and codes."),
    ("Which link needs the most caution?",
     ["A bank site you typed yourself", "http://sbi-kyc-free.xyz"],
     "http://sbi-kyc-free.xyz", "Bait words and an odd address."),
    ("You lost money to a fraud. What first?",
     ["Wait a few days", "Call 1930 and your bank"],
     "Call 1930 and your bank", "Speed matters."),
    ("A scheme promises to double your money in a week.",
     ["Invest a little", "Avoid it"], "Avoid it",
     "Such promises are a common trap."),
    ("You won a lottery you never entered.",
     ["Claim it", "Ignore and report"], "Ignore and report",
     "You cannot win a draw you did not enter."),
]


def learn():
    st.header("Stay safe from scams")
    for title, points in GUIDE.items():
        with st.expander(title, expanded=title == "Golden rules"):
            for point in points:
                st.markdown(f"- {point}")
    text = "\n\n".join(title + "\n" + "\n".join("- " + p for p in points)
                       for title, points in GUIDE.items())
    st.download_button("Download this guide", text, "scam_safety_guide.txt")


def quiz():
    st.header("Can you spot the scam?")
    with st.form("quiz", enter_to_submit=False):
        answers = [st.radio(f"{n}. {q}", options, index=None, key=f"q{n}")
                   for n, (q, options, _, _) in enumerate(QUIZ, 1)]
        sent = st.form_submit_button("Check my score")
    if not sent:
        return
    if None in answers:
        st.warning("Please answer every question.")
        return
    score = sum(a == item[2] for a, item in zip(answers, QUIZ))
    st.subheader(f"Your score: {score}/{len(QUIZ)}")
    if score >= 8:
        st.success("Well done. Stay alert.")
    else:
        st.warning("Read the Learn page and try again.")
    for n, (a, (_, _, right, why)) in enumerate(zip(answers, QUIZ), 1):
        mark = "✅" if a == right else "❌"
        st.write(f"{mark} {n}. {right}. {why}")


def file_complaint():
    st.header("File a complaint")
    st.error("First call 1930 and report at cybercrime.gov.in. "
             "This website is NOT a police complaint.")
    with st.form("complaint", enter_to_submit=False):
        name = st.text_input("Your name")
        mobile = st.text_input("Mobile number (kept private)")
        city = st.text_input("City")
        kind = st.selectbox("Fraud type", TYPES)
        amount = st.number_input("Amount lost (Rs.)", min_value=0.0)
        story = st.text_area("What happened? Never type an OTP or PIN.")
        phone = st.text_input("Suspect's mobile number (optional, 10 digits)")
        other = st.text_area("Suspect's UPI ID or link (optional)")
        agree = st.checkbox("I agree that approved experts may see this "
                            "case, and a masked version may be public.")
        sent = st.form_submit_button("Submit")
    if not sent:
        return
    if not (name.strip() and city.strip() and story.strip() and agree):
        st.warning("Fill in name, city, story and tick the box.")
    elif not re.fullmatch(r"[6-9]\d{9}", mobile):
        st.warning("Enter a valid 10-digit mobile number.")
    elif phone.strip() and not re.fullmatch(r"[6-9]\d{9}", phone.strip()):
        st.warning("Suspect's number must be 10 digits starting with 6 to 9.")
    else:
        suspect = f"Mobile: {phone.strip()}\nUPI/link: {other.strip()}"
        code = secrets.token_hex(8)
        query("INSERT INTO cases(code,name,mobile,city,type,amount,story,"
              "suspect) VALUES(?,?,?,?,?,?,?,?)",
              (code, name, mobile, city.title(), kind, amount, story, suspect))
        st.success("Submitted. It will appear on the public board after "
                   "admin approval. Save this private tracking code:")
        st.code(code)


def public_board():
    st.header("Public case board")
    rows = query("SELECT type, city, amount, public_story AS story, created "
                 "FROM cases WHERE status='Published'")
    if not rows:
        st.info("No published cases yet.")
        return
    data = pd.DataFrame(rows)
    st.metric("Total reported loss (Rs.)", f"{data['amount'].sum():,.0f}")
    st.bar_chart(data.groupby("type")["amount"].sum())
    st.dataframe(data, hide_index=True)


def track():
    st.header("Track my complaint")
    code = st.text_input("Tracking code", type="password").strip()
    if not code:
        return
    case = query("SELECT status FROM cases WHERE code=?", (code,))
    if not case:
        st.warning("Code not found.")
        return
    st.write("Status:", case[0]["status"])
    team = query("SELECT COUNT(*) AS n FROM claims WHERE code=?", (code,))
    st.write("Experts working on it:", team[0]["n"])
    st.warning("Never pay anyone who promises to recover your money.")
    for row in query("SELECT tip FROM tips WHERE code=? AND approved=1",
                     (code,)):
        st.text(row["tip"])


def expert_area():
    st.header("Cyber expert area")
    login, register = st.tabs(["Log in", "Register"])
    with register, st.form("register", enter_to_submit=False):
        name = st.text_input("Full name")
        email = st.text_input("Email").strip().lower()
        proof = st.text_input("Certificate ID, employer or LinkedIn")
        password = st.text_input("Password (8+ characters)", type="password")
        if st.form_submit_button("Register"):
            if not (name and proof and "@" in email and len(password) >= 8):
                st.warning("Complete every field correctly.")
            elif query("SELECT 1 FROM experts WHERE email=?", (email,)):
                st.warning("This email is already registered.")
            else:
                salt = secrets.token_hex(16)
                query("INSERT INTO experts(email,name,proof,salt,password) "
                      "VALUES(?,?,?,?,?)", (email, name, proof, salt,
                                            hash_password(password, salt)))
                st.success("Registered. Wait for admin approval.")
    with login:
        email = st.text_input("Your email").strip().lower()
        password = st.text_input("Your password", type="password")
        if st.button("Log in"):
            rows = query("SELECT * FROM experts WHERE email=? AND approved=1",
                         (email,))
            if rows and hmac.compare_digest(
                    rows[0]["password"],
                    hash_password(password, rows[0]["salt"])):
                st.session_state.expert = email
            else:
                st.error("Wrong details or not yet approved.")
    me = st.session_state.get("expert")
    if not me or not query("SELECT 1 FROM experts WHERE email=? "
                           "AND approved=1", (me,)):
        return
    st.success(f"Logged in as {me}")
    for case in query("SELECT * FROM cases WHERE status='Published'"):
        with st.expander(f"{case['type']} | {case['city']} | "
                         f"Rs.{case['amount']:,.0f} | {case['created']}"):
            st.text(case["public_story"])
            st.text("Suspect details (unverified):\n" + case["suspect"])
            work_on(case["code"], me)


def work_on(code, me):
    """Let an expert take up a case, then send findings."""
    team = [r["expert"] for r in query(
        "SELECT expert FROM claims WHERE code=?", (code,))]
    st.write(f"Experts working on this case: {len(team)}")
    if me not in team:
        if st.button("Start working", key="w" + code):
            query("INSERT OR IGNORE INTO claims VALUES(?,?)", (code, me))
            st.rerun()
        return
    st.success("You are working on this case.")
    tip = st.text_area("Your finding", key="t" + code)
    if st.button("Send for review", key="b" + code) and tip.strip():
        query("INSERT INTO tips(code,expert,tip) VALUES(?,?,?)",
              (code, me, tip))
        st.success("Sent to admin.")
    for row in query("SELECT tip, approved FROM tips WHERE code=? "
                     "AND expert=?", (code, me)):
        state = "Released" if row["approved"] else "Waiting for admin"
        st.text(f"{state}: {row['tip']}")
    if st.button("Stop working", key="x" + code):
        query("DELETE FROM claims WHERE code=? AND expert=?", (code, me))
        st.rerun()


def admin():
    st.header("Admin")
    try:
        real = st.secrets["ADMIN_PASSWORD"]
    except (KeyError, FileNotFoundError):
        st.info("Set ADMIN_PASSWORD in .streamlit/secrets.toml")
        return
    typed = st.text_input("Admin password", type="password")
    if not hmac.compare_digest(typed.encode(), real.encode()):
        return

    save_json()
    with open(JSON_FILE, encoding="utf-8") as file:
        st.download_button("Download all data (JSON)", file.read(),
                           "data.json", "application/json")

    st.subheader("Experts waiting")
    for e in query("SELECT * FROM experts WHERE approved=0"):
        st.text(f"{e['name']} | {e['email']} | {e['proof']}")
        if st.button("Approve", key=e["email"]):
            query("UPDATE experts SET approved=1 WHERE email=?", (e["email"],))
            st.rerun()

    st.subheader("Cases waiting")
    for c in query("SELECT * FROM cases WHERE status='Pending'"):
        with st.expander(f"{c['name']} | {c['mobile']} | {c['type']}"):
            st.text(c["story"] + "\n\nSuspect: " + c["suspect"])
            safe = st.text_area("Public version (remove all names)",
                                redact(c["story"]), key="s" + c["code"])
            for label, status in (("Publish", "Published"),
                                  ("Reject", "Rejected")):
                if st.button(label, key=label + c["code"]):
                    query("UPDATE cases SET status=?, public_story=? "
                          "WHERE code=?", (status, safe, c["code"]))
                    st.rerun()

    st.subheader("Expert findings waiting")
    for t in query("SELECT * FROM tips WHERE approved=0"):
        st.text(f"{t['expert']}: {t['tip']}")
        if st.button("Release to victim", key=f"tip{t['id']}"):
            query("UPDATE tips SET approved=1 WHERE id=?", (t["id"],))
            st.rerun()


COLORS = {"File complaint": "#FF8A3D", "Public board": "#3DA5FF",
          "Check for fraud": "#FF4D8D", "Learn": "#FFD23D",
          "Quiz": "#C77DFF", "Track complaint": "#2EE6D6",
          "Experts": "#00E676", "Admin": "#FF4B4B"}


def page_style(color):
    """Colour the page and draw a moving digital-rain background."""
    rng = random.Random(7)
    columns = ""
    for x in range(20, 1200, 50):
        digits = "".join(
            f'<tspan x="{x}" dy="22">{rng.choice("01")}</tspan>'
            for _ in range(14))
        seconds = rng.randint(7, 16)
        columns += (f'<g><text y="0">{digits}</text><animateTransform '
                    'attributeName="transform" type="translate" '
                    'from="0 -330" to="0 820" '
                    f'dur="{seconds}s" begin="-{rng.randint(0, seconds)}s" '
                    'repeatCount="indefinite"/></g>')
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 800" '
           'preserveAspectRatio="xMidYMid slice" font-family="monospace" '
           f'font-size="18" fill="{color}" opacity="0.16">{columns}</svg>')
    image = base64.b64encode(svg.encode()).decode()
    st.markdown(f"""<style>
.stApp {{background: #0A0F1C url("data:image/svg+xml;base64,{image}")
        center / cover fixed;}}
[data-testid="stHeader"] {{background: transparent;}}
[data-testid="stSidebar"] {{border-right: 2px solid {color};}}
h2, h3 {{color: {color} !important;}}
.hero {{border-color: {color} !important;
       box-shadow: 0 0 22px {color}66 !important;}}
.hero h1 {{color: {color} !important;}}
.stButton button, .stFormSubmitButton button, .stDownloadButton button {{
       border-color: {color} !important;}}
.stButton button:hover, .stFormSubmitButton button:hover {{
       box-shadow: 0 0 12px {color} !important;}}
[data-testid="stForm"], [data-testid="stExpander"] {{
       background: rgba(18, 26, 46, .88); border-color: {color};}}
</style>""", unsafe_allow_html=True)


st.set_page_config(page_title="Cyber Fraud Shield", page_icon="🛡️")
setup()
st.markdown("""
<style>
.hero {padding: 1.4rem; border: 1px solid #00C97B; border-radius: 16px;
       background: linear-gradient(135deg, #07121F, #0E2A3A);
       box-shadow: 0 0 22px rgba(0,201,123,.35); margin-bottom: 1rem;}
.hero h1 {color: #3DFFB0; margin: 0; padding: 0; font-family: monospace;}
.hero p {color: #CFE8FF; margin: .4rem 0 0;}
.stButton button, .stFormSubmitButton button, .stDownloadButton button {
       border: 1px solid #00C97B; border-radius: 10px;}
.stButton button:hover, .stFormSubmitButton button:hover {
       box-shadow: 0 0 12px #00C97B;}
[data-testid="stExpander"], [data-testid="stForm"] {border-radius: 14px;}
</style>
<div class="hero"><h1>🛡️ CYBER FRAUD SHIELD</h1>
<p>Spot the scam. Report it fast. Fight back together.<br>
<b>Cheated? Call 1930 now.</b></p></div>
""", unsafe_allow_html=True)
pages = {"File complaint": file_complaint, "Public board": public_board,
         "Check for fraud": fraud_checks,
         "Learn": learn, "Quiz": quiz,
         "Track complaint": track, "Experts": expert_area, "Admin": admin}
page = st.sidebar.radio("Menu", list(pages))
page_style(COLORS[page])
pages[page]()