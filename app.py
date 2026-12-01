
import hashlib
import hmac
import time
from datetime import datetime, timezone

import requests
import streamlit as st


# =========================================================
# Medical Device Regulatory Compliance Assistance System
# Version: 0.2 - Login and Role-Based Access Control
# =========================================================

st.set_page_config(
    page_title="醫療器材法規符合性輔助系統",
    page_icon="⚖️",
    layout="wide",
)

SYSTEM_VERSION = "0.2.0"
SESSION_SECONDS = 30 * 60
MAX_LOGIN_FAILURES = 5
LOCK_SECONDS = 5 * 60

ROLE_NAMES = {
    "system_admin": "系統管理員",
    "knowledge_manager": "知識庫管理者",
    "regulatory_reviewer": "法規審核者",
    "analyst": "分析使用者",
    "auditor": "稽核唯讀者",
}

ROLE_PAGES = {
    "system_admin": [
        "Dashboard",
        "User Management",
        "Audit Log",
    ],
    "knowledge_manager": [
        "Dashboard",
        "Knowledge Base",
        "Regulatory Search",
    ],
    "regulatory_reviewer": [
        "Dashboard",
        "Regulatory Search",
        "Human Review",
    ],
    "analyst": [
        "Dashboard",
        "Product Case",
        "Regulatory Search",
        "Preliminary Analysis",
    ],
    "auditor": [
        "Dashboard",
        "Audit Log",
    ],
}

PAGE_DESCRIPTIONS = {
    "Dashboard": "系統狀態與角色資訊",
    "Product Case": "醫療器材產品案件建立與管理",
    "Regulatory Search": "法規來源查詢",
    "Preliminary Analysis": "法規初步適用性分析",
    "Human Review": "人工覆核與決策紀錄",
    "Knowledge Base": "法規知識庫管理",
    "User Management": "帳號與角色管理",
    "Audit Log": "系統稽核紀錄",
}


# =========================================================
# Secrets and Supabase REST API
# =========================================================

try:
    SUPABASE_URL = str(
        st.secrets["SUPABASE_URL"]
    ).strip().rstrip("/")

    SUPABASE_SECRET_KEY = str(
        st.secrets["SUPABASE_SECRET_KEY"]
    ).strip()

    if not SUPABASE_URL.startswith("https://"):
        raise ValueError("Invalid Supabase URL")

    if not SUPABASE_SECRET_KEY:
        raise ValueError("Missing Supabase key")

except Exception:
    st.error(
        "無法讀取 Supabase 設定。"
        "請檢查 Streamlit Secrets。"
    )
    st.stop()


def api_request(method, table, params=None, payload=None):
    allowed_tables = {"app_users", "audit_logs"}

    if table not in allowed_tables:
        raise ValueError("Table not allowed")

    url = f"{SUPABASE_URL}/rest/v1/{table}"

    headers = {
        "apikey": SUPABASE_SECRET_KEY,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }

    if method == "POST":
        headers["Prefer"] = "return=minimal"

    response = requests.request(
        method,
        url,
        headers=headers,
        params=params,
        json=payload,
        timeout=15,
    )

    response.raise_for_status()

    if response.content:
        return response.json()

    return None


def get_user_by_username(username):
    rows = api_request(
        "GET",
        "app_users",
        params={
            "select": (
                "user_id,username,password_hash,"
                "password_salt,password_iterations,"
                "role,is_active"
            ),
            "username": f"eq.{username}",
            "limit": "1",
        },
    )

    return rows[0] if rows else None


def get_user_by_id(user_id):
    rows = api_request(
        "GET",
        "app_users",
        params={
            "select": (
                "user_id,username,role,is_active"
            ),
            "user_id": f"eq.{user_id}",
            "limit": "1",
        },
    )

    return rows[0] if rows else None


def write_audit(action, actor_id=None, details=None):
    payload = {
        "actor_id": actor_id,
        "action": action,
        "details": details or {},
        "system_version": SYSTEM_VERSION,
    }

    try:
        api_request(
            "POST",
            "audit_logs",
            payload=payload,
        )
        return True
    except requests.RequestException:
        return False


# =========================================================
# Password verification
# =========================================================

def verify_password(password, user):
    try:
        salt = bytes.fromhex(user["password_salt"])
        expected = bytes.fromhex(user["password_hash"])
        iterations = int(user["password_iterations"])

        if iterations < 100000:
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations,
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError, KeyError):
        return False


# =========================================================
# Session and login protection
# =========================================================

if "auth_user_id" not in st.session_state:
    st.session_state.auth_user_id = None

if "auth_started" not in st.session_state:
    st.session_state.auth_started = 0

if "login_failures" not in st.session_state:
    st.session_state.login_failures = 0

if "locked_until" not in st.session_state:
    st.session_state.locked_until = 0


def clear_auth():
    st.session_state.auth_user_id = None
    st.session_state.auth_started = 0


def login(username, password):
    now = time.time()

    if now < st.session_state.locked_until:
        return False, "登入嘗試過多，請稍後再試。"

    username = username.strip()

    if not username or not password:
        return False, "請輸入帳號與密碼。"

    user = get_user_by_username(username)

    authenticated = (
        user is not None
        and user.get("is_active") is True
        and user.get("role") in ROLE_PAGES
        and verify_password(password, user)
    )

    if not authenticated:
        st.session_state.login_failures += 1

        write_audit(
            "LOGIN_FAILED",
            details={"username": username},
        )

        if (
            st.session_state.login_failures
            >= MAX_LOGIN_FAILURES
        ):
            st.session_state.locked_until = (
                time.time() + LOCK_SECONDS
            )
            st.session_state.login_failures = 0

        return False, "帳號或密碼錯誤，或帳號已停用。"

    st.session_state.auth_user_id = user["user_id"]
    st.session_state.auth_started = time.time()
    st.session_state.login_failures = 0
    st.session_state.locked_until = 0

    write_audit(
        "LOGIN_SUCCESS",
        actor_id=user["user_id"],
        details={"username": user["username"]},
    )

    return True, "登入成功"


def current_user():
    user_id = st.session_state.auth_user_id

    if not user_id:
        return None

    if (
        time.time() - st.session_state.auth_started
        > SESSION_SECONDS
    ):
        write_audit(
            "SESSION_EXPIRED",
            actor_id=user_id,
        )
        clear_auth()
        return None

    user = get_user_by_id(user_id)

    if (
        user is None
        or user.get("is_active") is not True
        or user.get("role") not in ROLE_PAGES
    ):
        clear_auth()
        return None

    return user


def require_page_access(user, page):
    return page in ROLE_PAGES.get(
        user.get("role"), []
    )


# =========================================================
# Login page
# =========================================================

st.title("⚖️ 醫療器材法規符合性輔助系統")
st.caption(
    "Medical Device Regulatory Compliance "
    f"Assistance System | v{SYSTEM_VERSION}"
)

try:
    user = current_user()
except requests.RequestException:
    st.error(
        "無法連線至 Supabase。"
        "請檢查資料庫或 Secrets 設定。"
    )
    st.stop()


if user is None:
    st.subheader("🔐 使用者登入")

    st.info(
        "請使用系統管理員核發的帳號登入。"
    )

    with st.form("login_form", clear_on_submit=False):
        username = st.text_input(
            "Username",
            placeholder="輸入帳號",
        )

        password = st.text_input(
            "Password",
            type="password",
            placeholder="輸入密碼",
        )

        submitted = st.form_submit_button(
            "登入",
            use_container_width=True,
        )

    if submitted:
        try:
            success, message = login(
                username, password
            )

            if success:
                st.rerun()
            else:
                st.error(message)

        except requests.RequestException:
            st.error(
                "登入服務暫時無法連線。"
                "請檢查 Supabase 連線。"
            )

    st.caption(
        "本系統僅供法規符合性初步輔助，"
        "不代表主管機關正式判定。"
    )
    st.stop()


# =========================================================
# Authenticated application
# =========================================================

role = user["role"]
allowed_pages = ROLE_PAGES[role]

with st.sidebar:
    st.header("系統導覽")
    st.write(f"使用者：{user['username']}")
    st.write(f"角色：{ROLE_NAMES[role]}")

    selected_page = st.radio(
        "選擇頁面",
        allowed_pages,
    )

    st.divider()

    if st.button(
        "登出 Logout",
        use_container_width=True,
    ):
        write_audit(
            "LOGOUT",
            actor_id=user["user_id"],
        )
        clear_auth()
        st.rerun()


# Access must be enforced beyond menu visibility.
if not require_page_access(user, selected_page):
    write_audit(
        "ACCESS_DENIED",
        actor_id=user["user_id"],
        details={"page": selected_page},
    )
    st.error("權限不足。")
    st.stop()


st.subheader(selected_page)
st.write(PAGE_DESCRIPTIONS[selected_page])

if selected_page == "Dashboard":
    st.success("登入成功，角色驗證完成。")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "登入帳號",
        user["username"],
    )

    col2.metric(
        "角色",
        ROLE_NAMES[role],
    )

    remaining = max(
        0,
        int(
            SESSION_SECONDS
            - (time.time() - st.session_state.auth_started)
        ),
    )

    col3.metric(
        "剩餘登入時間",
        f"{remaining // 60} 分鐘",
    )

    st.write("**目前可使用的頁面：**")

    for page in allowed_pages:
        st.write(f"• {page}")

    st.info(
        "目前完成登入、角色讀取及基本存取控制。"
        "其他業務功能仍在建置中。"
    )

else:
    st.warning(
        "此頁面目前為功能預留區，"
        "尚未開放正式業務操作。"
    )

    st.write(
        "下一階段將依系統規格逐步實作："
    )

    st.write(
        PAGE_DESCRIPTIONS[selected_page]
    )

    st.caption(
        "未經測試與驗收前，不提供新增、"
        "修改、刪除或核准操作。"
    )


st.divider()

st.caption(
    "本系統僅供醫療器材法規符合性之初步輔助。"
    "分析內容須由具資格人員確認，"
    "不得視為 TFDA 正式審查或許可。"
)
