
import hashlib
import hmac
import re
import time

import requests
import streamlit as st


# ============================================================
# 醫療器材法規符合性輔助系統
# Medical Device Regulatory Compliance Assistance System
# Version 0.2.1 - Login + RBAC + Audit Log
# ============================================================

SYSTEM_VERSION = "0.2.1"
SESSION_TIMEOUT = 30 * 60
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 5 * 60

st.set_page_config(
    page_title="醫療器材法規符合性輔助系統",
    page_icon="⚖️",
    layout="wide",
)


# ============================================================
# 1. Roles and page permissions
# ============================================================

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
    "Dashboard": "系統首頁及角色資訊",
    "Product Case": "產品案件建立與管理",
    "Regulatory Search": "法規資料查詢",
    "Preliminary Analysis": "初步法規適用性分析",
    "Human Review": "法規人工覆核",
    "Knowledge Base": "法規知識庫管理",
    "User Management": "帳號及權限管理",
    "Audit Log": "系統稽核紀錄",
}


# ============================================================
# 2. Load Supabase Secrets
# ============================================================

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
        "Supabase 設定錯誤。"
        "請檢查 Streamlit Secrets。"
    )
    st.stop()


# ============================================================
# 3. Supabase REST client
# ============================================================

class DatabaseError(Exception):
    pass


def database_request(
    method,
    table,
    params=None,
    payload=None,
):
    allowed_tables = {
        "app_users",
        "audit_logs",
    }

    allowed_methods = {"GET", "POST"}

    if table not in allowed_tables:
        raise DatabaseError("Table not allowed")

    if method not in allowed_methods:
        raise DatabaseError("Method not allowed")

    url = (
        f"{SUPABASE_URL}/rest/v1/{table}"
    )

    headers = {
        "apikey": SUPABASE_SECRET_KEY,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    if method == "POST":
        headers["Prefer"] = "return=representation"

    try:
        response = requests.request(
            method=method,
            url=url,
            headers=headers,
            params=params,
            json=payload,
            timeout=15,
        )
    except requests.RequestException:
        raise DatabaseError(
            "NETWORK_ERROR: 無法連線至 Supabase"
        )

    if not response.ok:
        error_code = "UNKNOWN"

        try:
            body = response.json()
            error_code = str(
                body.get("code", "UNKNOWN")
            )
        except ValueError:
            pass

        raise DatabaseError(
            f"HTTP {response.status_code}"
            f" / Code: {error_code}"
        )

    if not response.content:
        return None

    try:
        return response.json()
    except ValueError:
        raise DatabaseError(
            "Supabase returned invalid JSON"
        )


# ============================================================
# 4. User queries
# ============================================================

def get_user_by_username(username):
    result = database_request(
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

    if result:
        return result[0]

    return None


def get_user_by_id(user_id):
    result = database_request(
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

    if result:
        return result[0]

    return None


# ============================================================
# 5. Audit Log
# ============================================================

def write_audit(
    action,
    actor_id=None,
    details=None,
):
    """
    Insert one audit event and verify that
    Supabase actually returned the saved row.

    Raises DatabaseError on failure.
    """

    payload = {
        "action": action,
        "actor_id": actor_id,
        "details": details or {},
        "system_version": SYSTEM_VERSION,
    }

    result = database_request(
        "POST",
        "audit_logs",
        payload=payload,
    )

    if (
        not isinstance(result, list)
        or len(result) != 1
        or not result[0].get("event_id")
    ):
        raise DatabaseError(
            "AUDIT_WRITE_NOT_CONFIRMED"
        )

    return result[0]["event_id"]


# ============================================================
# 6. Password verification
# ============================================================

def verify_password(password, user):
    try:
        salt = bytes.fromhex(
            user["password_salt"]
        )

        expected_hash = bytes.fromhex(
            user["password_hash"]
        )

        iterations = int(
            user["password_iterations"]
        )

        if not 100000 <= iterations <= 2000000:
            return False

        computed_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations,
        )

        return hmac.compare_digest(
            computed_hash,
            expected_hash,
        )

    except (KeyError, ValueError, TypeError):
        return False


# ============================================================
# 7. Initialize Streamlit Session
# ============================================================

SESSION_DEFAULTS = {
    "user_id": None,
    "login_time": 0,
    "failed_attempts": 0,
    "locked_until": 0,
    "last_event": "",
}

for key, value in SESSION_DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = value


def clear_session():
    st.session_state.user_id = None
    st.session_state.login_time = 0


def session_expired():
    if not st.session_state.user_id:
        return False

    elapsed = (
        time.time()
        - st.session_state.login_time
    )

    return elapsed >= SESSION_TIMEOUT


# ============================================================
# 8. Login
# ============================================================

def login_user(username, password):
    now = time.time()

    if now < st.session_state.locked_until:
        remaining = int(
            st.session_state.locked_until - now
        )
        return (
            False,
            f"登入次數過多，請於 {remaining} 秒後重試。",
        )

    username = username.strip()

    # Keep username filters simple and predictable.
    if not re.fullmatch(
        r"[A-Za-z0-9_.-]{1,64}",
        username,
    ):
        return False, "帳號或密碼錯誤。"

    if not password:
        return False, "請輸入密碼。"

    user = get_user_by_username(username)

    authenticated = (
        user is not None
        and user.get("is_active") is True
        and user.get("role") in ROLE_PAGES
        and verify_password(password, user)
    )

    if not authenticated:
        # Do not include the password in audit details.
        write_audit(
            action="LOGIN_FAILED",
            details={
                "username": username,
                "reason": "INVALID_CREDENTIALS",
            },
        )

        st.session_state.failed_attempts += 1

        if (
            st.session_state.failed_attempts
            >= MAX_LOGIN_ATTEMPTS
        ):
            st.session_state.locked_until = (
                time.time() + LOCKOUT_SECONDS
            )
            st.session_state.failed_attempts = 0

        return False, "帳號或密碼錯誤，或帳號已停用。"

    # Require the successful login event to be saved
    # before granting an authenticated session.
    write_audit(
        action="LOGIN_SUCCESS",
        actor_id=user["user_id"],
        details={
            "username": user["username"],
            "role": user["role"],
        },
    )

    st.session_state.user_id = user["user_id"]
    st.session_state.login_time = time.time()
    st.session_state.failed_attempts = 0
    st.session_state.locked_until = 0

    return True, "登入成功。"


# ============================================================
# 9. Logout
# ============================================================

def logout_user():
    user_id = st.session_state.user_id

    error = None

    if user_id:
        try:
            write_audit(
                action="LOGOUT",
                actor_id=user_id,
            )
        except DatabaseError as exc:
            error = str(exc)

    # Always end the local session on logout,
    # even when the database is unavailable.
    clear_session()

    if error:
        st.session_state.last_event = (
            "登出完成，但稽核紀錄儲存失敗："
            + error
        )
    else:
        st.session_state.last_event = ""

    st.rerun()


# ============================================================
# 10. Current user and RBAC
# ============================================================

def get_current_user():
    user_id = st.session_state.user_id

    if user_id is None:
        return None

    if session_expired():
        try:
            write_audit(
                action="SESSION_EXPIRED",
                actor_id=user_id,
            )
        except DatabaseError:
            st.session_state.last_event = (
                "工作階段已逾時，"
                "但逾時事件未能寫入稽核紀錄。"
            )

        clear_session()
        return None

    user = get_user_by_id(user_id)

    if (
        user is None
        or user.get("is_active") is not True
        or user.get("role") not in ROLE_PAGES
    ):
        clear_session()
        return None

    return user


def can_access_page(user, page):
    role = user.get("role")

    return page in ROLE_PAGES.get(
        role, []
    )


# ============================================================
# 11. Main application
# ============================================================

st.title("⚖️ 醫療器材法規符合性輔助系統")

st.caption(
    "Medical Device Regulatory Compliance "
    f"Assistance System | v{SYSTEM_VERSION}"
)

try:
    current_user = get_current_user()
except DatabaseError as exc:
    st.error(
        "無法驗證目前使用者："
        + str(exc)
    )
    st.stop()


# ============================================================
# 12. Login UI
# ============================================================

if current_user is None:
    st.subheader("🔐 使用者登入")

    st.info(
        "請使用系統管理員核發的帳號登入。"
    )

    if st.session_state.last_event:
        st.warning(
            st.session_state.last_event
        )
        st.session_state.last_event = ""

    with st.form("login_form"):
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
            success, message = login_user(
                username,
                password,
            )

            if success:
                st.rerun()
            else:
                st.error(message)

        except DatabaseError as exc:
            st.error(
                "登入或稽核紀錄寫入失敗。"
            )
            st.code(str(exc))
            st.info(
                "請檢查 Supabase audit_logs "
                "的 INSERT / SELECT 權限。"
            )

    st.divider()

    st.caption(
        "本系統僅提供法規符合性初步輔助，"
        "不代表 TFDA 正式審查或許可。"
    )

    st.stop()


# ============================================================
# 13. Sidebar and role-based navigation
# ============================================================

role = current_user["role"]
username = current_user["username"]

allowed_pages = ROLE_PAGES[role]

with st.sidebar:
    st.header("系統導覽")

    st.write(
        f"使用者：**{username}**"
    )

    st.write(
        f"角色：**{ROLE_NAMES[role]}**"
    )

    st.divider()

    selected_page = st.radio(
        "選擇頁面",
        allowed_pages,
    )

    st.divider()

    if st.button(
        "登出 Logout",
        use_container_width=True,
    ):
        logout_user()


# ============================================================
# 14. Server-side page permission
# ============================================================

if not can_access_page(
    current_user,
    selected_page,
):
    try:
        write_audit(
            action="ACCESS_DENIED",
            actor_id=current_user["user_id"],
            details={
                "page": selected_page,
            },
        )
    except DatabaseError:
        pass

    st.error("權限不足。")
    st.stop()


# ============================================================
# 15. Dashboard
# ============================================================

st.subheader(selected_page)
st.write(PAGE_DESCRIPTIONS[selected_page])

if selected_page == "Dashboard":
    st.success(
        "登入成功，角色驗證完成。"
    )

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "使用者",
        username,
    )

    col2.metric(
        "角色",
        ROLE_NAMES[role],
    )

    remaining = max(
        0,
        int(
            SESSION_TIMEOUT
            - (
                time.time()
                - st.session_state.login_time
            )
        ),
    )

    col3.metric(
        "工作階段剩餘時間",
        f"{remaining // 60} 分鐘",
    )

    st.markdown("### 可使用頁面")

    for page in allowed_pages:
        st.write(f"• {page}")

    st.info(
        "目前已完成登入、基本角色權限與稽核紀錄。"
        "其餘功能將於後續版本逐步建置。"
    )


# ============================================================
# 16. Audit Log page (read-only preview)
# ============================================================

elif selected_page == "Audit Log":
    st.info(
        "此頁為目前角色可存取的"
        "稽核紀錄檢視功能。"
    )

    if role not in (
        "system_admin",
        "auditor",
    ):
        st.error("沒有檢視權限。")
        st.stop()

    if st.button("重新整理紀錄"):
        st.rerun()

    try:
        logs = database_request(
            "GET",
            "audit_logs",
            params={
                "select": (
                    "created_at,action,"
                    "actor_id,system_version,details"
                ),
                "order": "created_at.desc",
                "limit": "30",
            },
        )

        if logs:
            st.dataframe(
                logs,
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.warning(
                "目前沒有稽核紀錄。"
            )

    except DatabaseError as exc:
        st.error("讀取稽核紀錄失敗。")
        st.code(str(exc))


# ============================================================
# 17. Other pages: not implemented yet
# ============================================================

else:
    st.warning(
        "此頁面尚未完成正式功能。"
    )

    st.write(
        "目前僅開放登入驗證及"
        "角色導覽測試。"
    )

    st.info(
        "後續將依 SYSTEM_SPEC.md "
        "逐步加入正式功能與權限檢查。"
    )


# ============================================================
# 18. Footer
# ============================================================

st.divider()

st.caption(
    "醫療器材法規符合性輔助系統 "
    f"| System Version {SYSTEM_VERSION}"
)

st.caption(
    "系統結果僅供初步分析，"
    "須經具資格人員確認。"
    "不得視為主管機關正式判定。"
)
