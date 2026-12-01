
import hashlib
import hmac
import re
import time

import requests
import streamlit as st


# =====================================================
# 醫療器材法規符合性輔助系統
# v0.3.0 - Login + RBAC + Product Case + Audit Log
# =====================================================

VERSION = "0.3.0"
SESSION_TIMEOUT = 1800
MAX_ATTEMPTS = 5
LOCK_SECONDS = 300

st.set_page_config(
    page_title="醫療器材法規符合性輔助系統",
    page_icon="⚖️",
    layout="wide",
)

ROLES = {
    "system_admin": "系統管理員",
    "knowledge_manager": "知識庫管理者",
    "regulatory_reviewer": "法規審核者",
    "analyst": "分析使用者",
    "auditor": "稽核唯讀者",
}

PAGES = {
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


# =====================================================
# 1. Supabase
# =====================================================

try:
    BASE_URL = str(
        st.secrets["SUPABASE_URL"]
    ).strip().rstrip("/")

    SECRET = str(
        st.secrets["SUPABASE_SECRET_KEY"]
    ).strip()

    if not BASE_URL.startswith("https://"):
        raise ValueError("Invalid Supabase URL")

    if not SECRET:
        raise ValueError("Missing secret key")

except Exception:
    st.error("Supabase Secrets 設定錯誤。")
    st.stop()


class DBError(Exception):
    pass


def db(method, table, params=None, data=None):
    if table not in {
        "app_users",
        "product_cases",
        "audit_logs",
    }:
        raise DBError("Invalid table")

    if method not in {"GET", "POST"}:
        raise DBError("Invalid method")

    headers = {
        "apikey": SECRET,
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    if method == "POST":
        headers["Prefer"] = "return=representation"

    try:
        response = requests.request(
            method,
            f"{BASE_URL}/rest/v1/{table}",
            headers=headers,
            params=params,
            json=data,
            timeout=15,
        )
    except requests.RequestException:
        raise DBError("Supabase network error")

    if not response.ok:
        code = "UNKNOWN"

        try:
            code = str(
                response.json().get("code", "UNKNOWN")
            )
        except ValueError:
            pass

        raise DBError(
            f"HTTP {response.status_code} / {code}"
        )

    if not response.content:
        return None

    try:
        return response.json()
    except ValueError:
        raise DBError("Invalid JSON response")


# =====================================================
# 2. Authentication
# =====================================================

def find_user(username):
    rows = db(
        "GET",
        "app_users",
        params={
            "select": (
                "user_id,username,role,is_active,"
                "password_hash,password_salt,"
                "password_iterations"
            ),
            "username": f"eq.{username}",
            "limit": "1",
        },
    )

    return rows[0] if rows else None


def find_user_id(user_id):
    rows = db(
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


def verify_password(password, user):
    try:
        salt = bytes.fromhex(user["password_salt"])
        expected = bytes.fromhex(
            user["password_hash"]
        )
        iterations = int(
            user["password_iterations"]
        )

        if not 100000 <= iterations <= 2000000:
            return False

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations,
        )

        return hmac.compare_digest(
            actual,
            expected,
        )
    except (KeyError, TypeError, ValueError):
        return False


# =====================================================
# 3. Audit Log
# =====================================================

def audit(action, actor_id=None,
          case_id=None, details=None):

    payload = {
        "action": action,
        "actor_id": actor_id,
        "case_id": case_id,
        "system_version": VERSION,
        "details": details or {},
    }

    rows = db(
        "POST",
        "audit_logs",
        data=payload,
    )

    if not isinstance(rows, list) or len(rows) != 1:
        raise DBError("Audit insert not confirmed")

    if not rows[0].get("event_id"):
        raise DBError("Missing audit event ID")

    return rows[0]["event_id"]


# =====================================================
# 4. Session
# =====================================================

DEFAULTS = {
    "user_id": None,
    "login_at": 0,
    "login_failures": 0,
    "locked_until": 0,
    "notice": "",
}

for key, value in DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = value


def clear_login():
    st.session_state.user_id = None
    st.session_state.login_at = 0


def current_user():
    user_id = st.session_state.user_id

    if not user_id:
        return None

    if time.time() - st.session_state.login_at >= SESSION_TIMEOUT:
        try:
            audit("SESSION_EXPIRED", actor_id=user_id)
        except DBError:
            st.session_state.notice = (
                "工作階段已逾時，稽核紀錄未能儲存。"
            )

        clear_login()
        return None

    user = find_user_id(user_id)

    if (
        not user
        or user.get("is_active") is not True
        or user.get("role") not in PAGES
    ):
        clear_login()
        return None

    return user


def login(username, password):
    username = username.strip()

    if time.time() < st.session_state.locked_until:
        return False, "登入次數過多，請稍後再試。"

    if not re.fullmatch(
        r"[A-Za-z0-9_.-]{1,64}",
        username,
    ):
        return False, "帳號或密碼錯誤。"

    user = find_user(username)

    correct = (
        user is not None
        and user.get("is_active") is True
        and user.get("role") in PAGES
        and verify_password(password, user)
    )

    if not correct:
        audit(
            "LOGIN_FAILED",
            details={
                "username": username,
                "reason": "INVALID_CREDENTIALS",
            },
        )

        st.session_state.login_failures += 1

        if st.session_state.login_failures >= MAX_ATTEMPTS:
            st.session_state.locked_until = (
                time.time() + LOCK_SECONDS
            )
            st.session_state.login_failures = 0

        return False, "帳號或密碼錯誤。"

    # Confirm audit write before creating session.
    audit(
        "LOGIN_SUCCESS",
        actor_id=user["user_id"],
        details={
            "username": user["username"],
            "role": user["role"],
        },
    )

    st.session_state.user_id = user["user_id"]
    st.session_state.login_at = time.time()
    st.session_state.login_failures = 0
    st.session_state.locked_until = 0

    return True, "登入成功"


def logout():
    user_id = st.session_state.user_id

    try:
        if user_id:
            audit("LOGOUT", actor_id=user_id)
    except DBError as exc:
        st.session_state.notice = (
            f"登出完成，但稽核紀錄失敗：{exc}"
        )

    clear_login()
    st.rerun()


# =====================================================
# 5. Product Case: server-side access rules
# =====================================================

def require_analyst(user):
    if user.get("role") != "analyst":
        raise PermissionError(
            "Only analysts may manage product cases"
        )


def create_case(user, data):
    require_analyst(user)

    case_data = dict(data)

    # Ownership is derived from authenticated session.
    # Never trust a user-supplied created_by.
    case_data["created_by"] = user["user_id"]
    case_data["case_status"] = "DRAFT"

    rows = db(
        "POST",
        "product_cases",
        data=case_data,
    )

    if not isinstance(rows, list) or len(rows) != 1:
        raise DBError("Case insert not confirmed")

    case_id = rows[0].get("case_id")

    if not case_id:
        raise DBError("Case ID missing")

    # Case has already been inserted at this point.
    # Report audit errors without repeating the insert.
    try:
        audit(
            "CASE_CREATED",
            actor_id=user["user_id"],
            case_id=case_id,
            details={
                "product_name": data["product_name"],
                "status": "DRAFT",
            },
        )
        audit_ok = True
    except DBError:
        audit_ok = False

    return case_id, audit_ok


def list_my_cases(user):
    require_analyst(user)

    return db(
        "GET",
        "product_cases",
        params={
            "select": (
                "case_id,product_name,intended_use,"
                "target_market,case_status,"
                "created_at,updated_at"
            ),
            "created_by": f"eq.{user['user_id']}",
            "order": "created_at.desc",
            "limit": "100",
        },
    ) or []


def get_my_case(user, case_id):
    require_analyst(user)

    rows = db(
        "GET",
        "product_cases",
        params={
            "select": (
                "case_id,product_name,intended_use,"
                "target_users,use_environment,"
                "input_data,ai_function,"
                "output_description,"
                "affects_clinical_decision,"
                "deployment_mode,target_market,"
                "case_status,created_at,updated_at"
            ),
            "case_id": f"eq.{case_id}",
            "created_by": f"eq.{user['user_id']}",
            "limit": "1",
        },
    )

    return rows[0] if rows else None


# =====================================================
# 6. Interface header and login
# =====================================================

st.title("⚖️ 醫療器材法規符合性輔助系統")
st.caption(
    f"Medical Device Regulatory Compliance "
    f"Assistance System | v{VERSION}"
)

try:
    user = current_user()
except DBError as exc:
    st.error(f"使用者驗證失敗：{exc}")
    st.stop()


if user is None:
    st.subheader("🔐 使用者登入")

    if st.session_state.notice:
        st.warning(st.session_state.notice)
        st.session_state.notice = ""

    with st.form("login_form"):
        username = st.text_input("Username")
        password = st.text_input(
            "Password",
            type="password",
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

        except DBError as exc:
            st.error(f"登入服務錯誤：{exc}")

    st.caption(
        "本系統僅供初步法規符合性輔助。"
    )
    st.stop()


# =====================================================
# 7. Sidebar and page access
# =====================================================

role = user["role"]
allowed_pages = PAGES[role]

with st.sidebar:
    st.header("系統導覽")
    st.write(f"使用者：{user['username']}")
    st.write(f"角色：{ROLES[role]}")
    st.divider()

    page = st.radio(
        "選擇頁面",
        allowed_pages,
    )

    st.divider()

    if st.button(
        "登出 Logout",
        use_container_width=True,
    ):
        logout()


if page not in allowed_pages:
    st.error("權限不足。")
    st.stop()


# =====================================================
# 8. Dashboard
# =====================================================

if page == "Dashboard":
    st.subheader("Dashboard")
    st.success("登入成功，角色驗證完成。")

    col1, col2, col3 = st.columns(3)

    col1.metric("使用者", user["username"])
    col2.metric("角色", ROLES[role])

    remaining = max(
        0,
        int(
            SESSION_TIMEOUT
            - (time.time() - st.session_state.login_at)
        ),
    )

    col3.metric(
        "工作階段剩餘時間",
        f"{remaining // 60} 分鐘",
    )

    st.write("**可使用的頁面**")

    for item in allowed_pages:
        st.write(f"• {item}")


# =====================================================
# 9. Product Case
# =====================================================

elif page == "Product Case":
    st.subheader("📋 產品案件管理")

    # Enforce access before any database operation.
    if role != "analyst":
        st.error("只有分析使用者可以管理產品案件。")
        st.stop()

    st.info(
        "請使用示範產品資料。"
        "目前支援建立及查看自己的案件。"
    )

    tab_create, tab_list = st.tabs([
        "新增案件",
        "我的案件",
    ])

    # ---------- Create case ----------
    with tab_create:
        st.markdown("### 新增醫療器材產品案件")

        with st.form("product_case_form"):
            product_name = st.text_input(
                "產品名稱 *",
                max_chars=200,
                placeholder="AI 胸部 X 光輔助分析軟體",
            )

            intended_use = st.text_area(
                "預期用途 *",
                max_chars=3000,
                placeholder=(
                    "描述產品的主要用途及"
                    "預期使用情境"
                ),
            )

            target_users = st.text_input(
                "目標使用者",
                max_chars=500,
                placeholder="醫師、醫療機構",
            )

            use_environment = st.text_input(
                "使用環境",
                max_chars=500,
                placeholder="醫院、診所",
            )

            input_data = st.text_area(
                "輸入資料",
                max_chars=2000,
                placeholder="例如：胸部 X 光影像",
            )

            ai_function = st.text_area(
                "AI 功能",
                max_chars=2000,
                placeholder="例如：影像輔助分析",
            )

            output_description = st.text_area(
                "輸出結果",
                max_chars=2000,
                placeholder="例如：提供待確認的影像標記",
            )

            clinical_choice = st.selectbox(
                "是否影響臨床決策",
                [
                    "尚未確認",
                    "是",
                    "否",
                ],
            )

            deployment_mode = st.selectbox(
                "部署方式",
                [
                    "尚未確認",
                    "本地部署",
                    "私有雲",
                    "公有雲",
                    "混合部署",
                ],
            )

            target_market = st.text_input(
                "目標市場",
                value="臺灣",
                max_chars=200,
            )

            submitted = st.form_submit_button(
                "儲存案件",
                use_container_width=True,
            )

        if submitted:
            name = product_name.strip()
            purpose = intended_use.strip()

            if not name or not purpose:
                st.error(
                    "產品名稱與預期用途為必填欄位。"
                )
            else:
                clinical = {
                    "尚未確認": None,
                    "是": True,
                    "否": False,
                }[clinical_choice]

                data = {
                    "product_name": name,
                    "intended_use": purpose,
                    "target_users": target_users.strip() or None,
                    "use_environment": (
                        use_environment.strip() or None
                    ),
                    "input_data": input_data.strip() or None,
                    "ai_function": ai_function.strip() or None,
                    "output_description": (
                        output_description.strip() or None
                    ),
                    "affects_clinical_decision": clinical,
                    "deployment_mode": (
                        None
                        if deployment_mode == "尚未確認"
                        else deployment_mode
                    ),
                    "target_market": (
                        target_market.strip() or None
                    ),
                }

                try:
                    case_id, audit_ok = create_case(
                        user, data
                    )

                    st.success(
                        "案件建立成功！"
                    )
                    st.code(case_id)

                    if audit_ok:
                        st.info(
                            "已記錄 CASE_CREATED 稽核事件。"
                        )
                    else:
                        st.error(
                            "案件已建立，但稽核紀錄"
                            "寫入失敗。請勿再次提交。"
                        )

                except (DBError, PermissionError) as exc:
                    st.error(
                        f"建立案件失敗：{exc}"
                    )
                    st.warning(
                        "若連線中斷，請先查看"
                        "「我的案件」確認是否已建立，"
                        "避免重複提交。"
                    )

    # ---------- My cases ----------
    with tab_list:
        st.markdown("### 我的案件")

        if st.button("重新整理案件列表"):
            st.rerun()

        try:
            cases = list_my_cases(user)

            if not cases:
                st.info("目前沒有已建立的案件。")
            else:
                st.dataframe(
                    cases,
                    use_container_width=True,
                    hide_index=True,
                )

                case_options = {
                    (
                        f"{case['product_name']}"
                        f" | {case['case_id']}"
                    ): case["case_id"]
                    for case in cases
                }

                selected = st.selectbox(
                    "選擇要查看的案件",
                    list(case_options.keys()),
                )

                if st.button("查看案件詳細資訊"):
                    case = get_my_case(
                        user,
                        case_options[selected],
                    )

                    if case:
                        st.json(case)
                    else:
                        st.warning(
                            "無法查看此案件或權限不足。"
                        )

        except (DBError, PermissionError) as exc:
            st.error(
                f"讀取案件失敗：{exc}"
            )


# =====================================================
# 10. Audit Log read-only page
# =====================================================

elif page == "Audit Log":
    st.subheader("🧾 系統稽核紀錄")

    if role not in {"system_admin", "auditor"}:
        st.error("權限不足。")
        st.stop()

    st.info("此頁僅供授權角色檢視。")

    if st.button("重新整理稽核紀錄"):
        st.rerun()

    try:
        logs = db(
            "GET",
            "audit_logs",
            params={
                "select": (
                    "created_at,action,actor_id,"
                    "case_id,system_version,details"
                ),
                "order": "created_at.desc",
                "limit": "50",
            },
        )

        if logs:
            st.dataframe(
                logs,
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.info("目前沒有稽核紀錄。")

    except DBError as exc:
        st.error(f"稽核紀錄讀取失敗：{exc}")


# =====================================================
# 11. Future modules
# =====================================================

else:
    st.subheader(page)

    st.warning(
        "此模組尚未正式實作。"
    )

    st.write(
        "後續將依 SYSTEM_SPEC.md "
        "加入功能、來源驗證及權限檢查。"
    )


# =====================================================
# 12. Footer
# =====================================================

st.divider()

st.caption(
    f"System Version {VERSION}"
)

st.caption(
    "本系統僅供醫療器材法規符合性初步輔助，"
    "不得視為 TFDA 正式審查或許可。"
)
