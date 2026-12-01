
import streamlit as st

st.set_page_config(
    page_title="醫療器材法規符合性輔助系統",
    page_icon="⚖️",
    layout="wide"
)

st.title("⚖️ 醫療器材法規符合性輔助系統")

st.caption(
    "Medical Device Regulatory Compliance "
    "Assistance System | Prototype v0.1"
)

st.warning(
    "本系統僅供教學與研究展示，"
    "不代表 TFDA 正式審查結果，"
    "亦不能取代法規專業人員的判定。"
)

pages = [
    "Dashboard",
    "Product Case",
    "Regulatory Search",
    "Preliminary Analysis",
    "Human Review",
    "Knowledge Base",
    "User Management",
    "Audit Log"
]

page = st.sidebar.radio(
    "系統功能",
    pages
)

st.sidebar.caption("Prototype v0.1")

if page == "Dashboard":
    st.header("系統總覽")
    st.info("系統初始版本已成功啟動。")

    st.write("主要功能：")
    st.write("1. 產品案件建立")
    st.write("2. 法規資料查詢")
    st.write("3. AI 初步分析")
    st.write("4. 人工覆核")
    st.write("5. 稽核紀錄")

elif page == "Product Case":
    st.header("建立產品案件")
    st.info("此功能將於下一階段建立。")

elif page == "Regulatory Search":
    st.header("法規知識庫查詢")
    st.info("此功能將於下一階段建立。")

elif page == "Preliminary Analysis":
    st.header("法規初步分析")
    st.info("此功能將於下一階段建立。")

elif page == "Human Review":
    st.header("人工覆核")
    st.info("此功能將於下一階段建立。")

elif page == "Knowledge Base":
    st.header("知識庫管理")
    st.info("此功能將於下一階段建立。")

elif page == "User Management":
    st.header("使用者管理")
    st.info("此功能將於下一階段建立。")

elif page == "Audit Log":
    st.header("稽核紀錄")
    st.info("此功能將於下一階段建立。")
