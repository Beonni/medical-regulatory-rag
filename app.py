import hashlib
import hmac
import re
import time
from datetime import date
from urllib.parse import urlparse

import requests
import streamlit as st

VERSION = '0.6.0'
SESSION_TIMEOUT = 1800
MAX_ATTEMPTS = 5
LOCK_SECONDS = 300

st.set_page_config(page_title='醫療器材法規符合性輔助系統', page_icon='⚖️', layout='wide')
ROLES = {'system_admin':'系統管理員','knowledge_manager':'知識庫管理者','regulatory_reviewer':'法規審核者','analyst':'分析使用者','auditor':'稽核唯讀者'}
PAGES = {
 'system_admin':['Dashboard','User Management','Audit Log'],
 'knowledge_manager':['Dashboard','Knowledge Base','Regulatory Search'],
 'regulatory_reviewer':['Dashboard','Human Review','Regulatory Search'],
 'analyst':['Dashboard','Product Case','Regulatory Search','Preliminary Analysis'],
 'auditor':['Dashboard','Audit Log'],
}

try:
    BASE = str(st.secrets['SUPABASE_URL']).strip().rstrip('/')
    KEY = str(st.secrets['SUPABASE_SECRET_KEY']).strip()
    if not BASE.startswith('https://') or not KEY:
        raise ValueError('invalid credentials')
except Exception:
    st.error('請檢查 Streamlit Secrets：SUPABASE_URL、SUPABASE_SECRET_KEY')
    st.stop()

class DBError(Exception):
    pass


def request_db(method, path, params=None, data=None):
    allowed = {'app_users','audit_logs','product_cases','regulatory_sources','regulatory_reviews',
               'rpc/submit_regulatory_source','rpc/review_regulatory_source',
               'preliminary_analyses','analysis_citations','analysis_reviews',
               'rpc/review_preliminary_analysis'}
    if path not in allowed or method not in ('GET','POST'):
        raise DBError('Endpoint not allowed')
    headers = {'apikey':KEY,'Content-Type':'application/json','Accept':'application/json'}
    if method == 'POST' and not path.startswith('rpc/'):
        headers['Prefer'] = 'return=representation'
    try:
        response = requests.request(method, f'{BASE}/rest/v1/{path}',
                                    headers=headers,params=params,json=data,timeout=20)
    except requests.RequestException:
        raise DBError('Supabase network/timeout error')
    if not response.ok:
        code = 'UNKNOWN'
        try:
            code = str(response.json().get('code', 'UNKNOWN'))
        except (ValueError, AttributeError):
            pass
        raise DBError(f'HTTP {response.status_code}, code {code}')
    if not response.content:
        return None
    try:
        return response.json()
    except ValueError:
        raise DBError('Invalid API response')


def single(table, params):
    result = request_db('GET', table, params=params)
    return result[0] if result else None


def by_name(username):
    return single('app_users', {'select':'user_id,username,role,is_active,password_hash,password_salt,password_iterations',
                                'username':f'eq.{username}', 'limit':'1'})


def by_id(user_id):
    return single('app_users', {'select':'user_id,username,role,is_active',
                                'user_id':f'eq.{user_id}', 'limit':'1'})


def verify_password(password, record):
    try:
        iterations = int(record['password_iterations'])
        if not 100000 <= iterations <= 2000000:
            return False
        actual = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'),
                                     bytes.fromhex(record['password_salt']), iterations)
        return hmac.compare_digest(actual, bytes.fromhex(record['password_hash']))
    except (ValueError, KeyError, TypeError):
        return False


def audit(action, actor_id=None, case_id=None, details=None):
    rows = request_db('POST', 'audit_logs', data={
        'action':action, 'actor_id':actor_id, 'case_id':case_id,
        'details':details or {}, 'system_version':VERSION,
    })
    if not isinstance(rows,list) or len(rows)!=1 or not rows[0].get('event_id'):
        raise DBError('Audit write not confirmed')
    return rows[0]['event_id']

for k,v in {'user_id':None,'login_at':0,'failures':0,'lock_until':0,'notice':''}.items():
    st.session_state.setdefault(k,v)


def clear_session():
    st.session_state.user_id = None
    st.session_state.login_at = 0


def current_user():
    uid = st.session_state.user_id
    if not uid:
        return None
    if time.time()-st.session_state.login_at >= SESSION_TIMEOUT:
        try:
            audit('SESSION_EXPIRED', uid)
        except DBError:
            st.session_state.notice = '工作階段已逾時；稽核事件未能儲存。'
        clear_session()
        return None
    user = by_id(uid)
    if not user or user.get('is_active') is not True or user.get('role') not in PAGES:
        clear_session()
        return None
    return user


def login(username, password):
    username = username.strip()
    if time.time() < st.session_state.lock_until:
        return False, '登入嘗試過多，請稍後重試。'
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', username) or not password:
        return False, '帳號或密碼錯誤。'
    user = by_name(username)
    verified = (user is not None and user.get('is_active') is True
                and user.get('role') in PAGES and verify_password(password,user))
    if not verified:
        audit('LOGIN_FAILED', details={'username':username, 'reason':'INVALID_CREDENTIALS'})
        st.session_state.failures += 1
        if st.session_state.failures >= MAX_ATTEMPTS:
            st.session_state.lock_until = time.time()+LOCK_SECONDS
            st.session_state.failures = 0
        return False, '帳號或密碼錯誤。'
    audit('LOGIN_SUCCESS', user['user_id'], details={'username':username,'role':user['role']})
    st.session_state.user_id = user['user_id']
    st.session_state.login_at = time.time()
    st.session_state.failures = 0
    st.session_state.lock_until = 0
    return True, '登入成功'


def logout():
    try:
        audit('LOGOUT',st.session_state.user_id)
    except DBError:
        st.session_state.notice = '已登出，但 LOGOUT 稽核紀錄儲存失敗。'
    clear_session()
    st.rerun()


def require_role(user, allowed):
    if user['role'] not in allowed:
        raise PermissionError('沒有此操作的權限')


def create_case(user, fields):
    require_role(user, {'analyst'})
    payload = dict(fields)
    payload['created_by'] = user['user_id']
    payload['case_status'] = 'DRAFT'
    rows = request_db('POST','product_cases',data=payload)
    if not isinstance(rows,list) or len(rows)!=1 or not rows[0].get('case_id'):
        raise DBError('Case insert not confirmed')
    cid = rows[0]['case_id']
    try:
        audit('CASE_CREATED',user['user_id'],case_id=cid,
              details={'product_name':fields['product_name'],'status':'DRAFT'})
        return cid, True
    except DBError:
        return cid, False


def my_cases(user):
    require_role(user, {'analyst'})
    return request_db('GET','product_cases',params={
        'select':'case_id,product_name,intended_use,target_market,case_status,created_at',
        'created_by':f"eq.{user['user_id']}", 'order':'created_at.desc','limit':'100'}) or []


def create_source(user, fields):
    require_role(user, {'knowledge_manager'})
    data = dict(fields)
    data.update({'created_by':user['user_id'], 'status':'DRAFT'})
    rows = request_db('POST','regulatory_sources',data=data)
    if not isinstance(rows,list) or len(rows)!=1 or not rows[0].get('id'):
        raise DBError('Source insert not confirmed')
    sid = rows[0]['id']
    try:
        audit('SOURCE_CREATED',user['user_id'],details={'source_record_id':sid,'source_id':fields['source_id']})
        return sid, True
    except DBError:
        return sid, False


def my_sources(user):
    require_role(user, {'knowledge_manager'})
    return request_db('GET','regulatory_sources',params={
        'select':'id,source_id,title,version,section_ref,status,created_at',
        'created_by':f"eq.{user['user_id']}",'order':'created_at.desc','limit':'100'}) or []


def submit_source(user, source):
    require_role(user, {'knowledge_manager'})
    if source['status'] not in ('DRAFT','REJECTED'):
        raise ValueError('Only DRAFT/REJECTED can be submitted')
    # RPC validates owner and role, writes state change + audit in one DB transaction.
    return request_db('POST','rpc/submit_regulatory_source',data={
        'p_source_id':source['id'],'p_actor_id':user['user_id']})


def pending_sources(user):
    require_role(user, {'regulatory_reviewer'})
    return request_db('GET','regulatory_sources',params={
        'select':'id,source_id,title,version,section_ref,issuer,document_no,published_at,effective_at,source_url,content_text,status,created_by',
        'status':'eq.PENDING','order':'created_at.asc','limit':'100'}) or []


def review_source(user, record, decision, notes):
    require_role(user, {'regulatory_reviewer'})
    if record['created_by']==user['user_id']:
        raise PermissionError('Self-approval forbidden')
    if decision not in ('APPROVED','REJECTED') or not notes.strip():
        raise ValueError('Decision and review notes required')
    return request_db('POST','rpc/review_regulatory_source',data={
        'p_source_id':record['id'], 'p_reviewer_id':user['user_id'],
        'p_decision':decision, 'p_notes':notes.strip()})


def search_approved(user, keyword):
    require_role(user, {'analyst','knowledge_manager','regulatory_reviewer'})
    # Search is limited to approved rows; never search drafts here.
    params={'select':'source_id,title,version,section_ref,issuer,document_no,effective_at,source_url,content_text',
            'status':'eq.APPROVED','order':'approved_at.desc','limit':'100'}
    if keyword.strip():
        # Escape PostgREST filter metacharacters by allowing a conservative keyword.
        term = re.sub(r'[%*(),.]', ' ', keyword).strip()[:80]
        if not term:
            return []
        params['or'] = f'(title.ilike.*{term}*,content_text.ilike.*{term}*)'
    return request_db('GET','regulatory_sources',params=params) or []

# =====================================================
# Preliminary Analysis v0.5 - conservative, rule-based
# =====================================================

def my_case_details(user, case_id):
    require_role(user, {'analyst'})
    return single('product_cases', {
        'select':'case_id,product_name,intended_use,target_users,use_environment,input_data,ai_function,output_description,affects_clinical_decision,deployment_mode,target_market,created_by',
        'case_id':f'eq.{case_id}', 'created_by':f"eq.{user['user_id']}", 'limit':'1'})


def approved_analysis_sources(user):
    require_role(user, {'analyst'})
    return request_db('GET', 'regulatory_sources', params={
        'select':'id,source_id,title,version,section_ref,content_text,source_url,issuer,effective_at,status',
        'status':'eq.APPROVED', 'order':'approved_at.desc', 'limit':'100'
    }) or []


def build_preliminary_preview(case, sources):
    # This demo does not establish legal applicability. Sources marked DEMO,
    # without an official URL, or without enough metadata cannot be used as
    # authoritative evidence. Keyword matches are only retrieval hints.
    missing=[]
    for field, label in [
        ('target_users','目標使用者'),('use_environment','使用環境'),
        ('input_data','輸入資料'),('ai_function','AI 功能'),
        ('output_description','輸出結果'),
        ('affects_clinical_decision','是否影響臨床決策'),
        ('deployment_mode','部署方式'),('target_market','目標市場')
    ]:
        if case.get(field) is None or case.get(field)=='':
            missing.append(label)
    # A test record is never represented as authentic TFDA guidance.
    official_candidates=[]
    demo_count=0
    for src in sources:
        demo=(src['source_id'].upper().startswith('DEMO')
              or src['version'].upper().startswith('DEMO')
              or src.get('issuer','').upper()=='DEMO')
        if demo:
            demo_count+=1
        elif (src.get('source_url') or '').startswith('https://') and src.get('section_ref'):
            official_candidates.append(src)
    rationale=(
        '目前為規則式資料完整性檢查及來源清單展示，尚未導入經驗證的法規推論模型。'
        '不能據此判定產品是否受醫療器材法規規範。'
    )
    if demo_count:
        rationale+=f' 知識庫含 {demo_count} 筆 DEMO 核准測試來源，不可作為正式法規依據。'
    if not official_candidates:
        rationale+=' 尚無可供本流程使用的非 DEMO、含來源網址之核准來源。'
        missing.append('經查證之正式法規依據')
    else:
        rationale+=f' 有 {len(official_candidates)} 筆候選來源，但尚未完成逐條適用性驗證。'
    if missing:
        rationale+=' 待補充或確認：'+'、'.join(missing)+'。'
    return {
        'result_status':'INSUFFICIENT_INFORMATION',
        'analysis_method':'RULE_BASED',
        'rationale':rationale,
        'missing_information':missing,
        'recommended_documents':['產品用途與技術規格說明','相關 TFDA 官方法規來源與適用條文'],
        'followup_questions':['請由法規審核人員確認產品用途及法律依據。'],
        'knowledge_version':'DEMO-KB-v0.5',
    }


def save_preliminary_analysis(user, case_id, result):
    require_role(user, {'analyst'})
    owner_case=my_case_details(user, case_id)
    if not owner_case:
        raise PermissionError('案件不存在或無權存取。')
    payload=dict(result)
    payload.update({'case_id':case_id, 'created_by':user['user_id'],
                    'review_status':'PENDING_REVIEW'})
    rows=request_db('POST','preliminary_analyses',data=payload)
    if not isinstance(rows,list) or len(rows)!=1 or not rows[0].get('analysis_id'):
        raise DBError('Analysis insert not confirmed')
    analysis_id=rows[0]['analysis_id']
    try:
        audit('ANALYSIS_CREATED', actor_id=user['user_id'], case_id=case_id,
              details={'analysis_id':analysis_id,'result_status':result['result_status'],
                       'analysis_method':'RULE_BASED'})
        audit_ok=True
    except DBError:
        audit_ok=False
    return analysis_id, audit_ok


def my_analyses(user, case_id):
    require_role(user, {'analyst'})
    if not my_case_details(user, case_id):
        raise PermissionError('案件不存在或無權存取。')
    return request_db('GET','preliminary_analyses',params={
        'select':'analysis_id,result_status,analysis_method,rationale,missing_information,recommended_documents,followup_questions,knowledge_version,review_status,created_at',
        'case_id':f'eq.{case_id}', 'created_by':f"eq.{user['user_id']}",
        'order':'created_at.desc','limit':'30'}) or []

# =====================================================
# Human Review v0.6 - preliminary analysis decisions
# =====================================================

def pending_preliminary_analyses(user):
    require_role(user, {'regulatory_reviewer'})
    return request_db('GET', 'preliminary_analyses', params={
        'select': 'analysis_id,case_id,created_by,result_status,analysis_method,rationale,missing_information,recommended_documents,followup_questions,knowledge_version,review_status,created_at',
        'review_status': 'eq.PENDING_REVIEW',
        'order': 'created_at.asc',
        'limit': '100',
    }) or []


def reviewer_case_details(user, case_id):
    require_role(user, {'regulatory_reviewer'})
    return single('product_cases', {
        'select': 'case_id,product_name,intended_use,target_users,use_environment,input_data,ai_function,output_description,affects_clinical_decision,deployment_mode,target_market',
        'case_id': f'eq.{case_id}', 'limit': '1'
    })


def analysis_citations_for_review(user, analysis_id):
    require_role(user, {'regulatory_reviewer'})
    return request_db('GET', 'analysis_citations', params={
        'select': 'source_id_snapshot,version_snapshot,section_ref_snapshot,excerpt_snapshot,source_url_snapshot',
        'analysis_id': f'eq.{analysis_id}', 'limit': '100'
    }) or []


def review_preliminary(user, analysis, decision, notes):
    require_role(user, {'regulatory_reviewer'})
    if analysis['created_by'] == user['user_id']:
        raise PermissionError('Cannot review own analysis')
    if decision not in ('REVIEWED', 'REJECTED') or not notes.strip():
        raise ValueError('Decision and notes are required')
    if len(notes.strip()) > 2000:
        raise ValueError('Review notes are too long')
    # The DB RPC performs status change, review insert and audit atomically.
    return request_db('POST', 'rpc/review_preliminary_analysis', data={
        'p_analysis_id': analysis['analysis_id'],
        'p_reviewer_id': user['user_id'],
        'p_decision': decision,
        'p_notes': notes.strip(),
    })

st.title('⚖️ 醫療器材法規符合性輔助系統')
st.caption(f'Medical Device Regulatory Compliance Assistance System | v{VERSION}')

try:
    user = current_user()
except DBError as e:
    st.error(f'使用者驗證失敗：{e}')
    st.stop()

if not user:
    st.subheader('🔐 使用者登入')
    if st.session_state.notice:
        st.warning(st.session_state.notice)
        st.session_state.notice=''
    with st.form('login_form'):
        username=st.text_input('Username')
        password=st.text_input('Password',type='password')
        pressed=st.form_submit_button('登入',use_container_width=True)
    if pressed:
        try:
            ok,message=login(username,password)
            if ok:
                st.rerun()
            st.error(message)
        except DBError as e:
            st.error(f'登入或稽核寫入失敗：{e}')
    st.caption('本系統僅供法規符合性輔助，不代表 TFDA 審核結果。')
    st.stop()

with st.sidebar:
    st.header('系統導覽')
    st.write(f"使用者：**{user['username']}**")
    st.write(f"角色：**{ROLES[user['role']]}**")
    page=st.radio('選擇頁面',PAGES[user['role']])
    if st.button('登出 Logout',use_container_width=True):
        logout()

if page not in PAGES[user['role']]:
    st.error('權限不足')
    st.stop()

if page=='Dashboard':
    st.subheader('Dashboard')
    st.success('登入成功，角色驗證完成。')
    st.write(f"帳號：{user['username']}｜角色：{ROLES[user['role']]}")
    st.write('可使用頁面：',', '.join(PAGES[user['role']]))

elif page=='Product Case':
    require_role(user,{'analyst'})
    st.subheader('📋 產品案件管理')
    tab_create, tab_list=st.tabs(['新增案件','我的案件'])
    with tab_create:
        with st.form('case_form'):
            product_name=st.text_input('產品名稱 *',max_chars=200)
            intended_use=st.text_area('預期用途 *',max_chars=3000)
            target_users=st.text_input('目標使用者',max_chars=500)
            use_environment=st.text_input('使用環境',max_chars=500)
            input_data=st.text_area('輸入資料',max_chars=2000)
            ai_function=st.text_area('AI 功能',max_chars=2000)
            output_description=st.text_area('輸出結果',max_chars=2000)
            clinical=st.selectbox('是否影響臨床決策',['尚未確認','是','否'])
            deployment=st.selectbox('部署方式',['尚未確認','本地部署','私有雲','公有雲','混合部署'])
            market=st.text_input('目標市場',value='臺灣',max_chars=200)
            saved=st.form_submit_button('儲存案件',use_container_width=True)
        if saved:
            if not product_name.strip() or not intended_use.strip():
                st.error('產品名稱及預期用途為必填。')
            else:
                fields={'product_name':product_name.strip(),'intended_use':intended_use.strip(),
                        'target_users':target_users.strip() or None,
                        'use_environment':use_environment.strip() or None,
                        'input_data':input_data.strip() or None,
                        'ai_function':ai_function.strip() or None,
                        'output_description':output_description.strip() or None,
                        'affects_clinical_decision':{'尚未確認':None,'是':True,'否':False}[clinical],
                        'deployment_mode':None if deployment=='尚未確認' else deployment,
                        'target_market':market.strip() or None}
                try:
                    cid,audit_ok=create_case(user,fields)
                    st.success('案件建立成功！')
                    st.code(cid)
                    if not audit_ok:
                        st.error('案件已儲存，但稽核紀錄失敗；請勿重複提交。')
                except (DBError,PermissionError) as e:
                    st.error(f'建立案件失敗：{e}。請先檢查「我的案件」避免重複新增。')
    with tab_list:
        try:
            cases=my_cases(user)
            if cases:
                st.dataframe(cases,use_container_width=True,hide_index=True)
                selected=st.selectbox('選擇案件',range(len(cases)),format_func=lambda i:cases[i]['product_name'])
                if st.button('查看案件詳細資料'):
                    case=single('product_cases',{'select':'*',
                         'case_id':f"eq.{cases[selected]['case_id']}",
                         'created_by':f"eq.{user['user_id']}",'limit':'1'})
                    if case:
                        st.json(case)
            else:
                st.info('目前沒有案件。')
        except DBError as e:
            st.error(f'讀取案件失敗：{e}')

elif page=='Knowledge Base':
    require_role(user,{'knowledge_manager'})
    st.subheader('📚 法規知識庫')
    st.warning('僅使用標示為 DEMO 的測試法規；正式 TFDA 來源需經獨立查證。')
    tab_new,tab_my=st.tabs(['新增法規來源','我的來源 / 送審'])
    with tab_new:
        with st.form('source_form'):
            source_id=st.text_input('Source ID *',placeholder='DEMO-REG-001',max_chars=100)
            title=st.text_input('文件名稱 *',max_chars=500)
            version=st.text_input('版本 *',value='DEMO-1',max_chars=100)
            section=st.text_input('條文 / 段落 *',value='DEMO-SECTION',max_chars=200)
            issuer=st.text_input('發布機關',value='DEMO',max_chars=100)
            document_no=st.text_input('公文或文件編號',max_chars=100)
            content=st.text_area('條文內容 *',height=180,max_chars=10000)
            source_url=st.text_input('來源網址（未確認可留空）',max_chars=1000)
            published=st.date_input('發布日期（測試用）',value=date(2026,1,1))
            effective=st.date_input('生效日期（測試用）',value=date(2026,1,1))
            create_pressed=st.form_submit_button('儲存 DRAFT',use_container_width=True)
        if create_pressed:
            if not all([source_id.strip(),title.strip(),version.strip(),section.strip(),content.strip()]):
                st.error('請填妥所有 * 必填欄位。')
            elif source_url.strip() and urlparse(source_url.strip()).scheme!='https':
                st.error('來源網址請使用 HTTPS。')
            else:
                fields={'source_id':source_id.strip(),'jurisdiction':'Taiwan','issuer':issuer.strip() or 'DEMO',
                        'title':title.strip(),'document_no':document_no.strip() or None,
                        'version':version.strip(),'published_at':published.isoformat(),
                        'effective_at':effective.isoformat(),'retrieved_at':date.today().isoformat(),
                        'section_ref':section.strip(),'content_text':content.strip(),
                        'source_url':source_url.strip() or None}
                try:
                    sid,audit_ok=create_source(user,fields)
                    st.success('法規來源草稿 DRAFT 已建立。')
                    st.code(sid)
                    if not audit_ok:
                        st.error('來源已儲存，但 SOURCE_CREATED 稽核寫入失敗。')
                except (DBError,PermissionError) as e:
                    st.error(f'建立來源失敗：{e}。請先查看「我的來源」避免重複提交。')
    with tab_my:
        try:
            records=my_sources(user)
            if not records:
                st.info('目前沒有來源。')
            else:
                st.dataframe(records,use_container_width=True,hide_index=True)
                eligible=[r for r in records if r['status'] in ('DRAFT','REJECTED')]
                if eligible:
                    selected=st.selectbox('選擇要送審的草稿',range(len(eligible)),
                                          format_func=lambda i:f"{eligible[i]['source_id']} | {eligible[i]['title']} | {eligible[i]['status']}")
                    if st.button('送出審查（轉為 PENDING）'):
                        try:
                            result=submit_source(user,eligible[selected])
                            st.success(f'送審完成：{result}')
                        except (DBError,ValueError,PermissionError) as e:
                            st.error(f'送審失敗：{e}')
                else:
                    st.info('沒有可送審的 DRAFT/REJECTED 來源。')
        except DBError as e:
            st.error(f'讀取來源失敗：{e}')

elif page=='Human Review':
    require_role(user,{'regulatory_reviewer'})
    st.subheader('✅ 法規人工審核')
    tab_sources, tab_analyses = st.tabs(['法規來源審核', '分析結果覆核'])
    with tab_sources:
        st.info('本頁只審核來源資料，不代表 TFDA 正式審查。')
        try:
            pending=pending_sources(user)
            if not pending:
                st.info('目前沒有 PENDING 的來源。')
            else:
                selected=st.selectbox('待審來源',range(len(pending)),
                    format_func=lambda i:f"{pending[i]['source_id']} | {pending[i]['title']} | {pending[i]['version']}")
                item=pending[selected]
                st.write('文件：',item['title'])
                st.write('段落：',item['section_ref'])
                st.write('發布機關：',item['issuer'])
                st.write('來源網址：',item.get('source_url') or '未提供')
                st.write('生效日期：',item.get('effective_at') or '未提供')
                st.text_area('待審原文',value=item['content_text'],height=180,disabled=True)
                with st.form('review_form'):
                    decision=st.radio('審核決定',['REJECTED','APPROVED'],horizontal=True)
                    notes=st.text_area('審查理由 *',max_chars=2000)
                    decided=st.form_submit_button('確認審查',use_container_width=True)
                if decided:
                    if not notes.strip():
                        st.error('審查理由不可空白。')
                    else:
                        try:
                            result=review_source(user,item,decision,notes)
                            st.success(f'審核完成：{result}；已寫入歷史與 Audit Log。')
                        except (DBError,ValueError,PermissionError) as e:
                            st.error(f'審核失敗：{e}')
        except DBError as e:
            st.error(f'讀取待審資料失敗：{e}')

    with tab_analyses:
        st.info('此處僅為內部結果覆核。REVIEWED 不代表 TFDA 認可或產品取得許可。')
        try:
            waiting = pending_preliminary_analyses(user)
            if not waiting:
                st.info('目前沒有 PENDING_REVIEW 的分析。')
            else:
                idx = st.selectbox(
                    '待審分析', range(len(waiting)),
                    format_func=lambda i: (
                        f"{waiting[i]['created_at']} | {waiting[i]['result_status']} | "
                        f"{waiting[i]['analysis_id']}"
                    ),
                    key='pending_analysis_selector'
                )
                analysis = waiting[idx]
                case = reviewer_case_details(user, analysis['case_id'])
                citations = analysis_citations_for_review(user, analysis['analysis_id'])
                st.write('**分析 ID：**', analysis['analysis_id'])
                st.write('**初步狀態：**', analysis['result_status'])
                st.write('**分析方式：**', analysis['analysis_method'])
                st.write('**知識版本：**', analysis['knowledge_version'])
                if case:
                    st.write('**產品名稱：**', case['product_name'])
                    st.write('**預期用途：**', case['intended_use'])
                    with st.expander('檢視產品詳細資訊'):
                        st.json(case)
                else:
                    st.warning('無法讀取相關產品案件；請勿進行覆核。')
                st.write('**分析理由：**', analysis['rationale'])
                st.write('**缺漏資訊：**', analysis['missing_information'])
                st.write('**建議文件：**', analysis['recommended_documents'])
                st.write('**待確認事項：**', analysis['followup_questions'])
                if citations:
                    st.write('**引用來源快照：**')
                    for cite in citations:
                        with st.expander(f"{cite['source_id_snapshot']} | {cite['version_snapshot']} | {cite['section_ref_snapshot']}"):
                            st.write('摘錄：', cite['excerpt_snapshot'])
                            st.write('網址：', cite.get('source_url_snapshot') or '未提供')
                else:
                    st.warning('此分析沒有法規引用。DEMO 情境不應用於法律適用性結論。')
                if case:
                    with st.form('analysis_review_form'):
                        decision = st.radio('覆核決定', ['REJECTED', 'REVIEWED'], horizontal=True)
                        notes = st.text_area('覆核理由 *', max_chars=2000)
                        confirmed = st.form_submit_button('確認分析覆核', use_container_width=True)
                    if confirmed:
                        if not notes.strip():
                            st.error('覆核理由不可為空。')
                        else:
                            try:
                                result = review_preliminary(user, analysis, decision, notes)
                                st.success(f'分析覆核完成：{result}；已儲存覆核歷史與 Audit Log。')
                                st.info('可至 Supabase 檢查 analysis_reviews、preliminary_analyses 與 audit_logs。')
                            except (DBError, ValueError, PermissionError) as exc:
                                st.error(f'分析覆核失敗：{exc}')
        except DBError as exc:
            st.error(f'讀取待審分析失敗：{exc}')

elif page=='Regulatory Search':
    require_role(user,{'analyst','knowledge_manager','regulatory_reviewer'})
    st.subheader('🔎 Regulatory Search')
    st.warning('目前為文字關鍵字查詢，尚非向量 RAG；APPROVED 不等於官方來源已確認或仍有效。')
    keyword=st.text_input('關鍵字（空白表示列出最近核准來源）')
    if st.button('搜尋已核准來源'):
        try:
            results=search_approved(user,keyword)
            st.write(f'查詢結果：{len(results)} 筆（上限 100）')
            for row in results:
                with st.expander(f"{row['title']} | {row['version']} | {row['section_ref']}"):
                    st.write('Source ID：',row['source_id'])
                    st.write('發布機關：',row.get('issuer'))
                    st.write('生效日期：',row.get('effective_at') or '未知')
                    st.write('來源網址：',row.get('source_url') or '未提供')
                    st.write('內容：',row['content_text'])
        except DBError as e:
            st.error(f'查詢失敗：{e}')

elif page=='Preliminary Analysis':
    require_role(user,{'analyst'})
    st.subheader('🧭 法規初步分析 | Preliminary Analysis')
    st.warning('v0.5 僅提供規則式資料完整性檢查。尚非 LLM / 向量 RAG，不能作為法規適用性結論。')
    st.info('注意：已核准的 DEMO 來源仍只是測試資料，不得用於法規結論。')
    try:
        cases=my_cases(user)
        if not cases:
            st.info('請先到 Product Case 建立一筆示範案件。')
        else:
            case_idx=st.selectbox('選擇自己的產品案件',range(len(cases)),
                format_func=lambda i:f"{cases[i]['product_name']} | {cases[i]['case_id']}")
            selected_case=cases[case_idx]
            case_id=selected_case['case_id']
            tab_run,tab_history=st.tabs(['產生初步檢查','分析歷史'])
            with tab_run:
                st.write('案件名稱：',selected_case['product_name'])
                if st.button('檢查資料並預覽（不儲存）'):
                    case=my_case_details(user,case_id)
                    approved=approved_analysis_sources(user)
                    if not case:
                        st.error('案件不存在或無權存取。')
                    else:
                        preview=build_preliminary_preview(case,approved)
                        st.session_state['analysis_preview']={'case_id':case_id,'result':preview}
                preview_state=st.session_state.get('analysis_preview')
                if preview_state and preview_state['case_id']==case_id:
                    preview=preview_state['result']
                    st.write('**初步狀態：資訊不足**')
                    st.write('原因：',preview['rationale'])
                    st.write('待補項目：', '、'.join(preview['missing_information']) or '無')
                    st.caption('DEMO 來源不會被保存為正式法規引用。')
                    if st.button('儲存初步檢查結果'):
                        analysis_id,audit_ok=save_preliminary_analysis(user,case_id,preview)
                        st.success('分析結果已儲存。')
                        st.code(analysis_id)
                        if audit_ok:
                            st.info('已記錄 ANALYSIS_CREATED。')
                        else:
                            st.error('分析已儲存，但稽核事件寫入失敗；請勿重複提交。')
                        st.session_state.pop('analysis_preview',None)
            with tab_history:
                rows=my_analyses(user,case_id)
                if rows:
                    for item in rows:
                        with st.expander(f"{item['created_at']} | {item['result_status']} | {item['review_status']}"):
                            st.write('分析 ID：',item['analysis_id'])
                            st.write('判斷方式：',item['analysis_method'])
                            st.write('說明：',item['rationale'])
                            st.write('缺漏資訊：',item['missing_information'])
                            st.write('建議文件：',item['recommended_documents'])
                            st.write('版本：',item['knowledge_version'])
                else:
                    st.info('此案件尚無分析紀錄。')
    except (DBError,PermissionError) as e:
        st.error(f'初步分析失敗：{e}')

elif page=='Audit Log':
    require_role(user,{'system_admin','auditor'})
    st.subheader('🧾 Audit Log')
    st.caption('示範版：僅顯示最近 50 筆紀錄。')
    try:
        logs=request_db('GET','audit_logs',params={
            'select':'created_at,action,actor_id,case_id,system_version,details',
            'order':'created_at.desc','limit':'50'}) or []
        st.dataframe(logs,use_container_width=True,hide_index=True)
    except DBError as e:
        st.error(f'讀取稽核紀錄失敗：{e}')

else:
    st.subheader(page)
    st.warning('此模組尚未正式實作。')

st.divider()
st.caption(f'v{VERSION} | 本系統僅供醫療器材法規初步輔助，不代表 TFDA 正式審查或許可。')
