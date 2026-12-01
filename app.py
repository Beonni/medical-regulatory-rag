import hashlib
import hmac
import re
import time
from datetime import date
from urllib.parse import urlparse

import requests
import streamlit as st

VERSION = '0.5.0'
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
               'preliminary_analyses','analysis_citations'}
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
