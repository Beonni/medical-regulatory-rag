
# 醫療器材法規符合性輔助系統

## 系統規格 v0.1

狀態：初步規格，待小組確認
系統負責人：第 2 人

### 一、系統目標
建立醫療器材法規符合性輔助系統，
提供產品案件建立、法規來源檢索、
初步適用性分析、人工覆核與稽核紀錄。

本系統不代表 TFDA 正式審查結果，
不自動核發許可，也不提供臨床診斷。

### 二、系統主要流程
1. 使用者登入與權限驗證
2. 建立醫療器材產品案件
3. 檢查必要欄位完整性
4. 檢索有效且經核准的法規來源
5. 產生附引用的初步分析
6. 人工覆核及修訂
7. 保存案件與稽核紀錄

### 三、使用者角色
- system_admin：系統管理員
- knowledge_manager：知識庫管理者
- regulatory_reviewer：法規審核者
- analyst：分析使用者
- auditor：稽核唯讀者

角色權限採最小權限原則。
所有敏感操作由伺服器端檢查。
個案資料另依建立者及團隊限制存取。

### 四、系統頁面
- Dashboard
- Product Case
- Regulatory Search
- Preliminary Analysis
- Human Review
- Knowledge Base
- User Management
- Audit Log

### 五、法規資料格式
source_id、jurisdiction、issuer、
title、document_no、version、
published_at、effective_at、
retrieved_at、section_ref、text、
source_url、status、supersedes。

未經確認的來源不得視為有效法規依據。

### 六、產品案件欄位
product_name、intended_use、
target_users、use_environment、
input_data、ai_function、
output_description、
affects_clinical_decision、
deployment_mode、target_market、
created_by、team_id。

### 七、分析結果
狀態：
- 可能適用
- 資訊不足
- 初步未見適用

結果包含：
理由、引用來源、條文位置、版本、
官方網址、缺漏資訊、
建議文件清單及待專家確認事項。

### 八、資料與安全
使用 Supabase 保存案件、來源和稽核紀錄。
登入與角色權限於伺服器端驗證。
金鑰不得寫入 GitHub。
使用示範資料，不處理真實病患資訊。

### 九、部署邊界
目前採 Streamlit Cloud + Supabase
進行雲端原型展示。
此架構尚未符合完整本地主權部署要求。

法規 RAG 模型服務需獨立設計，
後續可部署至團隊控制之環境。

### 十、版本與驗收
本規格供第 1 人準備法規資料、
第 3 人規劃測試、
第 4 人製作報告與展示使用。

正式定版前須確認角色權限矩陣、
來源版本規則、RAG 部署方式及驗收標準。
