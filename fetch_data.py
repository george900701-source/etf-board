#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
纳指标普ETF 全景看板 V3 — 真实数据定时抓取 + 持久化公告解析引擎
V3 修复升级清单：
1. 【杜绝14天回弹】公告回溯窗口拉长至365天，并将最新高置信度公告解析结果持久化保存至 notice_state.json，
   由 GitHub Actions 自动提交回仓库；哪怕公告发布已过数月，也不会弹回 direct_rules.json 里的旧数值。
2. 【修复3大解析漏洞 + 低置信度防瞎覆盖】：
   - 分渠道隔离：识别“直销渠道 vs 代销/非直销渠道”，绝不把代销50元错覆盖到直销500元上；
   - 原限额 vs 现限额：剥离“原/此前/由XX元”历史旧值，精准提取“调整为/下调至/降至/维持”等目标新额；
   - “分别为”平行列表：精准按位置映射“A类、C类、I类分别为10元、10元、40元”，数量不匹配立即标待核对；
   - 置信度保护：解析存在歧义或正文拉取失败时，绝不覆盖原值，打标 needs_verify=True 亮黄提示“待核对”并附原文链接。
3. 【ETF费率优先实时接口】调整为 basic.get("fee") 优先于底表兜底，并标注费率来源。
4. 【透明度升级】输出明确的数据快照时间、定时更新频率（非秒级实时）与每条记录的数据来源标记。
"""

import io
import json
import os
import re
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
import requests

try:
    from pypdf import PdfReader
except ImportError:
    PdfReader = None

TZ_CN = timezone(timedelta(hours=8))
NOW_CN = datetime.now(TZ_CN)
TODAY_STR = NOW_CN.strftime("%Y-%m-%d")
SCHEDULE_DESC = "工作日定时快照（非秒级实时）：10:25 / 14:30 / 15:10 / 21:00"
NOTICE_STATE_FILE = "notice_state.json"

SESSION = requests.Session()
SESSION.headers.update({
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
})
TIMEOUT = 12
NOTICE_TEXT_CACHE = {}


def safe_float(val):
    if val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    s = str(val).strip().replace("%", "").replace(",", "").replace("+", "")
    if not s or s in ("-", "--", "null", "None", "NaN"):
        return None
    try:
        return float(s)
    except ValueError:
        return None


def http_get(url, headers=None, params=None, encoding=None, retries=2):
    merged_headers = dict(SESSION.headers)
    if headers:
        merged_headers.update(headers)
    for attempt in range(retries + 1):
        try:
            resp = SESSION.get(url, headers=merged_headers, params=params, timeout=TIMEOUT)
            if resp.status_code == 200:
                if encoding:
                    resp.encoding = encoding
                return resp
        except Exception as exc:
            if attempt == retries:
                print(f"[WARN] GET failed: {url} -> {exc}")
        time.sleep(0.5 * (attempt + 1))
    return None


# =========================================================
# 1. 场内多源行情抓取
# =========================================================
def fetch_jisilu_qdii():
    result = {}
    url = f"https://www.jisilu.cn/data/qdii/qdii_list/E?___jsl=LST___t={int(time.time() * 1000)}"
    headers = {
        "Referer": "https://www.jisilu.cn/data/qdii/",
        "X-Requested-With": "XMLHttpRequest",
        "Accept": "application/json, text/javascript, */*; q=0.01",
    }
    resp = http_get(url, headers=headers)
    if not resp:
        return result
    try:
        payload = resp.json()
        for row in payload.get("rows", []):
            cell = row.get("cell", {})
            code = str(cell.get("fund_id") or row.get("id") or "").strip()
            if not code:
                continue
            price = safe_float(cell.get("price"))
            chg = safe_float(cell.get("increase_rt"))
            iopv = safe_float(cell.get("iopv"))
            est_val = safe_float(cell.get("estimate_value"))
            nav = safe_float(cell.get("fund_nav"))
            nav_dt = str(cell.get("nav_dt") or "").strip()
            unit_total = safe_float(cell.get("unit_total"))
            scale_calc = round(price * unit_total / 10000.0, 2) if (price and unit_total and unit_total > 0) else None
            result[code] = {
                "price": price,
                "change_pct": chg,
                "iopv": iopv,
                "estimate_value": est_val,
                "nav": nav,
                "nav_date": nav_dt,
                "scale_yi": scale_calc,
            }
        print(f"[INFO] Jisilu QDII fetched {len(result)} items.")
    except Exception as exc:
        print(f"[WARN] Jisilu parse error: {exc}")
    return result


def fetch_tencent_quotes(etf_items):
    result = {}
    symbols = [f"{item['market']}{item['code']}" for item in etf_items]
    if not symbols:
        return result
    url = "https://qt.gtimg.cn/q=" + ",".join(symbols)
    resp = http_get(url, encoding="gbk")
    if not resp:
        return result
    for line in resp.text.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        m = re.match(r'v_(?:sh|sz)(\d{6})="(.*)";?', line)
        if not m:
            continue
        code = m.group(1)
        parts = m.group(2).split("~")
        if len(parts) < 35:
            continue
        price = safe_float(parts[3])
        prev_close = safe_float(parts[4])
        chg_pct = safe_float(parts[32])
        if chg_pct is None and price and prev_close and prev_close > 0:
            chg_pct = round((price - prev_close) / prev_close * 100, 2)
        iopv = None
        if len(parts) > 77:
            cand = safe_float(parts[77])
            if cand and price and (0.5 * price <= cand <= 1.8 * price):
                iopv = cand
        result[code] = {
            "price": price,
            "prev_close": prev_close,
            "change_pct": chg_pct,
            "iopv": iopv,
        }
    print(f"[INFO] Tencent quotes fetched {len(result)} items.")
    return result


def fetch_sina_quotes_and_navs(etf_items):
    quotes, navs = {}, {}
    sym_list = []
    for item in etf_items:
        sym_list.append(f"{item['market']}{item['code']}")
        sym_list.append(f"f_{item['code']}")
    if not sym_list:
        return quotes, navs
    url = "https://hq.sinajs.cn/list=" + ",".join(sym_list)
    resp = http_get(url, headers={"Referer": "https://finance.sina.com.cn/"}, encoding="gbk")
    if not resp:
        return quotes, navs
    for line in resp.text.splitlines():
        m_q = re.match(r'var hq_str_(?:sh|sz)(\d{6})="(.*)";', line.strip())
        if m_q:
            code = m_q.group(1)
            parts = m_q.group(2).split(",")
            if len(parts) > 4:
                prev_close = safe_float(parts[2])
                price = safe_float(parts[3])
                if not price or price <= 0:
                    price = prev_close
                chg = round((price - prev_close) / prev_close * 100, 2) if (price and prev_close and prev_close > 0) else None
                quotes[code] = {"price": price, "change_pct": chg}
            continue
        m_f = re.match(r'var hq_str_f_(\d{6})="(.*)";', line.strip())
        if m_f:
            code = m_f.group(1)
            parts = m_f.group(2).split(",")
            if len(parts) >= 5:
                nav = safe_float(parts[1])
                nav_dt = parts[4].strip()
                if nav:
                    navs[code] = {"nav": nav, "nav_date": nav_dt}
    print(f"[INFO] Sina quotes={len(quotes)}, navs={len(navs)}.")
    return quotes, navs


def fetch_eastmoney_etf_push2(etf_items):
    result = {}
    secids = [f"{'1' if item['market'] == 'sh' else '0'}.{item['code']}" for item in etf_items]
    if not secids:
        return result
    url = "https://push2.eastmoney.com/api/qt/ulist.np/get"
    params = {
        "fltt": "2",
        "invt": "2",
        "fields": "f12,f14,f2,f3,f18,f20,f441",
        "secids": ",".join(secids),
    }
    resp = http_get(url, params=params, headers={"Referer": "https://quote.eastmoney.com/"})
    if not resp:
        return result
    try:
        data = resp.json().get("data") or {}
        for row in data.get("diff") or []:
            code = str(row.get("f12") or "").strip()
            if not code:
                continue
            price = safe_float(row.get("f2"))
            if not price or price <= 0:
                price = safe_float(row.get("f18"))
            chg = safe_float(row.get("f3"))
            mktcap = safe_float(row.get("f20"))
            scale_yi = round(mktcap / 1e8, 2) if (mktcap and mktcap > 1e6) else None
            iopv = safe_float(row.get("f441"))
            if iopv and price and not (0.5 * price <= iopv <= 1.8 * price):
                iopv = None
            result[code] = {"price": price, "change_pct": chg, "scale_yi": scale_yi, "iopv": iopv}
        print(f"[INFO] Eastmoney Push2 fetched {len(result)} items.")
    except Exception as exc:
        print(f"[WARN] Eastmoney Push2 parse error: {exc}")
    return result


# =========================================================
# 2. 场外基础数据与代销限额抓取
# =========================================================
def parse_limit_amount(raw_str, sgzt=""):
    sgzt = str(sgzt or "").strip()
    if any(k in sgzt for k in ("暂停", "封闭", "不可", "终止")):
        return 0
    s = str(raw_str or "").strip()
    if not s or s in ("-", "--", "null", "None"):
        if "开放" in sgzt and "限" not in sgzt:
            return -1
        return None
    if "无限" in s or "不限" in s or "取消" in s:
        return -1
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*(亿|万|元)?", s.replace(",", ""))
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2) or "元"
    if unit == "亿":
        num *= 1e8
    elif unit == "万":
        num *= 1e4
    if num >= 1e8:
        return -1
    if num <= 0:
        return 0 if "暂停" in sgzt else -1
    return int(round(num)) if abs(num - round(num)) < 0.01 else round(num, 2)


def fetch_tiantian_basic(code):
    url = "https://fundmobapi.eastmoney.com/FundMNewApi/FundMNBasicInformation"
    params = {
        "FCODE": code,
        "deviceid": "123456",
        "plat": "Android",
        "product": "EFund",
        "version": "6.5.5",
    }
    resp = http_get(url, params=params, headers={"Referer": "https://fund.eastmoney.com/"})
    if not resp:
        return {}
    try:
        d = (resp.json().get("Datas") or {})
        if not isinstance(d, dict) or not d:
            return {}
        sgzt = str(d.get("SGZT") or "").strip()
        agency_limit = parse_limit_amount(d.get("MAXSG"), sgzt)
        nav = safe_float(d.get("DWJZ"))
        nav_date = str(d.get("FSRQ") or "").strip()
        endnav = safe_float(d.get("ENDNAV"))
        scale_yi = (round(endnav / 1e8, 2) if endnav > 1e5 else round(endnav, 2)) if endnav else None

        mgr = safe_float(d.get("MGREXP"))
        trust = safe_float(d.get("TRUSTEXP"))
        sales = safe_float(d.get("SALESEXP"))
        fee_parts = [x for x in (mgr, trust, sales) if x is not None]
        total_fee = f"{sum(fee_parts):.2f}%" if fee_parts else None
        return {
            "sgzt": sgzt,
            "agency_limit": agency_limit,
            "nav": nav,
            "nav_date": nav_date,
            "scale_yi": scale_yi,
            "fee": total_fee,
            "sales_fee": f"{sales:.2f}%" if (sales is not None and sales > 0) else "0%",
        }
    except Exception as exc:
        print(f"[WARN] Tiantian basic parse error ({code}): {exc}")
        return {}


def fetch_f10_jjfl_fallback(code):
    url = f"https://fundf10.eastmoney.com/jjfl_{code}.html"
    resp = http_get(url, headers={"Referer": f"https://fund.eastmoney.com/{code}.html"}, encoding="utf-8")
    if not resp:
        return {}
    html = resp.text
    sgzt, raw_limit = "", ""
    m_status = re.search(r"申购状态\s*</t[hd]>\s*<td[^>]*>(.*?)</td>", html, re.S)
    if m_status:
        sgzt = re.sub(r"<[^>]+>", "", m_status.group(1)).strip()
    m_limit = re.search(r"日累计申购限额\s*</t[hd]>\s*<td[^>]*>(.*?)</td>", html, re.S)
    if m_limit:
        raw_limit = re.sub(r"<[^>]+>", "", m_limit.group(1)).strip()
    if not sgzt and not raw_limit:
        return {}
    return {"sgzt": sgzt, "agency_limit": parse_limit_amount(raw_limit, sgzt)}


def fetch_ytd_period_api(code):
    url = "https://fundmobapi.eastmoney.com/FundMNewApi/FundMNPeriodIncrease"
    params = {"FCODE": code, "deviceid": "123456", "plat": "Android", "product": "EFund", "version": "6.5.5"}
    resp = http_get(url, params=params, headers={"Referer": "https://fund.eastmoney.com/"})
    if not resp:
        return None
    try:
        for item in (resp.json().get("Datas") or []):
            if str(item.get("title") or "").upper() == "JN":
                return safe_float(item.get("syl"))
    except Exception:
        pass
    return None


def fetch_pingzhongdata(code):
    url = f"https://fund.eastmoney.com/pingzhongdata/{code}.js"
    resp = http_get(url, headers={"Referer": f"https://fund.eastmoney.com/{code}.html"}, encoding="utf-8")
    if not resp:
        return {}
    out = {}
    m_nw = re.search(r"var\s+Data_netWorthTrend\s*=\s*(\[.*?\]);", resp.text, re.S)
    if m_nw:
        try:
            arr = json.loads(m_nw.group(1))
            if arr:
                latest = arr[-1]
                latest_nav = safe_float(latest.get("y"))
                ts_ms = latest.get("x")
                out["nav"] = latest_nav
                out["nav_date"] = datetime.fromtimestamp(ts_ms / 1000.0, TZ_CN).strftime("%Y-%m-%d") if ts_ms else ""
                cur_year = NOW_CN.year
                prev_year_end_val = None
                for pt in arr:
                    if pt.get("x") and datetime.fromtimestamp(pt["x"] / 1000.0, TZ_CN).year < cur_year:
                        prev_year_end_val = safe_float(pt.get("y"))
                if prev_year_end_val and latest_nav and prev_year_end_val > 0:
                    out["ytd_calc"] = round((latest_nav - prev_year_end_val) / prev_year_end_val * 100, 2)
        except Exception:
            pass
    return out


# =========================================================
# 3. 【V3核心】高置信度公告解析器 + 持久化防回弹状态管理
# =========================================================
NOTICE_KEYWORDS = ("限购", "大额申购", "暂停申购", "恢复申购", "申购限额", "调整申购", "限制申购")
DIRECT_CH_RE = re.compile(r"(?:直销渠道|直销机构|直销柜台|直销电子|直销中心|本公司直销|官方直销|直销)")
AGENCY_CH_RE = re.compile(r"(?:代销渠道|代销机构|非直销销售机构|非直销机构|非直销|其他销售机构|外部销售机构|代销)")


def load_notice_state(filepath=NOTICE_STATE_FILE):
    if os.path.exists(filepath):
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and isinstance(data.get("funds"), dict):
                return data
        except Exception as exc:
            print(f"[WARN] Failed to load {filepath}: {exc}")
    return {"_说明": "持久化公告状态缓存", "updated_at": "", "funds": {}}


def save_notice_state(state_obj, filepath=NOTICE_STATE_FILE):
    state_obj["updated_at"] = NOW_CN.strftime("%Y-%m-%d %H:%M")
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(state_obj, f, ensure_ascii=False, indent=2)


def fetch_notice_text(art_code):
    """先读东方财富公告纯文本接口，失败则自动下载PDF并用pypdf解析文字"""
    if not art_code:
        return ""
    if art_code in NOTICE_TEXT_CACHE:
        return NOTICE_TEXT_CACHE[art_code]

    text = ""
    api_url = "https://np-cnotice-stock.eastmoney.com/api/content/ann"
    resp = http_get(
        api_url,
        params={"art_code": art_code, "client_source": "web", "page_index": "1"},
        headers={"Referer": f"https://fundf10.eastmoney.com/ggxq_{art_code}.html"},
    )
    if resp:
        try:
            d = resp.json().get("data") or {}
            content = d.get("notice_content") or ""
            if isinstance(content, list):
                content = "\n".join(str(x) for x in content)
            text = re.sub(r"\s+", " ", str(content)).strip()
        except Exception:
            pass

    if len(text) < 40 and PdfReader is not None:
        pdf_url = f"https://pdf.dfcfw.com/pdf/H2_{art_code}_1.pdf"
        pdf_resp = http_get(pdf_url, headers={"Referer": "https://fundf10.eastmoney.com/"})
        if pdf_resp and pdf_resp.content[:4] == b"%PDF":
            try:
                reader = PdfReader(io.BytesIO(pdf_resp.content))
                pages_txt = [page.extract_text() or "" for page in reader.pages[:3]]
                text = re.sub(r"\s+", " ", " ".join(pages_txt)).strip()
            except Exception as exc:
                print(f"[WARN] PDF parse failed ({art_code}): {exc}")

    NOTICE_TEXT_CACHE[art_code] = text
    return text


def _to_rmb_number(num_str, unit):
    num = float(str(num_str).replace(",", ""))
    if unit in ("万", "万元"):
        num *= 10000
    elif unit in ("亿", "亿元"):
        num *= 1e8
    if num <= 0:
        return None
    if num >= 1e8:
        return -1
    return int(round(num)) if abs(num - round(num)) < 0.01 else round(num, 2)


def _strip_usd_and_old_amounts(snippet):
    """剥离美元金额和“原/此前/由XX元”等历史旧限额，防止误抓旧数"""
    if not snippet:
        return ""
    s = snippet
    # 1. 排除美元金额
    s = re.sub(r"(?:美元|USD)\s*[0-9,.]+\s*(?:万元|万|元|美元)?", "", s)
    s = re.sub(r"[0-9,.]+\s*美元", "", s)
    # 2. 排除“由200元调整为40元”/“从200元降至40元”中的旧数字
    s = re.sub(
        r"(?:由|从)\s*(?:原|此前)?(?:人民币)?\s*[0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?\s*(?:万元|万|元)(?=\s*(?:调整|下调|上调|变更|降|调|改|恢复|限制))",
        "",
        s,
    )
    # 3. 排除独立旧值子句，例如“原单日限额不超过200元，”或“此前限额为200元，”
    s = re.sub(
        r"(?:原|此前|原来|原有|先前)[^，,。；;]{0,20}?[0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?\s*(?:万元|万|元)",
        "",
        s,
    )
    return s


def _extract_new_amount_checked(snippet):
    """
    安全提取单段文本里的新人民币限额：
    返回 (amount_or_None, is_ambiguous_bool)
    """
    clean = _strip_usd_and_old_amounts(snippet)
    if not clean:
        return None, False

    # 优先匹配带有明确“变更/设定/维持”目标动词的金额
    target_matches = re.findall(
        r"(?:调整为|下调至|上调至|变更为|限制为|限制在|降至|调至|设为|改为|恢复为|调为|现为|调整至|维持在|维持|仍为|不超过|限额为|上限为|限制金额为|金额为)\s*(?:不超过)?(?:人民币)?\s*([0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?)\s*(万元|万|元)",
        clean,
    )
    if target_matches:
        vals = []
        for n_s, u in target_matches:
            v = _to_rmb_number(n_s, u)
            if v is not None and v not in vals:
                vals.append(v)
        if len(vals) == 1:
            return vals[0], False
        if len(vals) > 1:
            # 同一小段里出现多个不同目标金额，判为有歧义，不瞎猜
            return None, True

    # 次优：句段内仅含唯一一个人民币金额
    all_matches = re.findall(r"([0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?)\s*(万元|万|元)", clean)
    if all_matches:
        vals = []
        for n_s, u in all_matches:
            v = _to_rmb_number(n_s, u)
            if v is not None and v not in vals:
                vals.append(v)
        if len(vals) == 1:
            return vals[0], False
        if len(vals) > 1:
            return None, True

    return None, False


def _extract_parallel_respectively(sentence, cls_letter):
    """
    处理“A类、C类、I类份额单日限额分别为10元、10元、40元”平行一一对应句式。
    返回 (matched_bool, amount_or_None, is_ambiguous_bool)
    """
    if not cls_letter or "分别" not in sentence:
        return False, None, False

    m = re.search(
        r"([A-Z](?:类)?(?:[、,，/及和与]+[A-Z](?:类)?)+)(?:基金)?份额[^。；;]{0,30}?分别[^。；;]{0,20}?((?:人民币)?[0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?(?:万元|万|元)(?:[、,，/及和与]+(?:人民币)?[0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?(?:万元|万|元))+)",
        sentence,
    )
    if not m:
        return False, None, False

    classes = re.findall(r"([A-Z])", m.group(1))
    amt_pairs = re.findall(r"([0-9]+(?:,[0-9]{3})*(?:\.[0-9]+)?)\s*(万元|万|元)", m.group(2))

    if cls_letter not in classes:
        return False, None, False

    if len(classes) != len(amt_pairs):
        # 份额个数与金额个数对不上 -> 明确标记歧义待核对，绝不乱取第1个
        return True, None, True

    idx = classes.index(cls_letter)
    val = _to_rmb_number(amt_pairs[idx][0], amt_pairs[idx][1])
    return True, val, (val is None)


def _select_direct_channel_segment(sent, share_class):
    """
    处理分渠道公告（直销 vs 代销）：
    返回 (segment_for_direct, channel_scope)
    channel_scope:
      - "direct_specific": 明确提取出了直销渠道子句
      - "agency_only": 公告只改代销渠道，未涉及直销变更（不要拿代销额覆盖直销！）
      - "all_channels": 全渠道统一限额或未区分渠道
    """
    has_direct = bool(DIRECT_CH_RE.search(sent))
    has_agency = bool(AGENCY_CH_RE.search(sent))

    if not has_direct and not has_agency:
        return sent, "all_channels"

    # 若仅提到代销/非直销，完全没提直销（且不是I/F这种直销专享份额）
    if has_agency and not has_direct:
        return "", "agency_only"

    # 若同时提到了直销和代销：按逗号切分子句，专门抽直销子句
    if has_direct and has_agency:
        clauses = re.split(r"[，,]", sent)
        direct_clauses = []
        for idx, cl in enumerate(clauses):
            if DIRECT_CH_RE.search(cl) and not AGENCY_CH_RE.search(cl):
                seg = cl
                # 如果金额写在紧邻下一子句且不含代销词，一并带上
                if not re.search(r"[0-9]+(?:万元|万|元)", cl) and idx + 1 < len(clauses):
                    nxt = clauses[idx + 1]
                    if not AGENCY_CH_RE.search(nxt):
                        seg += "，" + nxt
                direct_clauses.append(seg)
        if direct_clauses:
            return "，".join(direct_clauses), "direct_specific"
        # 同一逗号短句里同时混写了直销和代销（例如“直销及代销渠道统一调整为50元”）
        if re.search(r"(?:直销(?:及|和|与|、)代销|代销(?:及|和|与|、)直销|各销售机构|全渠道)", sent):
            return sent, "all_channels"
        return "", "ambiguous_channel"

    return sent, "direct_specific"


def parse_notice_limit_and_conflict(title, text, share_class, code):
    """
    V3 高置信度限购公告解析器：
    返回 {
      "parsed_limit": int|None (0=暂停, -1=不限额, >0=人民币元),
      "effective_date": "YYYY-MM-DD"|None,
      "conflict_hint": str|None,
      "channel_scope": "all_channels"|"direct_specific"|"agency_only"|"ambiguous_channel",
      "confidence": "high"|"low",
      "needs_verify": bool,
      "verify_reason": str,
      "summary": str
    }
    """
    has_body = bool(text and len(text.strip()) >= 15)
    full_text = f"{title}。{text or ''}"
    norm = re.sub(r"\s+", "", full_text)

    # 1. 生效日期
    effective_date = None
    m_date = re.search(r"(?:自)?(\d{4})年(\d{1,2})月(\d{1,2})日(?:起|开始)", norm)
    if m_date:
        y, mo, da = int(m_date.group(1)), int(m_date.group(2)), int(m_date.group(3))
        effective_date = f"{y:04d}-{mo:02d}-{da:02d}"

    # 2. 冲突规则（各份额独立 vs 合并）
    conflict_hint = None
    if re.search(r"(?:各类|各|不同|每类)(?:基金)?份额[^。；;]{0,18}(?:单独计算|分别计算|独立计算|分别限购|单独限购)", norm):
        conflict_hint = "公告实锤：各类份额单独计算，互不冲突"
    elif re.search(r"(?:各类|各|不同)(?:基金)?份额[^。；;]{0,18}(?:合并计算|合并限购|合计计算)", norm):
        conflict_hint = "公告实锤：各类份额合并计算限额"

    cls_letter = (share_class or "").replace("类", "").strip().upper()
    parsed_limit = None
    channel_scope = "all_channels"
    ambiguous = False
    verify_reason = ""

    # 3a) 标题明确取消限购/恢复正常申购（且不含分渠道只改代销）
    if re.search(r"取消[^。；;]{0,12}(?:大额)?申购(?:限额|限制)|恢复正常申购", title):
        if has_body and AGENCY_CH_RE.search(norm) and not DIRECT_CH_RE.search(norm):
            channel_scope = "agency_only"
            verify_reason = "公告仅涉及代销渠道恢复，请核对直销"
        else:
            parsed_limit = -1
    # 3b) 标题明确彻底暂停申购（非“暂停大额申购”）
    elif "暂停申购" in title and "大额" not in title and "限额" not in title and "限制" not in title:
        if has_body and AGENCY_CH_RE.search(norm) and not DIRECT_CH_RE.search(norm):
            channel_scope = "agency_only"
            verify_reason = "公告仅暂停代销渠道，直销状态待核对"
        else:
            parsed_limit = 0
    else:
        if not has_body:
            ambiguous = True
            verify_reason = "公告正文/PDF未拉取成功，请点击原文核对"
        else:
            sentences = re.split(r"[。；;\n]", norm)
            class_specific_sents = []
            general_sents = []

            for sent in sentences:
                if not any(k in sent for k in ("限额", "申购", "暂停", "限制", "调整为", "下调", "上调", "不超过", "维持")):
                    continue
                hit_code = bool(code and code in sent)
                hit_letter = bool(
                    cls_letter
                    and re.search(rf"(?<![A-Z]){cls_letter}(?:类|份额|、|/|及|和)", sent)
                )
                if hit_code or hit_letter:
                    class_specific_sents.append(sent)
                elif not re.search(r"[ACIFDT]类", sent):
                    general_sents.append(sent)

            # 优先扫描精准命中本份额的句子
            for sent in class_specific_sents:
                # 先走渠道过滤（解决：代销50元 vs 直销500元）
                ch_seg, ch_scope = _select_direct_channel_segment(sent, share_class)
                if ch_scope == "agency_only":
                    channel_scope = "agency_only"
                    verify_reason = "公告仅调整代销渠道，未提及直销变更"
                    continue
                if ch_scope == "ambiguous_channel":
                    channel_scope = "ambiguous_channel"
                    ambiguous = True
                    verify_reason = "直销与代销条款混排，请点击原文核对"
                    break
                channel_scope = ch_scope

                # 1) 先检查“分别为”平行列表（解决：A/C/I 分别为 10元、10元、40元）
                matched_resp, resp_amt, resp_amb = _extract_parallel_respectively(ch_seg, cls_letter)
                if matched_resp:
                    if resp_amb:
                        ambiguous = True
                        verify_reason = "多份额“分别为”列表项数不匹配，待人工核对"
                        break
                    parsed_limit = resp_amt
                    break

                # 2) 按逗号子句切分，精确定位本份额所属子句（处理“A/C类2元，I类40元”和“原限额200元，现调整为40元”）
                sub_clauses = re.split(r"[，,]", ch_seg)
                target_clauses = []
                for idx, cl in enumerate(sub_clauses):
                    if (code and code in cl) or (cls_letter and re.search(rf"(?<![A-Z]){cls_letter}(?:类|份额|、|/|及|和)", cl)):
                        # 向后吸收最多2个不含其他份额字母的延续子句（例如“I类份额原限额200元，现调整为40元”）
                        merged = [cl]
                        for nxt_i in (idx + 1, idx + 2):
                            if nxt_i >= len(sub_clauses):
                                break
                            nxt = sub_clauses[nxt_i]
                            if re.search(r"(?<![A-Z])[ACIFDT]类", nxt):
                                break
                            merged.append(nxt)
                            if re.search(r"(?:调整为|下调至|上调至|变更为|限制为|降至|调至|设为|改为|维持|不超过).*[0-9]+(?:万元|万|元)", nxt):
                                break
                        target_clauses.append("，".join(merged))
                        break

                target_seg = target_clauses[0] if target_clauses else ch_seg

                if "暂停申购" in target_seg and "大额" not in target_seg and not re.search(r"[0-9]+(?:万元|万|元)", target_seg):
                    parsed_limit = 0
                    break

                amt, is_amb = _extract_new_amount_checked(target_seg)
                if is_amb:
                    ambiguous = True
                    verify_reason = "同句存在多个候选金额，为防误判已标待核对"
                    break
                if amt is not None:
                    parsed_limit = amt
                    break

            # 若未命中分份额句，再扫描全基金统一句
            if parsed_limit is None and not ambiguous and channel_scope != "agency_only":
                for sent in general_sents:
                    ch_seg, ch_scope = _select_direct_channel_segment(sent, share_class)
                    if ch_scope == "agency_only":
                        channel_scope = "agency_only"
                        verify_reason = "公告仅调整代销渠道，未提及直销变更"
                        continue
                    if ch_scope == "ambiguous_channel":
                        channel_scope = "ambiguous_channel"
                        ambiguous = True
                        verify_reason = "直销与代销条款混排，请点击原文核对"
                        break
                    channel_scope = ch_scope

                    if "取消" in ch_seg and "限制" in ch_seg:
                        parsed_limit = -1
                        break
                    amt, is_amb = _extract_new_amount_checked(ch_seg)
                    if is_amb:
                        ambiguous = True
                        verify_reason = "公告存在多个候选金额，为防误判已标待核对"
                        break
                    if amt is not None:
                        parsed_limit = amt
                        break

    # 置信度判定
    if parsed_limit is not None and not ambiguous and channel_scope in ("all_channels", "direct_specific"):
        confidence = "high"
        needs_verify = False
    else:
        confidence = "low"
        # 如果是仅改代销渠道，不算错判，但给轻提醒；其他情况一律标 needs_verify=True
        needs_verify = True
        if not verify_reason:
            verify_reason = "未在公告中识别到本份额明确直销限额，请点击原文核对"

    # 生成人类可读摘要
    parts = []
    if effective_date:
        parts.append(f"{effective_date[5:]}起")
    if channel_scope == "agency_only":
        parts.append("仅涉及代销渠道(直销未变)")
    elif confidence == "high":
        if parsed_limit == 0:
            parts.append("暂停申购")
        elif parsed_limit == -1:
            parts.append("取消限购(不限额)")
        elif parsed_limit is not None:
            ch_lbl = "直销" if channel_scope == "direct_specific" else ""
            parts.append(f"{ch_lbl}限额{parsed_limit}元/日")
    else:
        parts.append("⚠️ 待核对")
    if conflict_hint:
        parts.append(conflict_hint.replace("公告实锤：", ""))

    return {
        "parsed_limit": parsed_limit if confidence == "high" else None,
        "effective_date": effective_date,
        "conflict_hint": conflict_hint,
        "channel_scope": channel_scope,
        "confidence": confidence,
        "needs_verify": needs_verify,
        "verify_reason": verify_reason,
        "summary": " · ".join(parts) if parts else "",
    }


def fetch_recent_notices(code, share_class="", lookback_days=365, recent_days=14):
    """回溯窗口拉长至 365 天（pageSize=20），确保超过 14 天后依然能查到最新有效限购公告"""
    url = "https://api.fund.eastmoney.com/f10/jjgg"
    params = {"fundcode": code, "pageIndex": "1", "pageSize": "20", "type": "0"}
    resp = http_get(url, params=params, headers={"Referer": f"https://fundf10.eastmoney.com/jjgg_{code}.html"})
    if not resp:
        return []
    notices = []
    lookback_cutoff = (NOW_CN - timedelta(days=lookback_days)).strftime("%Y-%m-%d")
    recent_cutoff = (NOW_CN - timedelta(days=recent_days)).strftime("%Y-%m-%d")
    try:
        items = resp.json().get("Data") or []
        for it in items:
            title = str(it.get("TITLE") or "").strip()
            pub_date = str(it.get("PUBLISHDATE") or "")[:10]
            art_code = str(it.get("ID") or it.get("ART_CODE") or "").strip()
            if not title:
                continue
            if any(kw in title for kw in NOTICE_KEYWORDS):
                in_lookback = bool(pub_date and pub_date >= lookback_cutoff)
                is_recent = bool(pub_date and pub_date >= recent_cutoff)
                parsed = None
                # 对365天内最新1篇限购公告做正文/PDF深度解析
                if in_lookback and len(notices) == 0 and art_code:
                    notice_text = fetch_notice_text(art_code)
                    parsed = parse_notice_limit_and_conflict(title, notice_text, share_class, code)
                notices.append({
                    "title": title,
                    "date": pub_date,
                    "art_code": art_code,
                    "url": f"https://fundf10.eastmoney.com/ggxq_{art_code}.html" if art_code else f"https://fundf10.eastmoney.com/jjgg_{code}.html",
                    "is_recent": is_recent,
                    "in_lookback": in_lookback,
                    "parsed": parsed,
                })
        return notices[:4]
    except Exception as exc:
        print(f"[WARN] Notice fetch error ({code}): {exc}")
        return []


def resolve_direct_limit_with_persistence(item, latest_notice, persisted_entry, today_str=TODAY_STR):
    """
    核心持久化决策函数（可独立单元测试）：
    1. 若抓到最新公告且 confidence == "high"，且比持久化记录更新 -> 更新持久化记录；
    2. 对比持久化记录日期 vs 用户手动配置的 manual_updated_at：
       - 若公告生效日/发布日 >= manual_updated_at：
         - 未来生效（eff > today）-> 保留现行值 + 给出红色预告条；
         - 已生效（eff <= today）-> 自动采用持久化公告值（哪怕已过去超过14天也绝不回弹！）；
    3. 若最新近14天公告解析失败或有歧义（needs_verify == True 且非 agency_only）：
       - 绝不瞎覆盖原值！标记 direct_needs_verify=True 亮黄提示“待核对”，并附原文链接。
    """
    code = item["code"]
    direct_limit = item.get("direct_limit")
    direct_note = item.get("direct_note", "规则底表")
    direct_source_type = "rule"  # "notice_synced" | "verify_needed" | "rule"
    upcoming_hint = ""
    verify_warning = ""
    parsed_conflict_hint = ""
    updated_persisted = dict(persisted_entry) if persisted_entry else None

    manual_dt = str(item.get("manual_updated_at") or "1970-01-01")

    # Step 1: 如果本次抓到的最新公告高置信度命中，刷新持久化记录
    if latest_notice and latest_notice.get("parsed"):
        p = latest_notice["parsed"]
        pub_dt = latest_notice.get("date") or ""
        eff_dt = p.get("effective_date") or pub_dt
        if p.get("conflict_hint"):
            parsed_conflict_hint = p["conflict_hint"]

        if p.get("confidence") == "high" and p.get("parsed_limit") is not None:
            old_pub = (updated_persisted or {}).get("pub_date", "")
            if not updated_persisted or pub_dt >= old_pub:
                updated_persisted = {
                    "code": code,
                    "art_code": latest_notice.get("art_code", ""),
                    "title": latest_notice.get("title", ""),
                    "url": latest_notice.get("url", ""),
                    "pub_date": pub_dt,
                    "effective_date": eff_dt,
                    "parsed_limit": p["parsed_limit"],
                    "channel_scope": p.get("channel_scope", "all_channels"),
                    "conflict_hint": p.get("conflict_hint") or "",
                    "summary": p.get("summary") or "",
                }
        elif latest_notice.get("is_recent") and p.get("needs_verify"):
            # 近14天有新公告，但解析有歧义/仅代销
            if p.get("channel_scope") == "agency_only":
                verify_warning = ""
            else:
                direct_source_type = "verify_needed"
                verify_warning = f"⚠️ 待核对({pub_dt[5:]})：{p.get('verify_reason') or '请点卡片查看公告原文'}"

    # Step 2: 应用持久化记录（无论是否超过14天，只要公告不早于手动维护日期，绝不回弹！）
    if updated_persisted:
        p_pub = updated_persisted.get("pub_date") or ""
        p_eff = updated_persisted.get("effective_date") or p_pub
        p_lim = updated_persisted.get("parsed_limit")
        if updated_persisted.get("conflict_hint") and not parsed_conflict_hint:
            parsed_conflict_hint = updated_persisted["conflict_hint"]

        if p_lim is not None and p_pub >= manual_dt:
            lim_txt = "暂停申购" if p_lim == 0 else ("不限额" if p_lim == -1 else f"{p_lim}元")
            if p_eff and p_eff > today_str:
                upcoming_hint = f"⏰ 预告：{p_eff[5:]}起调为{lim_txt}"
            else:
                # 无论是否有新公告待核对，原参考底值都保留上次已生效的持久化值，绝不回弹到旧底表
                direct_limit = p_lim
                if direct_source_type != "verify_needed":
                    direct_source_type = "notice_synced"
                    direct_note = f"🤖 公告同步({p_eff[5:] if len(p_eff) >= 10 else p_eff})"

    if direct_source_type == "verify_needed":
        direct_note = "⚠️ 新公告待核对"

    return {
        "direct_limit": direct_limit,
        "direct_note": direct_note,
        "direct_source_type": direct_source_type,
        "direct_auto_synced": direct_source_type == "notice_synced",
        "direct_needs_verify": direct_source_type == "verify_needed",
        "upcoming_hint": upcoming_hint,
        "verify_warning": verify_warning,
        "parsed_conflict_hint": parsed_conflict_hint,
        "persisted_record": updated_persisted,
    }


# =========================================================
# 4. 主流程组装
# =========================================================
def build_dashboard_data():
    with open("direct_rules.json", "r", encoding="utf-8") as f:
        rules = json.load(f)

    notice_state = load_notice_state()
    persisted_funds = notice_state.setdefault("funds", {})

    alert_threshold = float(rules.get("premium_alert_threshold", 1.5))
    lookback_days = int(rules.get("notice_lookback_days", 365))
    recent_days = int(rules.get("recent_highlight_days", 14))
    snap_short = NOW_CN.strftime("%m-%d %H:%M")

    all_etfs = rules["on_exchange"]["sp500"] + rules["on_exchange"]["nasdaq100"]
    jisilu_map = fetch_jisilu_qdii()
    tencent_map = fetch_tencent_quotes(all_etfs)
    sina_q_map, sina_nav_map = fetch_sina_quotes_and_navs(all_etfs)
    em_push_map = fetch_eastmoney_etf_push2(all_etfs)

    on_exchange_out = {}
    etf_ok = 0
    etf_total = len(all_etfs)
    low_premium_alerts = []

    for index_key, items in rules["on_exchange"].items():
        group_list = []
        for item in items:
            code = item["code"]
            jsl = jisilu_map.get(code, {})
            tq = tencent_map.get(code, {})
            sq = sina_q_map.get(code, {})
            snav = sina_nav_map.get(code, {})
            emp = em_push_map.get(code, {})
            basic = fetch_tiantian_basic(code)
            ytd = fetch_ytd_period_api(code)
            pz = {} if (ytd is not None and (basic.get("nav") or snav.get("nav") or jsl.get("nav"))) else fetch_pingzhongdata(code)

            price = tq.get("price") or emp.get("price") or sq.get("price") or jsl.get("price")
            change_pct = (
                tq.get("change_pct") if tq.get("change_pct") is not None
                else emp.get("change_pct") if emp.get("change_pct") is not None
                else sq.get("change_pct") if sq.get("change_pct") is not None
                else jsl.get("change_pct")
            )

            nav = basic.get("nav") or snav.get("nav") or jsl.get("nav") or pz.get("nav")
            nav_date = basic.get("nav_date") or snav.get("nav_date") or jsl.get("nav_date") or pz.get("nav_date") or ""

            ref_nav = None
            premium_basis = "数据待刷新"
            if jsl.get("estimate_value"):
                ref_nav = jsl["estimate_value"]
                premium_basis = "实时估值(集思录)"
            elif jsl.get("iopv"):
                ref_nav = jsl["iopv"]
                premium_basis = "盘中IOPV"
            elif emp.get("iopv"):
                ref_nav = emp["iopv"]
                premium_basis = "盘中IOPV"
            elif tq.get("iopv"):
                ref_nav = tq["iopv"]
                premium_basis = "盘中IOPV"
            elif nav:
                ref_nav = nav
                short_dt = nav_date[5:] if len(nav_date) >= 10 else nav_date
                premium_basis = f"披露净值({short_dt})" if short_dt else "最新披露净值"

            premium_rate = None
            if price and ref_nav and ref_nav > 0:
                premium_rate = round((price - ref_nav) / ref_nav * 100, 2)
                etf_ok += 1

            scale_yi = basic.get("scale_yi") or emp.get("scale_yi") or jsl.get("scale_yi")
            if ytd is None:
                ytd = pz.get("ytd_calc")

            # V3修复：ETF 费率优先取接口实时值，底表仅作兜底
            if basic.get("fee"):
                fee_val = basic["fee"]
                fee_source = "接口实时"
            else:
                fee_val = item.get("fee") or "--"
                fee_source = "配置兜底"

            rec = {
                "code": code,
                "name": item["name"],
                "market": item["market"],
                "fee": fee_val,
                "fee_source": fee_source,
                "scale_yi": scale_yi,
                "price": round(price, 3) if price is not None else None,
                "change_pct": round(change_pct, 2) if change_pct is not None else None,
                "ref_nav": round(ref_nav, 4) if ref_nav is not None else None,
                "nav": round(nav, 4) if nav is not None else None,
                "nav_date": nav_date,
                "premium_rate": premium_rate,
                "premium_basis": premium_basis,
                "ytd": round(ytd, 2) if ytd is not None else None,
                "synced_at": snap_short,
            }
            group_list.append(rec)
            if premium_rate is not None and premium_rate <= alert_threshold:
                low_premium_alerts.append(f"{item['name']}({code}) 溢价率 {premium_rate:+.2f}% [{premium_basis}]")
            time.sleep(0.1)

        group_list.sort(key=lambda x: (x["premium_rate"] is None, x["premium_rate"] if x["premium_rate"] is not None else 9999))
        on_exchange_out[index_key] = group_list

    off_exchange_out = {}
    off_ok = 0
    off_total = sum(len(v) for v in rules["off_exchange"].values())
    recent_notice_alerts = []

    for index_key, items in rules["off_exchange"].items():
        group_list = []
        for item in items:
            code = item["code"]
            share_class = item["share_class"]
            basic = fetch_tiantian_basic(code)
            if basic.get("agency_limit") is None and not basic.get("sgzt"):
                fb = fetch_f10_jjfl_fallback(code)
                basic.update({k: v for k, v in fb.items() if v is not None})

            ytd = fetch_ytd_period_api(code)
            pz = {} if (ytd is not None and basic.get("nav")) else fetch_pingzhongdata(code)
            if ytd is None:
                ytd = pz.get("ytd_calc")
            nav = basic.get("nav") or pz.get("nav")
            nav_date = basic.get("nav_date") or pz.get("nav_date") or ""

            notices = fetch_recent_notices(code, share_class=share_class, lookback_days=lookback_days, recent_days=recent_days)
            latest_notice = notices[0] if notices else None
            recent_notice = next((n for n in notices if n.get("is_recent")), None)

            agency_limit = basic.get("agency_limit")
            sgzt = basic.get("sgzt") or ""
            if agency_limit is not None or sgzt or nav is not None:
                off_ok += 1

            # V3 持久化解析与防回弹决策
            resolved = resolve_direct_limit_with_persistence(
                item=item,
                latest_notice=latest_notice,
                persisted_entry=persisted_funds.get(code),
                today_str=TODAY_STR,
            )
            if resolved["persisted_record"]:
                persisted_funds[code] = resolved["persisted_record"]

            if recent_notice:
                p_sum = (recent_notice.get("parsed") or {}).get("summary") or recent_notice["title"]
                recent_notice_alerts.append(f"{item['name']}({code}) [{recent_notice['date']}]: {p_sum}")

            rec = {
                "code": code,
                "name": item["name"],
                "share_class": share_class,
                "fund_type": item["fund_type"],
                "direct_limit": resolved["direct_limit"],
                "direct_note": resolved["direct_note"],
                "direct_source_type": resolved["direct_source_type"],
                "direct_auto_synced": resolved["direct_auto_synced"],
                "direct_needs_verify": resolved["direct_needs_verify"],
                "upcoming_hint": resolved["upcoming_hint"],
                "verify_warning": resolved["verify_warning"],
                "parsed_conflict_hint": resolved["parsed_conflict_hint"],
                "agency_limit": agency_limit,
                "agency_status": sgzt or ("已暂停" if agency_limit == 0 else "开放申购" if agency_limit == -1 else "限大额" if agency_limit else "未知"),
                "conflict_tag": item.get("conflict_tag", ""),
                "conflict_level": item.get("conflict_level", "warn"),
                "conflict_detail": item.get("conflict_detail", ""),
                "tip": item.get("tip", ""),
                "nav": round(nav, 4) if nav is not None else None,
                "nav_date": nav_date,
                "ytd": round(ytd, 2) if ytd is not None else None,
                "fee": basic.get("fee"),
                "sales_fee": basic.get("sales_fee"),
                "notices": notices,
                "has_recent_notice": bool(recent_notice),
                "synced_at": snap_short,
            }
            group_list.append(rec)
            time.sleep(0.12)

        off_exchange_out[index_key] = group_list

    if etf_ok == 0 and off_ok == 0 and os.path.exists("data.json"):
        print("[ERROR] All live fetches failed; keeping existing data.json.")
        return

    # 持久化写回 notice_state.json
    save_notice_state(notice_state)

    output = {
        "version": "3.0",
        "is_demo": False,
        "updated_at": NOW_CN.strftime("%Y-%m-%d %H:%M"),
        "on_exchange_updated": snap_short,
        "off_exchange_updated": snap_short,
        "schedule_desc": SCHEDULE_DESC,
        "premium_alert_threshold": alert_threshold,
        "health": {
            "etf_ok": etf_ok,
            "etf_total": etf_total,
            "off_ok": off_ok,
            "off_total": off_total,
            "persisted_notices": len(persisted_funds),
        },
        "on_exchange": on_exchange_out,
        "off_exchange": off_exchange_out,
    }

    with open("data.json", "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    print(f"[SUCCESS] V3 data.json & notice_state.json updated! ETF={etf_ok}/{etf_total}, OFF={off_ok}/{off_total}, Persisted={len(persisted_funds)}")

    send_optional_alerts(low_premium_alerts, recent_notice_alerts)


def send_optional_alerts(low_premium_alerts, recent_notice_alerts):
    if not low_premium_alerts and not recent_notice_alerts:
        return
    lines = []
    if low_premium_alerts:
        lines.append("【低溢价机会】\n" + "\n".join(low_premium_alerts[:6]))
    if recent_notice_alerts:
        lines.append("【近14天限购新公告】\n" + "\n".join(recent_notice_alerts[:6]))
    body = "\n\n".join(lines)
    title = f"美股QDII监控提醒 ({NOW_CN.strftime('%m-%d %H:%M')})"

    bark_url = os.environ.get("BARK_URL", "").strip().rstrip("/")
    if bark_url:
        try:
            SESSION.get(f"{bark_url}/{urllib.parse.quote(title)}/{urllib.parse.quote(body)}", timeout=10)
            print("[INFO] Bark notification sent.")
        except Exception as exc:
            print(f"[WARN] Bark send failed: {exc}")

    feishu_webhook = os.environ.get("FEISHU_WEBHOOK", "").strip()
    if feishu_webhook:
        try:
            SESSION.post(feishu_webhook, json={"msg_type": "text", "content": {"text": f"{title}\n\n{body}"}}, timeout=10)
            print("[INFO] Feishu notification sent.")
        except Exception as exc:
            print(f"[WARN] Feishu send failed: {exc}")


if __name__ == "__main__":
    build_dashboard_data()
