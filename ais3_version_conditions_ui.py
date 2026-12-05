# -*- coding: utf-8 -*-
"""AIS3 GitHub 公開版：只讀 CSV 的 Streamlit 環境感知漏洞工作台。

從專案根目錄執行：streamlit run ais3_version_conditions_ui.py
不依賴 SQLite、Ollama、外部 API 或資料解壓縮流程。
"""
from __future__ import annotations

import csv
from pathlib import Path
import re
from html import escape
from typing import Any

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
CVE_FILE = DATA / "cve_scores.csv"
AFFECTED_FILES = tuple(DATA / f"affected_rules_{index:02d}.csv" for index in (1, 2, 3))
PRODUCT_FILE = DATA / "product_catalog.csv"
PROCUREMENT_FILE = DATA / "procurement_candidates.csv"
VERSION_FIELDS = ("part", "version", "start_inc", "start_exc", "end_inc", "end_exc")

PRESETS = {
    "Fortinet FortiOS": ("fortinet", "fortios", "防火牆／網路設備"),
    "Palo Alto PAN-OS": ("paloaltonetworks", "pan-os", "防火牆／網路設備"),
    "Apache HTTP Server": ("apache", "http_server", "網站／CMS"),
    "自行選擇廠商與產品": ("", "", "其他"),
}

st.set_page_config(page_title="AIS3｜環境感知漏洞分流", page_icon="🛡️", layout="wide", initial_sidebar_state="collapsed")
st.markdown("""
<style>
[data-testid="stSidebar"], [data-testid="collapsedControl"], [data-testid="stSidebarCollapsedControl"] {display:none!important}
.block-container {max-width:1260px; padding-top:1.5rem; padding-bottom:3rem}
.ais3-hero {background:linear-gradient(105deg,#142f43,#154558);color:#f8fafc;border-radius:16px;padding:22px 28px;margin-bottom:19px}
.ais3-hero h1 {color:#fff;font-size:1.85rem;margin:0}
.ais3-hero p {color:#d4e8f1;margin:9px 0 0;font-size:1.02rem}
.ais3-range {border:1px solid rgba(115,145,165,.34);border-radius:12px;padding:14px 17px;margin-bottom:11px;background:rgba(115,145,165,.065)}
.ais3-range strong {font-size:1.06rem}
.ais3-range .rule {margin:7px 0;font-size:1.15rem;font-weight:650;line-height:1.55}
.ais3-range .status {display:inline-block;border-radius:20px;background:rgba(120,145,165,.18);padding:5px 12px;font-weight:600}
.ais3-range .hit {background:rgba(239,158,51,.25)}
.ais3-range .miss {background:rgba(56,170,120,.19)}
</style>
""", unsafe_allow_html=True)


def normalize(value: Any) -> str:
    return str(value or "").strip().casefold()


def parse_number_version(version: str) -> tuple[int, ...] | None:
    value = str(version or "").strip().lstrip("vV")
    if not re.fullmatch(r"\d+(?:\.\d+){0,8}", value):
        return None
    return tuple(int(part) for part in value.split("."))


def compare_versions(left: str, right: str) -> int | None:
    a, b = parse_number_version(left), parse_number_version(right)
    if a is None or b is None:
        return None
    length = max(len(a), len(b))
    a, b = a + (0,) * (length-len(a)), b + (0,) * (length-len(b))
    return (a > b) - (a < b)


def rule_applies(version: str, rule: dict) -> bool | None:
    """單列 CPE 版本條件：True / False / None（無法推定）。"""
    exact = str(rule.get("version") or "").strip()
    if exact not in ("", "*", "-"):
        result = compare_versions(version, exact)
        return result == 0 if result is not None else None
    present = [(key, op) for key, op in (
        ("start_inc", ">="), ("start_exc", ">"), ("end_inc", "<="), ("end_exc", "<"))
        if str(rule.get(key) or "").strip()]
    if not present:
        return None
    for key, operator in present:
        cmp = compare_versions(version, str(rule[key]))
        if cmp is None:
            return None
        if ((operator == ">=" and cmp < 0) or (operator == ">" and cmp <= 0)
                or (operator == "<=" and cmp > 0) or (operator == "<" and cmp >= 0)):
            return False
    return True


def applicability(version: str, rules: list[dict]) -> str:
    if not version or normalize(version) in {"unknown", "未知", "?", "*"}:
        return "VERIFY_VERSION"
    outcomes = [rule_applies(version, rule) for rule in rules]
    if True in outcomes:
        return "MATCHES_REPORTED_VERSION_RULE"
    if None in outcomes or not outcomes:
        return "VERIFY_VERSION_RULE"
    return "OUTSIDE_REPORTED_RANGES"


def version_label(status: str) -> str:
    return {
        "VERIFY_VERSION": "版本待確認",
        "VERIFY_VERSION_RULE": "版本條件待查證",
        "MATCHES_REPORTED_VERSION_RULE": "符合資料列出的版本條件",
        "OUTSIDE_REPORTED_RANGES": "不在資料列出的版本範圍",
    }.get(status, "版本待確認")


def format_version_range(rule: dict) -> str:
    """把原始 CPE 起訖邊界轉成中文區間，不更動資料邏輯。"""
    exact = str(rule.get("version") or "").strip()
    if exact not in ("", "*", "-"):
        return f"指定版本：{exact}"
    lower = str(rule.get("start_inc") or rule.get("start_exc") or "").strip()
    upper = str(rule.get("end_inc") or rule.get("end_exc") or "").strip()
    lower_word = "含" if rule.get("start_inc") else "不含"
    upper_word = "含" if rule.get("end_inc") else "不含"
    if lower and upper:
        return f"{lower}（{lower_word}）　→　{upper}（{upper_word}）"
    if lower:
        return f"{lower}（{lower_word}）以上"
    if upper:
        return f"低於 {upper}" if upper_word == "不含" else f"{upper} 以下（含）"
    return "此列沒有明確版本邊界"


def one_rule_status(version: str, rule: dict) -> tuple[str, str]:
    if not version:
        return "尚未輸入版本", ""
    result = rule_applies(version, rule)
    if result is True:
        return "符合這一列條件", "hit"
    if result is False:
        return "不符合這一列條件", "miss"
    return "這一列需要進一步查證", ""


def render_version_conditions(
    conditions: pd.DataFrame,
    *,
    cve_id: str,
    cvss: float | str | None = None,
    version_status: str = "VERIFY_VERSION",
    product_name: str = "",
    current_version: str = "",
    source_url: str = "",
    max_visible: int = 8,
) -> None:
    """保留舊版 render_version_conditions API，可在主頁或其他模組呼叫。"""
    st.markdown("### 查看單一 CVE 的版本條件")
    col1, col2, col3 = st.columns([1.2, 0.7, 1.7])
    col1.metric("漏洞", cve_id)
    col2.metric("CVSS", "—" if cvss is None or str(cvss).strip() == "" else f"{cvss}")
    col3.metric("版本判定", version_label(version_status))
    if source_url:
        st.link_button("查看 CVE 原始公告", source_url)
    if conditions is None or conditions.empty:
        st.info("目前沒有可顯示的版本條件。")
        return
    records = conditions.fillna("").to_dict("records")
    st.markdown(f"#### 版本範圍（{len(records)} 組）")

    def show_card(row: dict, index: int) -> None:
        statement = escape(format_version_range(row))
        status, cls = one_rule_status(current_version, row)
        kind = {"o": "作業系統", "a": "應用程式", "h": "硬體"}.get(row.get("part", ""), "產品")
        st.markdown(
            f'<div class="ais3-range"><strong>{kind} · 區間 {index}</strong>'
            f'<div class="rule">{statement}</div><span class="status {cls}">{escape(status)}</span></div>',
            unsafe_allow_html=True,
        )

    shown = records[:max_visible]
    for start in range(0, len(shown), 2):
        cols = st.columns(2, gap="medium")
        for offset, row in enumerate(shown[start:start+2]):
            with cols[offset]:
                show_card(row, start+offset+1)
    if len(records) > max_visible:
        with st.expander(f"查看其餘 {len(records) - max_visible} 組版本範圍"):
            for index, row in enumerate(records[max_visible:], max_visible+1):
                show_card(row, index)
    with st.expander("查看原始版本資料"):
        renamed = conditions.rename(columns={
            "part": "產品類型", "version": "指定版本", "start_inc": "起始（含）",
            "start_exc": "起始（不含）", "end_inc": "結束（含）", "end_exc": "結束（不含）",
        })
        st.dataframe(renamed, hide_index=True, use_container_width=True)
        st.download_button("下載版本條件 CSV", conditions.to_csv(index=False).encode("utf-8-sig"),
                           file_name=f"{cve_id}_versions.csv", mime="text/csv", key=f"download_{cve_id}")


@st.cache_data(show_spinner=False)
def get_product_catalog() -> pd.DataFrame:
    return pd.read_csv(PRODUCT_FILE, dtype=str, encoding="utf-8-sig", keep_default_na=False)


def get_products_for_vendor(vendor: str) -> list[str]:
    df = get_product_catalog()
    return df.loc[df["vendor"] == normalize(vendor), "product"].tolist()


@st.cache_data(show_spinner=False, max_entries=15)
def get_product_cves(vendor: str, product: str) -> list[dict]:
    """以 CSV 逐列掃描精確 CPE vendor/product，不在記憶體載入 58 萬列。"""
    vendor, product = normalize(vendor), normalize(product)
    rules_by_cve: dict[str, list[dict]] = {}
    for file_path in AFFECTED_FILES:
        with file_path.open("r", encoding="utf-8-sig", newline="") as source:
            for row in csv.DictReader(source):
                if row["vendor"] == vendor and row["product"] == product:
                    cve_id = row["cve_id"]
                    rules_by_cve.setdefault(cve_id, []).append({k: row.get(k, "") for k in VERSION_FIELDS})
    if not rules_by_cve:
        return []
    rows = []
    with CVE_FILE.open("r", encoding="utf-8-sig", newline="") as source:
        for item in csv.DictReader(source):
            if item["cve_id"] not in rules_by_cve:
                continue
            number = item["cvss"].strip()
            try:
                score = float(number) if number else None
            except ValueError:
                score = None
            cve = item["cve_id"]
            rows.append({
                "CVE": cve, "CVSS": score, "CVSS版本": item.get("cvss_version", ""),
                "分數來源": item.get("cvss_source", ""), "公開日期": item.get("published", ""),
                "KEV": item.get("kev", "") == "1", "EPSS": item.get("epss", ""),
                "來源": item.get("nvd_url", "") or f"https://nvd.nist.gov/vuln/detail/{cve}",
                "_rules": rules_by_cve[cve],
            })
    return sorted(rows, key=lambda r: (r["CVSS"] is None, -(r["CVSS"] or 0), not r["KEV"], r["CVE"]))


@st.cache_data(show_spinner=False, max_entries=1)
def get_procurement() -> pd.DataFrame:
    return pd.read_csv(PROCUREMENT_FILE, dtype=str, keep_default_na=False, encoding="utf-8-sig")


def render_environment() -> None:
    left, right = st.columns([1, 2.05], gap="large")
    with left:
        st.markdown("## 管理環境")
        preset = st.selectbox("選擇產品", list(PRESETS))
        vendor, product, default_category = PRESETS[preset]
        if preset == "自行選擇廠商與產品":
            vendor_list = get_product_catalog()["vendor"].drop_duplicates().tolist()
            vendor = st.selectbox("CPE 廠商", vendor_list, index=None, placeholder="搜尋廠商") or ""
            products = get_products_for_vendor(vendor) if vendor else []
            product = st.selectbox("CPE 產品", products, index=None, placeholder="搜尋產品") if products else ""
        else:
            st.markdown(f"**廠商：** `{vendor}`　**產品：** `{product}`")
        categories = ["防火牆／網路設備", "伺服器", "網站／CMS", "資料庫", "其他"]
        st.selectbox("系統類型", categories, index=categories.index(default_category))
        version = st.text_input("實際部署版本", placeholder="版本不確定可留空").strip()
        st.selectbox("部署位置", ["內網", "對外服務", "雲端", "混合"])
        order = st.selectbox("排序方式", ["CVSS 高到低", "CVSS 低到高", "KEV 優先"])
        minimum = st.slider("最低 CVSS", 0.0, 10.0, 0.0, 0.1)
        kev_only = st.checkbox("只看 KEV 漏洞")
        include_outside = st.checkbox("包含不在資料版本範圍的情資")

    with right:
        st.markdown("## 漏洞情資")
        if not vendor or not product:
            st.info("請選擇廠商與產品。")
            return
        source = get_product_cves(vendor, product)
        for item in source:
            item["版本判定"] = applicability(version, item["_rules"])
            item["版本結果"] = version_label(item["版本判定"])
        rows = [item for item in source
                if (item["CVSS"] is None or item["CVSS"] >= minimum)
                and (not kev_only or item["KEV"])
                and (include_outside or item["版本判定"] != "OUTSIDE_REPORTED_RANGES")]
        if order == "CVSS 低到高":
            rows.sort(key=lambda r: (r["CVSS"] is None, r["CVSS"] or 0, r["CVE"]))
        elif order == "KEV 優先":
            rows.sort(key=lambda r: (not r["KEV"], r["CVSS"] is None, -(r["CVSS"] or 0), r["CVE"]))
        a, b, c = st.columns(3)
        a.metric("產品相關 CVE", f"{len(source):,}")
        b.metric("目前顯示", f"{len(rows):,}")
        c.metric("KEV", f"{sum(item['KEV'] for item in rows):,}")
        if not rows:
            st.info("目前沒有符合條件的漏洞資料。")
            return
        df = pd.DataFrame([{
            "CVE": r["CVE"], "CVSS": r["CVSS"], "KEV": r["KEV"],
            "版本條件": r["版本結果"], "公開日期": r["公開日期"],
            "原始公告": r["來源"],
        } for r in rows])
        st.dataframe(df, use_container_width=True, hide_index=True, height=395,
                     column_config={"原始公告": st.column_config.LinkColumn("原始公告")})
        selected = st.selectbox("選擇要查看的 CVE", [r["CVE"] for r in rows],
                                index=next((i for i, r in enumerate(rows) if r["CVE"] == "CVE-2018-13379"), 0))
        entry = next(r for r in rows if r["CVE"] == selected)
        rules = pd.DataFrame(entry["_rules"], columns=VERSION_FIELDS)
        render_version_conditions(
            rules, cve_id=entry["CVE"], cvss=entry["CVSS"],
            version_status=entry["版本判定"], product_name=f"{vendor}:{product}",
            current_version=version, source_url=entry["來源"],
        )
        st.download_button("下載目前篩選結果 CSV", df.to_csv(index=False).encode("utf-8-sig"),
                           "ais3_environment_cves.csv", "text/csv")


def render_procurement() -> None:
    st.markdown("## 採購候選檢視")
    source = get_procurement()
    one, two, three = st.columns([2, 1, 1])
    with one:
        query = st.text_input("搜尋機關、標案或產品")
    with two:
        similarity = st.selectbox("相似度分組", ["全部", "偏向吻合", "偏向不符", "無候選"])
    with three:
        verdict = st.selectbox("證據判定", ["全部", "MATCH", "UNCERTAIN", "MISMATCH", "NO_CANDIDATE"])
    view = source
    if query.strip():
        pattern = re.escape(query.strip())
        cols = [k for k in ("agency_name", "tender_name", "candidate_product") if k in view]
        view = view.loc[view[cols].apply(
            lambda col: col.str.contains(pattern, case=False, regex=True, na=False)).any(axis=1)]
    mapping = {"偏向吻合": "MATCH", "偏向不符": "MISMATCH", "無候選": "NO_CANDIDATE"}
    if similarity != "全部":
        view = view.loc[view["similarity_verdict"] == mapping[similarity]]
    if verdict != "全部":
        view = view.loc[view["original_evidence_verdict"] == verdict]
    st.metric("符合條件的案件", f"{len(view):,}")
    names = {
        "agency_name": "機關", "tender_name": "標案名稱", "candidate_vendor": "候選廠商",
        "candidate_product": "候選產品", "candidate_source": "候選來源",
        "original_evidence_verdict": "證據判定", "similarity_verdict": "相似度分組（非確認）",
        "related_cve_count": "候選相關 CVE", "max_related_cvss": "候選最高 CVSS",
        "procurement_url": "採購公告",
    }
    display = view[list(names)].head(1000).rename(columns=names).copy()
    display["相似度分組（非確認）"] = display["相似度分組（非確認）"].replace({
        "MATCH": "偏向吻合", "MISMATCH": "偏向不符", "NO_CANDIDATE": "無候選",
    })
    st.dataframe(display, hide_index=True, use_container_width=True, height=500,
                 column_config={"採購公告": st.column_config.LinkColumn("採購公告")})
    if not view.empty:
        st.download_button("下載查詢結果 CSV", view.head(10000).to_csv(index=False).encode("utf-8-sig"),
                           "ais3_procurement_candidates.csv", "text/csv")


def main() -> None:
    st.markdown('''<div class="ais3-hero"><h1>🛡️ AIS3｜環境感知漏洞分流</h1>
        <p>選擇你管理的產品與版本，查看值得優先確認的漏洞情資。</p></div>''', unsafe_allow_html=True)
    mandatory = [CVE_FILE, PRODUCT_FILE, *AFFECTED_FILES]
    missing = [str(p.relative_to(ROOT)) for p in mandatory if not p.is_file()]
    if missing:
        st.error("缺少必要的 CSV 資料：" + "、".join(missing))
        return
    tab1, tab2 = st.tabs(["環境漏洞工作台", "採購候選檢視"])
    with tab1:
        render_environment()
    with tab2:
        if PROCUREMENT_FILE.exists():
            render_procurement()
        else:
            st.info("尚未提供採購候選 CSV，可先使用環境漏洞工作台。")


if __name__ == "__main__":
    main()
