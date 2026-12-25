#!/usr/bin/env python3
import html as html_mod
import os
import re
import sqlite3
import struct
import sys
import threading
import time

import requests

CACHE_DB = "/var/lib/asterisk/smsdb/callerid_cache.db"
PHONE_DAT_PATHS = (
    "/etc/asterisk/scripts/phone.dat",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "phone.dat"),
)
TTL_MARKED = 7 * 86400
TTL_LOCATION = 30 * 86400
TTL_FALLBACK = 1 * 86400
WALL_TIMEOUT = 1.2
REQ_TIMEOUT = (0.6, 1.0)
MAX_LABEL_LEN = 28
MIN_FRAUD_COUNT = 50
MIN_MARK_COUNT = 20
FRAUD_KEYWORDS = ("疑似诈骗", "诈骗电话", "诈骗")

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"
)

PHONE_TYPE_MAP = {
    1: "移动",
    2: "联通",
    3: "电信",
    4: "电信虚拟",
    5: "联通虚拟",
    6: "移动虚拟",
    7: "广电",
    8: "广电虚拟",
}

HOTLINES = {
    # Banks
    "95555": "招商银行",
    "95588": "工商银行",
    "95533": "建设银行",
    "95599": "农业银行",
    "95566": "中国银行",
    "95559": "交通银行",
    "95580": "邮储银行",
    "95508": "广发银行",
    "95511": "平安银行",
    "95528": "浦发银行",
    "95558": "中信银行",
    "95561": "兴业银行",
    "95568": "民生银行",
    "95595": "光大银行",
    "95577": "华夏银行",
    # Carriers
    "10086": "中国移动",
    "10010": "中国联通",
    "10000": "中国电信",
    "10099": "中国广电",
    # Couriers & Platforms & Public
    "95338": "顺丰速运",
    "4008111111": "顺丰客服",
    "95543": "申通快递",
    "95554": "圆通速递",
    "95311": "中通快递",
    "95546": "韵达快递",
    "950616": "京东物流",
    "11183": "EMS邮政",
    "95188": "支付宝",
    "95017": "微信支付",
    "10107888": "美团",
    "10105757": "饿了么",
    "12306": "铁路客服",
    "12345": "政务热线",
    "12315": "消协热线",
    "96110": "反诈预警",
    # Insurance / Finance / Platforms / Express
    "10108888": "太平洋车险",
    "95500": "太平洋保险",
    "95518": "中国人保",
    "95519": "中国人寿",
    "95522": "泰康保险",
    "95516": "中国银联",
    "950618": "京东客服",
    "95118": "京东金融",
    "95010": "携程客服",
    "10106666": "携程客服",
    "4000000999": "滴滴客服",
    "4006668800": "Apple客服",
    "95320": "极兔速递",
    "95353": "德邦快递",
    "9519666": "菜鸟客服",
    "4009309303": "爱回收",
}

AREA_CODES = {
    # 3-digit
    "010": "北京",
    "020": "广州",
    "021": "上海",
    "022": "天津",
    "023": "重庆",
    "024": "沈阳",
    "025": "南京",
    "027": "武汉",
    "028": "成都",
    "029": "西安",
    # 4-digit (Jiangsu & major cities)
    "0510": "无锡",
    "0511": "镇江",
    "0512": "苏州",
    "0513": "南通",
    "0514": "扬州",
    "0515": "盐城",
    "0516": "徐州",
    "0517": "淮安",
    "0518": "连云港",
    "0519": "常州",
    "0523": "泰州",
    "0527": "宿迁",
    "0571": "杭州",
    "0572": "湖州",
    "0573": "嘉兴",
    "0574": "宁波",
    "0575": "绍兴",
    "0576": "台州",
    "0577": "温州",
    "0578": "丽水",
    "0579": "金华",
    "0580": "舟山",
    "0591": "福州",
    "0592": "厦门",
    "0595": "泉州",
    "0531": "济南",
    "0532": "青岛",
    "0535": "烟台",
    "0536": "潍坊",
    "0551": "合肥",
    "0553": "芜湖",
    "0731": "长沙",
    "0755": "深圳",
    "0756": "珠海",
    "0757": "佛山",
    "0760": "中山",
    "0769": "东莞",
    "0752": "惠州",
    "0791": "南昌",
    "0311": "石家庄",
    "0351": "太原",
    "0371": "郑州",
    "0411": "大连",
    "0431": "长春",
    "0451": "哈尔滨",
    "0471": "呼和浩特",
    "0871": "昆明",
    "0851": "贵阳",
    "0771": "南宁",
    "0898": "海口",
    "0931": "兰州",
    "0951": "银川",
    "0971": "西宁",
    "0991": "乌鲁木齐",
    "0891": "拉萨",
}

MOBILE_PREFIX_SP = {
    # China Mobile
    "134": "移动", "135": "移动", "136": "移动", "137": "移动",
    "138": "移动", "139": "移动", "147": "移动", "148": "移动",
    "150": "移动", "151": "移动", "152": "移动", "157": "移动",
    "158": "移动", "159": "移动", "172": "移动", "178": "移动",
    "182": "移动", "183": "移动", "184": "移动", "187": "移动",
    "188": "移动", "195": "移动", "197": "移动", "198": "移动",
    # China Unicom
    "130": "联通", "131": "联通", "132": "联通", "145": "联通",
    "146": "联通", "155": "联通", "156": "联通", "166": "联通",
    "171": "联通", "175": "联通", "176": "联通", "185": "联通",
    "186": "联通", "196": "联通",
    # China Telecom
    "133": "电信", "149": "电信", "153": "电信", "173": "电信",
    "174": "电信", "177": "电信", "180": "电信", "181": "电信",
    "189": "电信", "190": "电信", "191": "电信", "193": "电信",
    "199": "电信",
    # China Broadnet
    "192": "广电",
    # MVNO / Virtual
    "162": "虚拟号", "165": "虚拟号", "167": "虚拟号", "170": "虚拟号",
}

MARK_KEYWORDS = [
    "疑似诈骗", "诈骗电话", "诈骗",
    "骚扰电话", "疑似骚扰", "骚扰",
    "广告推销", "推销", "广告",
    "房产中介", "中介",
    "快递送餐", "快递", "外卖", "送餐",
    "保险理财", "保险", "理财", "贷款",
    "响一声", "猎头", "招聘", "客服",
    "催收", "教育培训", "装修",
]


class PhoneDat:
    """Zero-dependency binary reader for xluohome/phonedata phone.dat."""

    def __init__(self, paths=PHONE_DAT_PATHS):
        self.buf = b""
        self.first_idx = 0
        self.count = 0
        for p in paths:
            if p and os.path.isfile(p):
                try:
                    with open(p, "rb") as f:
                        data = f.read()
                    if len(data) > 8:
                        _, first_idx = struct.unpack("<4sI", data[:8])
                        if 8 < first_idx < len(data):
                            self.buf = data
                            self.first_idx = first_idx
                            self.count = (len(data) - first_idx) // 9
                            break
                except Exception:
                    continue

    def find(self, num):
        if not self.buf or not num or len(num) < 7 or not num[:7].isdigit():
            return None
        target = int(num[:7])
        lo, hi = 0, self.count - 1
        buf = self.buf
        base = self.first_idx
        while lo <= hi:
            mid = (lo + hi) // 2
            off = base + mid * 9
            cur_phone, rec_off, phone_type = struct.unpack("<IIb", buf[off:off + 9])
            if cur_phone < target:
                lo = mid + 1
            elif cur_phone > target:
                hi = mid - 1
            else:
                end = buf.find(b"\x00", rec_off)
                if end == -1:
                    return None
                raw = buf[rec_off:end].decode("utf-8", errors="ignore")
                parts = raw.split("|")
                province = parts[0].strip() if len(parts) > 0 else ""
                city = parts[1].strip() if len(parts) > 1 else ""
                sp = PHONE_TYPE_MAP.get(phone_type, "")
                return format_area(province, city, sp)
        return None


_PHONE_DAT = None


def get_phone_dat():
    global _PHONE_DAT
    if _PHONE_DAT is None:
        _PHONE_DAT = PhoneDat()
    return _PHONE_DAT


def sanitize_number(raw):
    return re.sub(r"[^0-9+]", "", raw or "")


def normalize_domestic(num):
    if num.startswith("+86"):
        num = num[3:]
    elif num.startswith("86") and len(num) == 13 and num[2] == "1":
        num = num[2:]
    elif num.startswith("86") and len(num) >= 12 and num[2] == "0":
        num = num[2:]
    return num.lstrip("+")


def sanitize_label(label):
    if not label:
        return ""
    label = html_mod.unescape(label)
    label = re.sub(r'["\'<>;\r\n\t\x00-\x1f\x7f]', "", label)
    label = re.sub(r"\s+", " ", label).strip(" ·-|:：,，")
    if len(label) > MAX_LABEL_LEN:
        label = label[:MAX_LABEL_LEN].rstrip(" ·-|:：,，")
    return label


def offline_location(num):
    """Returns (label, has_full_city)."""
    if len(num) == 11 and num[0] == "1":
        res = get_phone_dat().find(num)
        if res:
            return res, True
        sp = MOBILE_PREFIX_SP.get(num[:3], "")
        if sp:
            return sp, False
    if num.startswith("0"):
        for length in (3, 4):
            code = num[:length]
            if code in AREA_CODES:
                return f"{AREA_CODES[code]}座机", True
    if num.startswith("400") and len(num) == 10:
        return "400热线", False
    if num.startswith("800") and len(num) == 10:
        return "800热线", False
    if num.startswith("95") and 5 <= len(num) <= 8:
        return "客服热线", False
    return "", False


def format_area(province, city, sp):
    province = (province or "").strip()
    city = (city or "").strip()
    sp = (sp or "").strip()
    if province and city:
        loc = province if province == city or province in city else f"{province}{city}"
    else:
        loc = province or city
    if loc and sp:
        return f"{loc} {sp}"
    return loc or sp


def init_db():
    os.makedirs(os.path.dirname(CACHE_DB), exist_ok=True)
    conn = sqlite3.connect(CACHE_DB, timeout=1.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=OFF")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cache (
            number TEXT PRIMARY KEY,
            label TEXT,
            source TEXT,
            updated_at INTEGER
        )
        """
    )
    return conn


def get_cached(num):
    try:
        conn = init_db()
        row = conn.execute(
            "SELECT label, source, updated_at FROM cache WHERE number = ?",
            (num,),
        ).fetchone()
        conn.close()
        if not row:
            return None
        label, source, updated_at = row
        # Only trust meaningful cached results; ignore bare legacy offline entries
        if source not in ("360_mark", "360_kefu", "360_area", "phonedat_checked"):
            return None
        age = time.time() - (updated_at or 0)
        ttl = TTL_MARKED if source in ("360_mark", "360_kefu") else TTL_LOCATION
        if age < ttl and label:
            return label, source
    except Exception:
        pass
    return None


def put_cached(num, label, source):
    if not label:
        return
    try:
        conn = init_db()
        conn.execute(
            """
            INSERT INTO cache(number, label, source, updated_at)
            VALUES(?, ?, ?, ?)
            ON CONFLICT(number) DO UPDATE SET
                label=excluded.label,
                source=excluded.source,
                updated_at=excluded.updated_at
            """,
            (num, label, source, int(time.time())),
        )
        conn.commit()
        conn.close()
    except Exception:
        pass


def fetch_360_area(num, out, debug_info):
    t0 = time.time()
    try:
        r = requests.get(
            f"https://cx.shouji.360.cn/phonearea.php?number={num}",
            headers={"User-Agent": UA},
            timeout=REQ_TIMEOUT,
        )
        data = r.json().get("data") or {}
        area = format_area(data.get("province"), data.get("city"), data.get("sp"))
        if area:
            out["area"] = area
        debug_info["360_area"] = f"{round((time.time() - t0) * 1000)}ms area={area!r}"
    except Exception as e:
        debug_info["360_area"] = f"{round((time.time() - t0) * 1000)}ms err={str(e)[:60]}"


def extract_div_by_id(html_text, div_id):
    marker = f'id="{div_id}"'
    idx = html_text.find(marker)
    if idx == -1:
        marker = f"id='{div_id}'"
        idx = html_text.find(marker)
    if idx == -1:
        return ""
    start = html_text.rfind("<", 0, idx)
    if start == -1:
        start = idx
    chunk = html_text[start:start + 12000]
    end_li = chunk.find("</li>")
    if end_li != -1:
        chunk = chunk[:end_li]
    return chunk


def html_to_text(fragment):
    txt = re.sub(r"<[^>]+>", " ", fragment)
    txt = html_mod.unescape(txt)
    txt = re.sub(r"\s+", " ", txt).strip()
    return txt


def parse_so_card(html_text):
    cleaned = re.sub(r"<style.*?</style>|<script.*?</script>", "", html_text, flags=re.S | re.I)

    # 1. Check mohe-biu_kefudianhua (官方客服卡片) FIRST so crowd tags cannot override official hotlines
    kf = extract_div_by_id(cleaned, "mohe-biu_kefudianhua")
    if kf:
        title_m = re.search(r"<h3[^>]*>(.*?)</h3>", kf, flags=re.S | re.I)
        if title_m:
            t = html_to_text(title_m.group(1))
            t = re.sub(r"(?:官方)?(?:客服电话|电话|热线).*$", "", t).strip(" -_—")
            if t and len(t) <= 18:
                return t, "360_kefu", ""

    # 2. Check mohe-mobilecheck (360手机卫士号码卡片)
    mc = extract_div_by_id(cleaned, "mohe-mobilecheck")
    if mc:
        mc_text = html_to_text(mc)
        mc_text_clean = mc_text.replace("请输入有效的电话号码（座机号码请加区号）", "")
        mc_text_clean = mc_text_clean.replace("电话号码归属地查询", "")
        mc_text_clean = mc_text_clean.replace("数据来源 360手机卫士", "")
        mc_text_clean = mc_text_clean.replace("360手机卫士", "")

        count_m = re.search(r"被\s*(\d+)\s*位.{0,12}?标记", mc_text)
        count = count_m.group(1) if count_m else ""
        count_int = int(count) if count and count.isdigit() else 0

        mark = ""
        for cls_pat in [
            r'class="[^"]*(?:mohe-tips|mohe-phonedata|mh-tel-mark|tip)[^"]*"[^>]*>(.*?)</',
        ]:
            for m in re.finditer(cls_pat, mc, flags=re.S | re.I):
                candidate = html_to_text(m.group(1))
                if not candidate:
                    continue
                if any(k in candidate for k in MARK_KEYWORDS):
                    for kw in MARK_KEYWORDS:
                        if kw in candidate:
                            mark = kw
                            break
                    break
                if len(candidate) <= 18 and "查询" not in candidate and "来源" not in candidate and "有效" not in candidate:
                    if not re.fullmatch(r"[\d\s+\-]+", candidate):
                        if any(ch in candidate for ch in ("公司", "银行", "客服", "酒店", "医院", "中心", "快递", "外卖")):
                            mark = candidate
                            break

        if not mark:
            m_tag = re.search(r"标记为\s*([^\s，,。；;]{2,10})", mc_text_clean)
            if m_tag:
                mark = m_tag.group(1)

        # Suppress low-confidence crowd-sourced marks to avoid false fraud/spam labels
        if mark:
            if any(fk in mark for fk in FRAUD_KEYWORDS):
                if count_int < MIN_FRAUD_COUNT:
                    mark = ""
            elif any(kw in mark for kw in MARK_KEYWORDS):
                if count_int < MIN_MARK_COUNT:
                    mark = ""

        loc = ""
        sp_m = re.search(r'class="[^"]*mh-des-sp[^"]*"[^>]*>(.*?)<', mc, flags=re.S | re.I)
        ph_m = re.search(r'class="[^"]*mh-des-phone[^"]*"[^>]*>(.*?)<', mc, flags=re.S | re.I)
        if ph_m or sp_m:
            loc_parts = []
            if ph_m:
                p_txt = html_to_text(ph_m.group(1))
                if p_txt and not re.fullmatch(r"[\d\s+\-]+", p_txt):
                    loc_parts.append(p_txt)
            if sp_m:
                s_txt = html_to_text(sp_m.group(1))
                if s_txt:
                    loc_parts.append(s_txt)
            loc = " ".join(loc_parts).strip()

        if mark:
            label = f"{mark}({count})" if count else mark
            return label, "360_mark", loc
        if loc:
            return "", "", loc

    return "", "", ""

def fetch_so_mark(num, out, debug_info):
    t0 = time.time()
    try:
        r = requests.get(
            f"https://www.so.com/s?q={num}",
            headers={"User-Agent": UA},
            timeout=REQ_TIMEOUT,
        )
        mark, src, card_loc = parse_so_card(r.text)
        out["so_ok"] = True
        if mark:
            out["mark"] = mark
            out["mark_src"] = src
        if card_loc:
            out["card_loc"] = card_loc
        debug_info["360_so"] = (
            f"{round((time.time() - t0) * 1000)}ms mark={mark!r} src={src!r} card_loc={card_loc!r}"
        )
    except Exception as e:
        debug_info["360_so"] = f"{round((time.time() - t0) * 1000)}ms err={str(e)[:60]}"


def lookup(raw_num, use_cache=True, debug=False):
    t_start = time.time()
    clean = sanitize_number(raw_num)
    num = normalize_domestic(clean)
    debug_info = {"raw": raw_num, "normalized": num}

    if not num:
        return "", "empty", debug_info

    # 1. Instant offline exact hotline match (zero SQLite / network I/O)
    if num in HOTLINES:
        label = sanitize_label(HOTLINES[num])
        debug_info["hit"] = "hotline"
        debug_info["total_ms"] = round((time.time() - t_start) * 1000)
        return label, "hotline", debug_info

    # 2. Instant offline phone.dat / area-code attribution
    off_area, has_full_city = offline_location(num)
    debug_info["offline"] = off_area
    debug_info["has_full_city"] = has_full_city

    # 3. Cache check (only trusts online-verified entries)
    if use_cache:
        cached = get_cached(num)
        if cached:
            label, src = cached
            debug_info["hit"] = f"cache:{src}"
            debug_info["total_ms"] = round((time.time() - t_start) * 1000)
            return sanitize_label(label), f"cache:{src}", debug_info

    # 4. Concurrent online lookup with strict wall-clock cap
    #    Always check 360 mark card; only call 360 phonearea API if phone.dat didn't resolve city.
    out = {}
    threads = [
        threading.Thread(target=fetch_so_mark, args=(num, out, debug_info), daemon=True),
    ]
    if not has_full_city:
        threads.append(
            threading.Thread(target=fetch_360_area, args=(num, out, debug_info), daemon=True)
        )
    for t in threads:
        t.start()

    deadline = t_start + WALL_TIMEOUT
    for t in threads:
        remaining = deadline - time.time()
        if remaining > 0:
            t.join(timeout=remaining)

    area = off_area if has_full_city else (out.get("area") or out.get("card_loc") or off_area)
    mark = out.get("mark", "")
    mark_src = out.get("mark_src", "")

    if mark and area:
        compact_area = area.replace(" ", "")
        label = f"{mark}·{compact_area}" if mark_src == "360_mark" else mark
        source = mark_src
    elif mark:
        label = mark
        source = mark_src
    elif has_full_city and off_area:
        label = off_area
        source = "phonedat_checked" if out.get("so_ok") else "phonedat"
    elif out.get("area"):
        label = out["area"]
        source = "360_area"
    elif out.get("card_loc"):
        label = out["card_loc"]
        source = "360_area"
    elif off_area:
        label = off_area
        source = "offline"
    else:
        label = ""
        source = "none"

    label = sanitize_label(label)
    if use_cache and label and source in ("360_mark", "360_kefu", "360_area", "phonedat_checked"):
        put_cached(num, label, source)

    debug_info["hit"] = source
    debug_info["total_ms"] = round((time.time() - t_start) * 1000)
    return label, source, debug_info


def main():
    args = sys.argv[1:]
    debug = False
    use_cache = True
    num_arg = ""

    for a in args:
        if a == "--debug":
            debug = True
        elif a == "--no-cache":
            use_cache = False
        elif not num_arg:
            num_arg = a

    try:
        label, source, info = lookup(num_arg, use_cache=use_cache, debug=debug)
    except Exception as e:
        off_label, _ = offline_location(normalize_domestic(sanitize_number(num_arg)))
        label = sanitize_label(off_label)
        source = "error"
        info = {"err": str(e)}

    if debug:
        print(f"label={label!r} source={source!r} info={info}")
    else:
        sys.stdout.write(label)
        sys.stdout.flush()


if __name__ == "__main__":
    main()
