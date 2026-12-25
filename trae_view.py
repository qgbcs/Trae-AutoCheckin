# -*- coding: utf-8 -*-
"""终端展示工具：东亚字符宽度对齐、积分到期列、账号名与手机号拆分。

签到脚本与积分监控脚本共用，保证两边打印出来的列宽和措辞一致。
"""

import time
import unicodedata

from trae_api import _fmt_amount


def dw(s):
    """终端显示宽度：东亚宽/全角字符按 2 列计。"""
    return sum(2 if unicodedata.east_asian_width(c) in ('W', 'F', 'A') else 1 for c in str(s))


def pad(s, width, right=False):
    s = str(s)
    fill = ' ' * max(0, width - dw(s))
    return fill + s if right else s + fill


def short_name(name, limit=13):
    s = str(name or '')
    return s if len(s) <= limit else s[:limit - 1] + '…'


def name_phone(a):
    """账号 → (纯用户名, 手机号)；用户名不含手机号，便于按列对齐。"""
    rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
    name = str(rem.get('name') or '').strip()
    phone = str(rem.get('phone') or rem.get('phoneMasked') or '').strip()
    if not name:
        uid = str(a.get('uid') or '').strip()
        name = 'uid:%s' % uid if uid else '账号'
    return name, phone


def expire_cols(exp):
    """积分到期信息 → (北京时间, 金额文本, 剩余天数文本)；无效时返回 None。"""
    if not exp:
        return None
    try:
        ts = int(exp.get('ts') if isinstance(exp, dict) else exp)
    except Exception:
        return None
    left = ts - int(time.time())
    if left <= 0:
        return None
    when = time.strftime('%Y-%m-%d %H:%M', time.gmtime(ts + 8 * 3600))
    if left >= 86400:
        left_s = '%d 天后' % (left // 86400)
    elif left >= 3600:
        left_s = '%d 小时后' % (left // 3600)
    else:
        left_s = '不到 1 小时'
    amount = exp.get('amount') if isinstance(exp, dict) else None
    return when, (_fmt_amount(amount) if amount is not None else None), left_s


def expire_text(exp):
    """积分到期信息 → 北京时间（金额，剩余天数）。"""
    cols = expire_cols(exp)
    if not cols:
        return ''
    when, amt_s, left_s = cols
    if amt_s is None:
        return '%s（%s）' % (when, left_s)
    return '%s（%s 积分，%s）' % (when, amt_s, left_s)


def with_expire(detail, exp):
    t = expire_text(exp)
    return detail + ('；最近过期 %s' % t if t else '')


def name_width(accounts):
    """一批账号的名称列宽：按「截断后的用户名」的最大显示宽度算。"""
    return max([dw(short_name(name_phone(a)[0])) for a in accounts] or [0])


def account_line(icon, name, phone, name_w, note, expire=None, total=None, machine=''):
    """账号一行（签到 / 积分监控共用同一套列宽）：

    ``[OK] [用户名 手机号]备注 最近过期 时间(金额 积分,剩余)总xxx machine``

    名称按 name_w 左对齐、手机号 12 列、金额/剩余右对齐、总积分 9 列右对齐，
    中文按 2 列计算，所以终端里等宽字体能对齐。
    """
    cols = expire_cols(expire)
    when, amt_s, left_s = cols if cols else ('—', '—', '—')
    total_s = _fmt_amount(total) if isinstance(total, (int, float)) else '—'
    line = '%s [%s %s]%s 最近过期 %s(%s 积分,%s)总%s' % (
        icon, pad(short_name(name), name_w), pad(phone, 12), note, when,
        pad(amt_s or '—', 7, right=True), pad(left_s, 7, right=True),
        pad(total_s, 9, right=True))
    machine = str(machine or '').strip()
    return line + (' ' + machine if machine else '')


# 兼容旧名（各脚本内部原本都用下划线私有函数）
_dw = dw
_pad = pad
_short_name = short_name
_name_phone = name_phone
_expire_cols = expire_cols
_expire_text = expire_text
_with_expire = with_expire
_account_line = account_line
_name_width = name_width
_fmt = _fmt_amount
