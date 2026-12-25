#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Trae AutoCheckin · Trae 每日自动签到（抗 9074 限流版）
────────────────────────────────────────────────────────────
账号来源优先读脚本同目录 !trae.json，存在即忽略环境变量账号配置。

[ENV] 环境变量（!trae.json 不存在时使用）
  TRAE_ACCOUNTS / TRAE_REFRESH_TOKEN[_N] / TRAE_ACCESS_TOKEN / TRAE_ICUBE_AUTH 等
  TRAE_EXPIRY=0 关闭签到后的积分到期查询（默认开）
  QYWX_TOKEN / WECHAT_WEBHOOK / PLUSPLUS_TOKEN 等推送配置不受影响
"""

import json, os, random, sys, time, urllib.request, urllib.error

UgHost = 'https://api.trae.cn'
OAuthHost = 'https://api.trae.com.cn'
ClientID = 'en1oxy7wnw8j9n'
ClientIDIde = os.getenv('TRAE_CLIENT_ID', '').strip() or 'ono9krqynydwx5'
IdeVersion = '1.107.1'
UA = 'Trae/%s' % IdeVersion
EP_STATUS = UgHost + '/trae/api/v2/ug/checkin_credits/status'
EP_CLAIM = UgHost + '/trae/api/v2/ug/checkin_credits/claim'
EP_EXCHANGE = OAuthHost + '/cloudide/api/v3/trae/oauth/ExchangeToken'
EP_EXCHANGE_PROOF = UgHost + '/trae/api/v3/oauth/ExchangeToken'
EP_ENTITLE = UgHost + '/trae/api/v2/pay/user_current_entitlement_list'
AUTH_FAIL_CODES = (1001, 1002, 401, 403)
RATE_HTTP_CODES = (429, 500, 502, 503, 504)
RATE_CODE = 9074
REQ_SOURCE = 1
REQ_BODY = '{"req_source": %d}' % REQ_SOURCE
ALREADY_CODE = 9095
QYWX_URL = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key='
PUSHPLUS_URL = 'https://www.pushplus.plus/send'

PLUSPLUS_TOKEN = os.getenv('PLUSPLUS_TOKEN', '')
QYWX_TOKEN = os.getenv('QYWX_TOKEN') or os.getenv('WECHAT_WEBHOOK') or ''

# --print_req：把运行过程中所有外发 HTTP 请求打印出来（默认关闭）
PRINT_REQ = '--print_req' in sys.argv

HERE = os.path.dirname(os.path.abspath(__file__))
LOCAL_ACCOUNTS_FILE = os.path.join(HERE, '!trae.json')

# 公共层：加密/签名（trae_crypto）、接口（trae_api）、账号（trae_accounts）、展示（trae_view）
import trae_api as api
from trae_api import _post, _req_repr, ug_headers, _pack_expiry, _fmt
from trae_accounts import (_acct_key, _read_local_json, _remark_of, _update_local_json,
                           bj, device_id_for, ensure_token, in_peak_hour, load_accounts,
                           load_cache, pick_batch, rotate_device_id, today_str)
from trae_view import (_account_line, _name_width, _name_phone, _with_expire)
api.set_trace(PRINT_REQ)


# ══════════════════ 当日签到状态（都存在 !trae.json 的 remark 里） ══════════════════
# 签到 → remark.checkinDate/checkinStatus/checkinCredits/checkinExpire/checkinAt
# 冷却 → remark.checkinCooldown
def load_state():
    """当日进度全部来自 !trae.json 各账号的 remark。"""
    st = {'date': today_str(), 'done': {}, 'cooldown': {}}
    _, items = _read_local_json()
    for a in items:
        if not isinstance(a, dict):
            continue
        key = str(a.get('uid') or '').strip()
        rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
        if not key:
            continue
        if str(rem.get('checkinDate') or '') == st['date'] and rem.get('checkinStatus'):
            st['done'][key] = {'status': rem.get('checkinStatus'),
                               'credits': rem.get('checkinCredits', '-'),
                               'expire': rem.get('checkinExpire'),
                               'at': rem.get('checkinAt', '-')}
        cd = rem.get('checkinCooldown')
        if isinstance(cd, str) and cd:
            st['cooldown'][key] = cd
    return st


def mark_done(key, info):
    def _mut(a, v2):
        rem = _remark_of(a, create=True)
        rem['checkinDate'] = today_str()
        rem['checkinStatus'] = info.get('status', '')
        rem['checkinCredits'] = info.get('credits', '-')
        if info.get('expire') is not None:
            rem['checkinExpire'] = info.get('expire')
        else:
            rem.pop('checkinExpire', None)
        rem['checkinAt'] = info.get('at') or bj()
    _update_local_json(key, _mut)


def cooldown_minutes():
    env = 'TRAE_PEAK_COOLDOWN_MIN' if in_peak_hour() else 'TRAE_COOLDOWN_MIN'
    try:
        return max(1, int(os.getenv(env, str(PEAK_COOLDOWN_MIN if in_peak_hour() else COOLDOWN_MIN))))
    except Exception:
        return PEAK_COOLDOWN_MIN if in_peak_hour() else COOLDOWN_MIN


def set_cooldown(key, minutes):
    until = time.strftime('%Y-%m-%d %H:%M', time.localtime(time.time() + minutes * 60))

    def _mut(a, v2):
        _remark_of(a, create=True)['checkinCooldown'] = until
    _update_local_json(key, _mut)


def cooldown_left(key, state=None):
    st = state if state is not None else load_state()
    until = (st.get('cooldown') or {}).get(str(key)) or ''
    try:
        ts = time.mktime(time.strptime(until, '%Y-%m-%d %H:%M'))
    except Exception:
        return 0
    return max(0, int(ts - time.time()))


# ══════════════════ 日志与图标 ══════════════════
BOX = 52


def _wlen(s):
    n = 0
    for ch in s:
        o = ord(ch)
        n += 2 if (0x1100 <= o <= 0x115F or 0x2E80 <= o <= 0xA4CF or 0xAC00 <= o <= 0xD7A3
                   or 0xF900 <= o <= 0xFAFF or 0xFE30 <= o <= 0xFE6F or 0xFF00 <= o <= 0xFF60
                   or 0x1F300 <= o <= 0x1FAFF) else 1
    return n


def log_cell(s):
    body = ' ' + s
    print('║' + body + ' ' * max(0, BOX - _wlen(body)) + '║')


def log_box(lines, top=''):
    print()
    print('╔' + '═' * BOX + '╗')
    for s in ([top] if top else []) + list(lines):
        log_cell(s)
    print('╚' + '═' * BOX + '╝')


def log_title(total):
    log_box(['[TIME] 启动时间: ' + bj(), '[ACCT] 账号数量: %s' % total],
            '[BOT] Trae SOLO 每日签到脚本（多账号）')


def log_head(title):
    body = ' ' + title
    print()
    print('┌' + '─' * BOX + '┐')
    print('│' + body + ' ' * max(0, BOX - _wlen(body)) + '│')
    print('└' + '─' * BOX + '┘')


# ══════════════════ 签到接口 ══════════════════
def status_of(token, device_id):
    status, text = _post(EP_STATUS, ug_headers(token, device_id), REQ_BODY)
    try:
        d = json.loads(text)
    except Exception:
        return None, None, None, -1, text
    code = d.get('code', -1)
    if status >= 400:
        return None, None, None, code, text
    return (bool(d.get('checked_in', False)), d.get('credits', 0), d.get('enable', False), code, text)


def claim(token, device_id):
    status, text = _post(EP_CLAIM, ug_headers(token, device_id), REQ_BODY)
    try:
        body = json.loads(text)
    except Exception:
        return status, '?', text, None
    points = ((body.get('data') or {}).get('points')) if isinstance(body.get('data'), dict) else None
    return status, body.get('code', -1), body.get('message') or text[:120], points


def is_rate(code, status):
    return code == RATE_CODE or status in RATE_HTTP_CODES


def claim_with_retry(acc, cache):
    try:
        tries = max(1, int(os.getenv('CLAIM_TRIES', '1')))
    except Exception:
        tries = 1
    last = ('?', '')
    for attempt in range(1, tries + 1):
        status, code, msg, points = claim(acc['accessToken'], acc.get('DeviceID'))
        last = (code, msg)
        if code == 0:
            return True, code, msg, points
        if code == ALREADY_CODE:
            return False, code, msg, None
        if code in AUTH_FAIL_CODES and acc.get('refreshToken'):
            print('[KEY] [claim] 检测到 code=%s，尝试刷新 token ...' % code)
            ok, rmsg = ensure_token(acc, cache)
            if not ok:
                return False, code, rmsg, None
            continue
        if not is_rate(code, status):
            return False, code, msg
        if attempt < tries:
            wait = random.randint(4, 9)
            print('[WAIT] [限流] 第%d次被限，%ds 后重试（或交给下轮 cron）...' % (attempt, wait))
            time.sleep(wait)
            continue
        print('[WAIT] [限流] 本轮放弃，等下轮 cron 自动补签')
    return False, last[0], last[1], None


def credits_info(acc):
    status, text = _post(EP_ENTITLE, ug_headers(acc['accessToken'], acc.get('DeviceID')),
                         '{"require_usage": true}', 15)
    try:
        d = json.loads(text)
    except Exception:
        return None
    root = d.get('data') or d
    us = root.get('usage_summary') or {}
    packs = root.get('user_entitlement_pack_list') or []
    remain = None
    try:
        total_amount, consumed = float(us.get('total_amount') or 0), float(us.get('consumed_amount') or 0)
        if total_amount > 0:
            remain = round(total_amount - consumed, 2)
    except Exception:
        pass
    if remain is None:
        try:
            total, found = 0, False
            for p in packs:
                limit = ((p.get('entitlement_base_info') or {}).get('quota') or {}).get('credits_limit') or 0
                used = (p.get('usage') or {}).get('credits_amount') or 0
                if limit > 0:
                    found = True
                    total += max(limit - used, 0)
            remain = round(total, 2) if found else None
        except Exception:
            remain = None
    return {'remain': remain, 'expire': _pack_expiry(packs)}


def credits_summary(acc):
    info = credits_info(acc)
    return info.get('remain') if info else None


# ══════════════════ 推送 ══════════════════
def notify_key():
    return QYWX_TOKEN.split('key=')[-1].strip()


def notify(text, title=''):
    key = notify_key()
    if not key:
        return False
    try:
        body = ('%s\n%s' % (title, text)) if title else text
        raw = body.encode('utf-8')
        if len(raw) > 2000:
            body = raw[:2000].decode('utf-8', 'ignore')
        payload = json.dumps({'msgtype': 'text', 'text': {'content': body}}).encode('utf-8')
        if PRINT_REQ:
            print(_req_repr(data=payload, files=None, proxies=None,
                            headers={'Content-Type': 'application/json'},
                            method='POST', verify=False, timeout=10, url=QYWX_URL + key))
        req = urllib.request.Request(QYWX_URL + key, data=payload,
                                    headers={'Content-Type': 'application/json'})
        res = json.loads(urllib.request.urlopen(req, timeout=10).read().decode('utf-8'))
        ok = res.get('errcode') == 0
        print('%s [企业微信] 推送%s errcode=%s' % ('[OK]' if ok else '[X]', '成功' if ok else '失败', res.get('errcode')))
        return ok
    except Exception as e:
        print('[X] [企业微信] 推送异常: %s' % e)
        return False


def notify_pushplus(title, content):
    if not PLUSPLUS_TOKEN:
        return
    try:
        payload = json.dumps({'token': PLUSPLUS_TOKEN, 'title': title,
                              'content': content, 'template': 'txt'}).encode('utf-8')
        if PRINT_REQ:
            print(_req_repr(data=payload, files=None, proxies=None,
                            headers={'Content-Type': 'application/json'},
                            method='POST', verify=False, timeout=10, url=PUSHPLUS_URL))
        req = urllib.request.Request(PUSHPLUS_URL, data=payload,
                                    headers={'Content-Type': 'application/json'}, method='POST')
        urllib.request.urlopen(req, timeout=10)
        print('[OK] [PushPlus] 推送成功')
    except Exception as e:
        print('[X] [PushPlus] 推送失败: %s' % e)


def push(title, text):
    notify(text, title)
    notify_pushplus(title, text)


# ══════════════════ 单个账号处理 ══════════════════
def checkin_account(acc, cache):
    name = acc.get('_name') or '(未知)'
    result = {'name': name, 'uid': acc.get('uid', '-'), 'icon': '[OK]',
              'status': '失败', 'credits': '-', 'detail': '', 'expire': None, '_claimed': False}

    if not acc.get('accessToken'):
        ok, msg = ensure_token(acc, cache) if acc.get('refreshToken') else (False, '解密后无 token')
        if not ok:
            result['status'] = 'token失效' if acc.get('refreshToken') else '无token'
            result['detail'] = msg
            return result

    acc['DeviceID'] = device_id_for(acc, acc.get('DeviceID', ''))
    print('[DEV] [设备号] %s: %s' % (name, acc['DeviceID']))
    log_head('[API] %s 签到状态查询' % name)

    checked_in, credits, enable, code, raw = status_of(acc['accessToken'], acc['DeviceID'])
    if code in AUTH_FAIL_CODES and acc.get('refreshToken'):
        print('[KEY] [刷新] 检测到 code=%s 鉴权失败，尝试刷新 token ...' % code)
        ok, msg = ensure_token(acc, cache)
        if ok:
            print('[OK] [刷新] token 已更新')
            checked_in, credits, enable, code, raw = status_of(acc['accessToken'], acc['DeviceID'])
        else:
            print('[X] [刷新] 失败: %s' % msg)
    print('[STAT] [状态] 今日已签: %s   积分: %s   开放: %s' % (checked_in, credits, enable))

    if checked_in:
        info = credits_info(acc)
        pts = info.get('remain') if info else None
        result['icon'] = '[OK]'
        result['status'] = '已签到'
        result['credits'] = pts if pts is not None else credits
        result['expire'] = info.get('expire') if info else None
        result['detail'] = ('今日已签，积分余额 %s' % _fmt(result['credits'])) if pts is not None \
            else '今日已签，积分 %s' % credits
        result['detail'] = _with_expire(result['detail'], result['expire'])
        print('[OK]  [结果] 今日已签到')
        return result
    if code in AUTH_FAIL_CODES:
        result['icon'] = '[KEY]'
        result['status'] = '鉴权失败'
        result['detail'] = 'token 无效且自动续期失败，需重新登录取新 refreshToken'
        print('[X] [结果] 鉴权失败（硬失败）')
        return result
    if checked_in is None:
        result['icon'] = '[WAIT]'
        result['status'] = '待重试'
        result['detail'] = '状态查询未成功，本轮不发起 claim：%s' % (raw or '')[:70]
        print('[WAIT] [结果] 状态不可用，跳过 claim')
        return result
    if enable is False:
        result['icon'] = '[NO]'
        result['status'] = '未开放'
        result['detail'] = '该账号未开放签到（enable=false），不再重复请求'
        print('[NO] [结果] 未开放签到')
        mark_done(_acct_key(acc), {'status': '未开放', 'credits': '-', 'at': bj()})
        return result

    result['_claimed'] = True
    ok, code, msg, gained = claim_with_retry(acc, cache)
    if code == RATE_CODE and os.getenv('TRAE_ROTATE', '1').strip() != '0':
        if rotate_device_id(acc):
            ok, code, msg, gained = claim_with_retry(acc, cache)
    if code == ALREADY_CODE and os.getenv('TRAE_ROTATE', '1').strip() != '0':
        # 9095 是「该设备今日已签到」，不代表本账号签过：换一个尚未用过的真实设备号再试
        if rotate_device_id(acc):
            ok, code, msg, gained = claim_with_retry(acc, cache)
    if code == RATE_CODE:
        set_cooldown(_acct_key(acc), cooldown_minutes())
    if ok:
        confirmed = False
        if os.getenv('TRAE_VERIFY_CLAIM', '1').strip() != '0':
            checked_after, _, _, code_after, _ = status_of(acc['accessToken'], acc['DeviceID'])
            confirmed = checked_after is True
            if not confirmed:
                result['icon'] = '[WAIT]'
                result['status'] = '待确认'
                result['credits'] = credits if credits is not None else '-'
                result['detail'] = ('领取接口返回成功，但同设备号回查未确认（已签=%s，查询码=%s）——'
                                    '本轮不判定签到成功，下轮自动重试') % (checked_after, code_after)
                set_cooldown(_acct_key(acc), cooldown_minutes())
                print('[WAIT] [结果] 未确认到账，转下轮')
                return result
        info = credits_info(acc)
        pts = info.get('remain') if info else None
        result['expire'] = info.get('expire') if info else None
        result['status'] = '签到成功'
        gain = ('，本次 +%s 积分' % _fmt(gained)) if gained else ''
        if pts is not None:
            result['credits'] = pts
            result['detail'] = '签到成功%s，当前余额 %s' % (gain, _fmt(pts))
        else:
            _, credits_after, _, _, _ = status_of(acc['accessToken'], acc['DeviceID'])
            result['credits'] = credits_after if credits_after is not None else credits
            result['detail'] = '签到成功（已回查确认），积分 %s → %s' % (credits, _fmt(result['credits']))
        result['detail'] = _with_expire(result['detail'], result['expire'])
        print('[PASS] [结果] 签到成功（已回查确认）')
    elif code == ALREADY_CODE:
        # 9095 只说明「当前设备今日已签到」，可能是别的账号用掉了；
        # 必须回查本账号的 checked_in，否则会把没过签的账号误记成已签到、当天再也不重试。
        checked_now, _, _, _, _ = status_of(acc['accessToken'], acc['DeviceID'])
        if checked_now:
            info = credits_info(acc)
            result['icon'] = '[OK]'
            result['status'] = '已签到'
            result['credits'] = info.get('remain') if (info and info.get('remain') is not None) else credits
            result['expire'] = info.get('expire') if info else None
            result['detail'] = _with_expire('今日已签到(9095)', result['expire'])
            print('[OK]  [结果] 今日已签到')
        else:
            result['icon'] = '[WAIT]'
            result['status'] = '待重试'
            result['credits'] = credits if credits is not None else '-'
            result['detail'] = ('设备今日已被其它账号签到(9095)，本账号未签成；'
                                '换一个未使用的真实设备号或明日再试')
            set_cooldown(_acct_key(acc), cooldown_minutes())
            print('[WAIT] [结果] 设备号被占，本账号未签到，转下轮')
    elif code == RATE_CODE:
        result['icon'] = '[WAIT]'
        result['status'] = '待重试'
        result['detail'] = '参与用户太多(9074)，本轮未签成，下轮 cron 自动补签'
        print('[WAIT] [结果] %s' % result['detail'])
    else:
        result['icon'] = '[X]'
        result['status'] = '失败'
        result['detail'] = 'code=%s: %s' % (code, msg)
        print('[X] [结果] 签到失败: %s' % msg)
    return result


# ══════════════════ 主流程 ══════════════════
SOFT = ('待重试',)
DEAD = ('未开放', '鉴权失败')
COOLDOWN_MIN = 55
PEAK_COOLDOWN_MIN = 12
GAP_MIN, GAP_MAX = 12, 25


def main():
    accounts = load_accounts()
    cache = load_cache()
    log_title(len(accounts))

    results, pending = [], []
    state = load_state()
    expiry_on = os.getenv('TRAE_EXPIRY', '1').strip() != '0'
    expiry_queries = 0
    name_w = _name_width(accounts)
    for acc in accounts:
        key = _acct_key(acc)
        rec = (state.get('done') or {}).get(key)
        if rec:
            name = acc.get('_name') or key
            detail = '今日已完成（%s）' % rec.get('at', '-')
            credits = rec.get('credits', '-')
            exp = rec.get('expire')
            if expiry_on and acc.get('accessToken'):
                if expiry_queries:
                    time.sleep(2)
                expiry_queries += 1
                info = credits_info(acc)
                if info:
                    if info.get('remain') is not None:
                        credits = info['remain']
                    # 空响应/限流时 info.get('expire') 为 None，别把存档里可用的到期信息冲成 —
                    if info.get('expire'):
                        exp = info.get('expire')
            detail = _with_expire(detail, exp)
            results.append({'name': name, 'uid': acc.get('uid', '-'), 'icon': '[OK]',
                            'status': '已签到', 'credits': credits, 'expire': exp,
                            'detail': detail})
            dname, phone = _name_phone(acc)
            print(_account_line('[OK]', dname, phone, name_w, '今日已签到', exp, credits,
                                acc.get('machine')))
        else:
            left = cooldown_left(key)
            if left > 0:
                print('[WAIT] [冷却] %s 9074 冷却中，还剩 %d 分钟，本轮跳过'
                      % (acc.get('_name') or key, (left + 59) // 60))
            else:
                pending.append(acc)
    if not pending:
        if any(cooldown_left(_acct_key(a)) > 0 for a in accounts):
            print('[WAIT] 全部待签账号都在冷却中，等冷却到点由 cron 补签')
        else:
            print('[OK] 全部账号今日均已完成')

    batch = pick_batch(pending)
    if len(batch) < len(pending):
        names = '、'.join(a.get('_name') or _acct_key(a) for a in batch)
        print('[ROTATE]  [轮签] 本轮只签 %s（其余交给后续 cron，避开整点排队限流）' % names)
    if batch and os.getenv('TRAE_JITTER', '1').strip() != '0':
        wait = random.randint(0,1)
        print('[WAIT] [错峰] 随机等待 %d 秒再请求…' % wait)
        time.sleep(wait)

    prev_claimed = False
    for idx, acc in enumerate(batch):
        if idx > 0 and prev_claimed:
            gap = random.randint(GAP_MIN, GAP_MAX)
            print('\n[WAIT] [间隔] 等待 %d 秒后处理下一个账号...' % gap)
            time.sleep(gap)
        try:
            r = checkin_account(acc, cache)
            if r['status'] == '待重试':
                results.append(r)
                if os.getenv('TRAE_CIRCUIT', '0').strip() == '1':
                    rest = len(batch) - idx - 1
                    if rest > 0:
                        print('⏭  [熔断] 命中限流，跳过剩余 %d 个账号，等下一轮 cron' % rest)
                    break
                prev_claimed = True
                continue
            if r['status'] in ('签到成功', '已签到'):
                mark_done(_acct_key(acc), {'status': r['status'], 'credits': r.get('credits'),
                                           'expire': r.get('expire'), 'at': bj()})
            prev_claimed = bool(r.get('_claimed'))
            results.append(r)
        except Exception as e:
            prev_claimed = False
            results.append({'name': acc.get('_name', '?'), 'uid': acc.get('uid', '-'),
                            'icon': '[X]', 'status': '异常', 'credits': '-', 'detail': str(e)})

    ok_n = sum(1 for r in results if r['status'] == '签到成功')
    already_n = sum(1 for r in results if r['status'] == '已签到')
    soft_n = sum(1 for r in results if r['status'] in SOFT)
    dead_n = sum(1 for r in results if r['status'] in DEAD)
    fail_n = len(results) - ok_n - already_n - soft_n - dead_n

    log_box(['[OK] 成功 %d  [OK] 已签 %d  [WAIT] 待重试 %d  [X] 失败 %d' % (ok_n, already_n, soft_n, fail_n + dead_n),
             '[TIME] 结束时间: %s' % bj()], '[DONE] Trae SOLO 签到完成')

    out = ['[TIME] 时间：%s' % bj(),
           '[OK] 成功 %d  [OK] 已签 %d  [WAIT] 待重试 %d  [X] 失败 %d' % (ok_n, already_n, soft_n, fail_n + dead_n)]
    for r in results:
        out.append('%s %s(%s): %s | %s' % (r['icon'], r['name'], r['uid'], r['status'], r['detail']))
    push('[BOT] Trae SOLO 多账号签到', '\n'.join(out))


if __name__ == '__main__':
    main()