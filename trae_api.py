# -*- coding: utf-8 -*-
"""Trae 接口层：HTTP、DeviceProof、token 续期、JWT、积分。

trae_checkin 与 trae_credit_monitor 共用；两者唯一的差异是是否打印外发请求，
由 ``set_trace()`` 控制，不再各写一份 _post / refresh / credits_summary。
"""

import base64
import json
import os
import platform
import time
import urllib.error
import urllib.request

from trae_crypto import ec_sign

UgHost = 'https://api.trae.cn'
OAuthHost = 'https://api.trae.com.cn'
ClientID = 'en1oxy7wnw8j9n'
ClientIDIde = os.getenv('TRAE_CLIENT_ID', '').strip() or 'ono9krqynydwx5'
IdeVersion = '1.107.1'
UA = 'Trae/%s' % IdeVersion
EP_EXCHANGE = OAuthHost + '/cloudide/api/v3/trae/oauth/ExchangeToken'
EP_EXCHANGE_PROOF = UgHost + '/trae/api/v3/oauth/ExchangeToken'
EP_ENTITLE = UgHost + '/trae/api/v2/pay/user_current_entitlement_list'
AUTH_FAIL_CODES = (1001, 1002, 401, 403)
RATE_HTTP_CODES = (429, 500, 502, 503, 504)

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# --print_req：把运行过程中所有外发 HTTP 请求打印出来（默认关闭）
TRACE = False


def set_trace(on=True):
    global TRACE
    TRACE = bool(on)


def _hsize(n):
    for unit in ('B', 'KiB', 'MiB', 'GiB'):
        if n < 1024 or unit == 'GiB':
            return '%.3f %s' % (n, unit)
        n /= 1024


def req_repr(data=None, files=None, proxies=None, method='POST',
             verify=False, timeout=9, url='', headers=None, max_bytes=200):
    """打印一条外发请求的可读描述；data 超过 max_bytes 只显示前一段与总长度。"""
    def _bytes_repr(b):
        if b is None:
            return 'None'
        if isinstance(b, (bytes, bytearray)):
            b = bytes(b)
            if len(b) > max_bytes:
                return '%s...#%s' % (repr(b[:max_bytes]), _hsize(len(b)))
            return repr(b)
        return repr(b)

    parts = [
        'data=%s' % _bytes_repr(data),
        'files=%r' % files,
        'headers=%r' % (headers or {}),
        'proxies=%r' % (proxies or {}),
        'method=%r' % method,
        'verify=%r' % verify,
        'timeout=%r' % timeout,
        'url=%r' % url,
    ]
    return 'requests.request(' + ','.join(parts) + ',)'


_req_repr = req_repr


def post(url, headers, body='{}', timeout=30):
    if TRACE:
        print(req_repr(data=body, files=None, proxies=None, headers=headers,
                       method='POST', verify=False, timeout=timeout, url=url))
    req = urllib.request.Request(url, data=(body.encode('utf-8') if isinstance(body, str) else body),
                                 headers=headers, method='POST')
    try:
        with _opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')
    except Exception as e:
        return -1, str(e)


_post = post


def ug_headers(token, device_id):
    headers = {'Authorization': 'Cloud-IDE-JWT ' + token, 'X-User-Region': 'CN',
               'User-Agent': UA, 'Content-Type': 'application/json'}
    if device_id:
        headers['x-device-id'] = device_id
    headers['x-device-type'] = platform.system() or 'Windows'
    headers['x-os-version'] = platform.version() or '10.0.19045'
    headers['x-app-version'] = IdeVersion
    brand = os.getenv('TRAE_DEVICE_BRAND', '').strip()
    if brand:
        headers['x-device-brand'] = brand
    return headers


def device_proof(path, refresh_token, keys, client_id=None, platform_code='IDE_PC'):
    ts = int(time.time())
    nonce = os.urandom(16).hex()
    canonical = '\n'.join(['POST', path, client_id or ClientID, refresh_token, str(ts), nonce])
    proof = {'Timestamp': ts, 'Nonce': nonce,
             'Signature': ec_sign(keys['privateKeyPem'], canonical.encode('utf-8'))}
    info = {'DeviceID': keys.get('DeviceID') or '', 'MachineID': keys.get('MachineID') or '',
            'PlatformCode': platform_code, 'DeviceType': 'PC',
            'DeviceName': (keys.get('DeviceName')
                           or os.getenv('TRAE_DEVICE_NAME', '').strip() or platform.node() or 'PC'),
            'DeviceModel': os.getenv('TRAE_DEVICE_MODEL', '').strip(),
            'ClientVersion': IdeVersion, 'DevicePublicKey': keys['publicKeyPem'],
            'DeviceBrand': os.getenv('TRAE_DEVICE_BRAND', '').strip(), 'DeviceCPU': '',
            'OSInfo': platform.system() or 'Windows', 'OSVersion': platform.release() or ''}
    return proof, info


def refresh(refresh_token, keys=None):
    if keys and keys.get('privateKeyPem') and keys.get('publicKeyPem'):
        path = '/trae/api/v3/oauth/ExchangeToken'
        last = None
        combos = [(ClientIDIde, 'IDE_PC')]
        for pair in ((ClientID, 'IDE_PC'), (ClientID, 'SOLO_PC')):
            if pair not in combos:
                combos.append(pair)
        for cid, pcode in combos:
            try:
                proof, info = device_proof(path, refresh_token, keys, cid, pcode)
            except Exception as e:
                return None, None, '设备签名失败（检查设备私钥）: %s' % e
            body = json.dumps({'ClientID': cid, 'ClientSecret': '', 'RefreshToken': refresh_token,
                               'DeviceInfo': info, 'DeviceProof': proof, 'IDEVersion': IdeVersion})
            status, text = _post(EP_EXCHANGE_PROOF, {'Content-Type': 'application/json',
                                                     'x-cloudide-token': ''}, body)
            if status < 400:
                break
            last = (status, text)
            if '10101' not in text and '20403' not in text:
                break
        else:
            status, text = last or (status, text)
        if status >= 400 or status < 0:
            # 设备证明与 token 绑定的设备不一致（20403）时，旧版接口不校验 DeviceProof，仍可续期
            st2, tx2 = exchange_legacy(refresh_token)
            if st2 < 400:
                status, text = st2, tx2
    else:
        body = json.dumps({'ClientID': ClientID, 'RefreshToken': refresh_token,
                           'ClientSecret': '-', 'UserID': ''})
        status, text = _post(EP_EXCHANGE, {'Content-Type': 'application/json',
                                           'Accept': 'application/json', 'User-Agent': UA}, body)
    if status >= 400 or status < 0:
        return None, None, 'refresh http=%s %s' % (status, explain_refresh_err(text))
    try:
        res = json.loads(text)['Result']
        return res.get('Token'), res.get('RefreshToken'), 'ok'
    except Exception as e:
        return None, None, 'parse refresh: %s %s' % (e, text[:200])


def exchange_legacy(refresh_token):
    """旧版无设备证明的 ExchangeToken：设备证明 20403 时的兜底续期路径。"""
    status, text = -1, 'no attempt'
    for cid in (ClientIDIde, ClientID):
        body = json.dumps({'ClientID': cid, 'RefreshToken': refresh_token,
                           'ClientSecret': '-', 'UserID': ''})
        status, text = _post(EP_EXCHANGE, {'Content-Type': 'application/json',
                                           'Accept': 'application/json', 'User-Agent': UA}, body)
        if status < 400:
            break
    return status, text


def explain_refresh_err(text):
    try:
        err = (json.loads(text).get('ResponseMetadata') or {}).get('Error') or {}
        code = err.get('Code')
        dirty = ((err.get('Data') or {}).get('__Message.error')) or err.get('Message') or ''
    except Exception:
        return text[:200]
    hint = {20101: 'refreshToken 已失效或被轮换掉了，请重新提取',
            10101: 'refreshToken 与客户端不匹配（可能被别处轮换过、或来自另一条产品线的客户端），请重新提取',
            20405: '服务端要求设备证明：请配置 TRAE_DEVICE_KEY_PEM / TRAE_DEVICE_PUB_PEM / TRAE_DEVICE_ID',
            20403: '设备与 token 不匹配：确认设备密钥是从签发该 token 的同一台机器导出的',
            }.get(code, '')
    return 'code=%s %s%s' % (code, dirty, ('（%s）' % hint) if hint else '')


_explain_refresh_err = explain_refresh_err


def jwt_uid(token):
    try:
        parts = token.split('.')
        pad = parts[1] + '=' * (-len(parts[1]) % 4)
        return str(json.loads(base64.urlsafe_b64decode(pad)).get('data', {}).get('id', ''))
    except Exception:
        return ''


def jwt_exp(token):
    try:
        parts = token.split('.')
        pad = parts[1] + '=' * (-len(parts[1]) % 4)
        return int(json.loads(base64.urlsafe_b64decode(pad)).get('exp', 0))
    except Exception:
        return 0


_jwt_uid = jwt_uid
_jwt_exp = jwt_exp


def _fmt_amount(v):
    try:
        return '{:,.2f}'.format(float(v))
    except Exception:
        return str(v)


_fmt = _fmt_amount


def pack_expiry(packs, now=None):
    """按到期时间汇总「仍有剩余」的积分包，返回最近一批及后续两批。

    Trae 的每个积分包（签到 100 分、月度登录 500 分等）都有独立的
    expire_time；usage.credits_amount 是该包已用掉的分数。
    """
    now = now or time.time()
    buckets = {}
    for p in packs or []:
        if not isinstance(p, dict):
            continue
        info = p.get('entitlement_base_info') or {}
        try:
            limit = float((info.get('quota') or {}).get('credits_limit') or 0)
        except Exception:
            continue
        if limit <= 0:
            continue
        used = (p.get('usage') or {}).get('credits_amount') or 0
        try:
            remain = max(limit - float(used), 0.0)
        except Exception:
            remain = 0.0
        exp = p.get('expire_time') or info.get('end_time') or 0
        try:
            exp = int(exp)
        except Exception:
            exp = 0
        if remain <= 0.0001 or exp <= now:
            continue
        buckets[exp] = buckets.get(exp, 0.0) + remain
    rows = sorted(buckets.items())
    if not rows:
        return None
    return {'ts': rows[0][0], 'amount': round(rows[0][1], 2),
            'next': [{'ts': t, 'amount': round(a, 2)} for t, a in rows[1:3]]}


_pack_expiry = pack_expiry


def api_message(b):
    """从响应里提取可读的错误信息（ResponseMetadata.Error 或 message）。"""
    try:
        err = (b.get('ResponseMetadata') or {}).get('Error') or {}
        msg = ((err.get('Data') or {}).get('__Message.error')) or err.get('Message') or b.get('message') or ''
        code = err.get('Code')
        if code and str(code) not in str(msg):
            msg = 'code=%s %s' % (code, msg)
        return str(msg).strip()
    except Exception:
        return ''


_api_message = api_message


def credits_summary(token, device_id, tries=3, detail=None, full=False):
    """查询积分；detail 非 None 时失败原因会写回 detail（status/text/parse）。

    full=True 时请求 full_data，签到脚本用 full=False 的轻量查询。
    """
    body = json.dumps({'require_usage': True, 'full_data': True} if full else {'require_usage': True})
    timeout = 30 if full else 15
    last = None
    for attempt in range(tries):
        status, text = _post(EP_ENTITLE, ug_headers(token, device_id), body, timeout)
        if status < 0:
            if detail is not None:
                detail.update(status=status, text=text)
            last = status, text
            time.sleep(4 + attempt * 4)
            continue
        try:
            b = json.loads(text)
        except Exception as e:
            if detail is not None:
                detail.update(status=status, text=text, parse=str(e))
            last = status, text
            time.sleep(4 + attempt * 4)
            continue
        root = b.get('data') if isinstance(b.get('data'), dict) else b
        us = root.get('usage_summary') or {}
        total = us.get('total_amount')
        used = us.get('consumed_amount')
        remain = round(total - used, 2) if (total is not None and used is not None) else None
        packs = root.get('user_entitlement_pack_list') or []
        if remain is None:
            try:
                acc, found = 0, False
                for p in packs:
                    limit = ((p.get('entitlement_base_info') or {}).get('quota') or {}).get('credits_limit') or 0
                    consumed = (p.get('usage') or {}).get('credits_amount') or 0
                    if limit > 0:
                        found = True
                        acc += max(limit - consumed, 0)
                remain = round(acc, 2) if found else None
            except Exception:
                remain = None
        return {'total': total, 'used': used, 'remain': remain,
                'code': b.get('code', root.get('code', -1)),
                'message': api_message(b), 'expire': pack_expiry(packs)}
    if last is not None and detail is not None:
        detail.setdefault('status', last[0])
    return None


def token_ok(token, device_id):
    r = credits_summary(token, device_id, tries=1)
    if r is None:
        return True
    return r.get('code') not in AUTH_FAIL_CODES


def send_webhook(url, text, timeout=15):
    """发送企业微信机器人文本消息，返回 HTTP 状态码（失败返回 None）。"""
    if not url:
        return None
    try:
        payload = json.dumps({'msgtype': 'text', 'text': {'content': text}},
                             ensure_ascii=False).encode('utf-8')
        req = urllib.request.Request(url, data=payload,
                                     headers={'Content-Type': 'application/json; charset=utf-8'},
                                     method='POST')
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status
    except Exception:
        return None
