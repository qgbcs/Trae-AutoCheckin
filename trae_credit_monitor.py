#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Trae CreditMonitor · Trae 积分余额监控
────────────────────────────────────────────────────────────
只读脚本：查询每个账号的积分「已用 / 剩余 / 最近过期」，推送到企业微信机器人。
账号来源优先读脚本同目录 !trae.json，存在即忽略环境变量账号配置。

📦 环境变量
QYWX_TOKEN               企业微信机器人 key（可选，也兼容 WECHAT_WEBHOOK）
TRAE_TOKEN_CACHE         缓存文件路径（可选）
TRAE_ACCOUNT_DIR         账号 JSON 目录（可选，回写轮换后的 refreshToken）
TRAE_DEVICE_KEY_PEM      设备 ECDSA 私钥
TRAE_DEVICE_PUB_PEM      设备 ECDSA 公钥
TRAE_MACHINE_ID          设备 MachineID
TRAE_DEVICE_ID           设备号
TRAE_CLIENT_ID           客户端 ID 覆盖
TRAE_STORAGE_PATH        storage.json 路径覆盖
TRAE_ACCOUNTS / TRAE_REFRESH_TOKEN[_N]  （!trae.json 不存在时使用）
TRAE_ONLY                只查部分账号
"""

import base64, datetime, hashlib, json, os, platform, sys, time, urllib.request, urllib.error

UgHost = 'https://api.trae.cn'
OAuthHost = 'https://api.trae.com.cn'
ClientID = 'en1oxy7wnw8j9n'
ClientIDIde = os.getenv('TRAE_CLIENT_ID', '').strip() or 'ono9krqynydwx5'
EP_EXCHANGE = OAuthHost + '/cloudide/api/v3/trae/oauth/ExchangeToken'
EP_EXCHANGE_PROOF = UgHost + '/trae/api/v3/oauth/ExchangeToken'
EP_ENTITLE = UgHost + '/trae/api/v2/pay/user_current_entitlement_list'
UA = 'Trae/1.0'
IdeVersion = '1.107.1'
AUTH_FAIL_CODES = (1001, 1002)

# ══════════════════ token 状态（唯一来源 !trae.json） ══════════════════
HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(HERE, '!trae.json')


def _read_local_json():
    """读 !trae.json，返回 (data, items)；缺失/损坏/结构不认识时返回 (None, [])。"""
    try:
        with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except Exception:
        return None, []
    if isinstance(data, dict):
        items = data.get('accounts')
        if isinstance(items, list):
            return data, items
        return data, [data]
    if isinstance(data, list):
        return data, data
    return None, []


def _remark_of(a, create=False):
    rem = a.get('remark')
    if isinstance(rem, dict):
        return rem
    if create:
        rem = {}
        a['remark'] = rem
        return rem
    return {}


def _bj_text(ts):
    """epoch 秒 → 北京时间 YYYY-MM-DD HH:MM:SS（remark.tokenExpiresAt 的格式）。"""
    try:
        return datetime.datetime.fromtimestamp(
            int(ts), datetime.timezone(datetime.timedelta(hours=8))).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return ''


def _bj_epoch(text):
    try:
        dt = datetime.datetime.strptime(str(text), '%Y-%m-%d %H:%M:%S')
        return int(dt.replace(tzinfo=datetime.timezone(datetime.timedelta(hours=8))).timestamp())
    except Exception:
        return 0


def load_cache():
    """uid → {accessToken, refreshToken, expiresAt, updatedAt}，只从 !trae.json 的账号还原。"""
    cache = {}
    _, items = _read_local_json()
    for a in items:
        if not isinstance(a, dict):
            continue
        uid = str(a.get('uid') or '').strip()
        if not uid:
            continue
        cred = a.get('credential') if isinstance(a.get('credential'), dict) else a
        rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
        at = str(cred.get('accessToken') or '')
        rt = str(cred.get('refreshToken') or '')
        if not (at and rt):
            continue
        try:
            upd = int(rem.get('tokenUpdatedAt') or 0)
        except Exception:
            upd = 0
        cache[uid] = {'accessToken': at, 'refreshToken': rt,
                      'expiresAt': _jwt_exp(at) or _bj_epoch(rem.get('tokenExpiresAt')),
                      'updatedAt': upd}
    return cache


def save_cache(cache):
    """把 token 写回 !trae.json（只动 credential 与 remark.tokenExpiresAt/tokenUpdatedAt）。"""
    if not isinstance(cache, dict) or not cache:
        return False
    data, items = _read_local_json()
    if data is None:
        return False
    v2 = isinstance(data, dict) and isinstance(data.get('accounts'), list)
    changed = False
    for a in items:
        if not isinstance(a, dict):
            continue
        uid = str(a.get('uid') or '').strip()
        rec = cache.get(uid) if uid else None
        if not isinstance(rec, dict) or not rec.get('accessToken'):
            continue
        node = a.get('credential') if v2 else a
        if not isinstance(node, dict):
            if not v2:
                continue
            node = {}
            a['credential'] = node
        at = str(rec['accessToken'])
        rt = str(rec.get('refreshToken') or '')
        if node.get('accessToken') != at:
            node['accessToken'] = at
            changed = True
        if rt and node.get('refreshToken') != rt:
            node['refreshToken'] = rt
            changed = True
        rem = _remark_of(a, create=True)
        info = _LOCAL_IDE.get(uid) or {}
        nm = str(info.get('name') or '').strip()
        if nm and rem.get('name') != nm:
            rem['name'] = nm
            changed = True
        ph = str(info.get('phone') or '').strip()
        if ph and rem.get('phone') != ph:
            rem['phone'] = ph
            changed = True
        exp = int(rec.get('expiresAt') or 0)
        if exp:
            txt = _bj_text(exp)
            if txt and rem.get('tokenExpiresAt') != txt:
                rem['tokenExpiresAt'] = txt
                changed = True
        upd = int(rec.get('updatedAt') or 0)
        if upd and rem.get('tokenUpdatedAt') != upd:
            rem['tokenUpdatedAt'] = upd
            changed = True
    if not changed:
        return False
    try:
        tmp = CONFIG_FILE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, CONFIG_FILE)
        return True
    except Exception as e:
        print('⚠️  [缓存] 写入失败:', e)
        return False


# ══════════════════ HTTP ══════════════════
def _post(url, headers, body=''):
    req = urllib.request.Request(url, data=body.encode('utf-8'), headers=headers, method='POST')
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read().decode('utf-8', errors='replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', errors='replace')
    except Exception as e:
        return -1, str(e)


def ug_headers(token, device_id):
    return {'Authorization': 'Cloud-IDE-JWT ' + token, 'X-User-Region': 'cn', 'x-device-id': device_id,
            'User-Agent': 'TraeCreditMonitor/1.0', 'Content-Type': 'application/json'}


# ══════════════════ 设备证明（纯标准库 ECDSA P-256） ══════════════════
P256_P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_A = P256_P - 3
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
P256_GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
P256_GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5


def _der_tlv(buf, i):
    tag = buf[i]; i += 1
    ln = buf[i]; i += 1
    if ln & 0x80:
        n = ln & 0x7f
        ln = int.from_bytes(buf[i:i + n], 'big'); i += n
    return tag, buf[i:i + ln], i + ln


def _pem_der(pem):
    body = ''.join(l.strip() for l in pem.splitlines() if '---' not in l)
    return base64.b64decode(body)


def ec_private_scalar(pem):
    der = _pem_der(pem)
    try:
        _, body, _ = _der_tlv(der, 0)
        i = 0
        _, _, i = _der_tlv(body, i)
        _, _, i = _der_tlv(body, i)
        _, octs, i = _der_tlv(body, i)
        _, inner, _ = _der_tlv(octs, 0)
        j = 0
        _, _, j = _der_tlv(inner, j)
        _, d, j = _der_tlv(inner, j)
        return int.from_bytes(d, 'big')
    except Exception:
        _, body, _ = _der_tlv(der, 0)
        i = 0
        _, _, i = _der_tlv(body, i)
        _, d, i = _der_tlv(body, i)
        return int.from_bytes(d, 'big')


def _ec_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P256_P == 0: return None
    if p1 == p2:
        lam = (3 * x1 * x1 + P256_A) * pow(2 * y1, -1, P256_P) % P256_P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P256_P) % P256_P
    x3 = (lam * lam - x1 - x2) % P256_P
    return x3, (lam * (x1 - x3) - y1) % P256_P


def _ec_mul(k, pt):
    r = None
    while k:
        if k & 1: r = _ec_add(r, pt)
        pt = _ec_add(pt, pt)
        k >>= 1
    return r


def _der_sig(r, s):
    def enc(x):
        b = x.to_bytes(32, 'big').lstrip(b'\x00') or b'\x00'
        if b[0] & 0x80: b = b'\x00' + b
        return b'\x02' + bytes([len(b)]) + b
    body = enc(r) + enc(s)
    return b'\x30' + bytes([len(body)]) + body


def ec_sign(pem, data):
    d = ec_private_scalar(pem)
    z = int.from_bytes(hashlib.sha256(data).digest(), 'big')
    while True:
        k = int.from_bytes(os.urandom(32), 'big') % (P256_N - 1) + 1
        x1, _ = _ec_mul(k, (P256_GX, P256_GY))
        r = x1 % P256_N
        if r == 0: continue
        s = (pow(k, -1, P256_N) * (z + r * d)) % P256_N
        if s == 0: continue
        if s > P256_N // 2: s = P256_N - s
        return base64.b64encode(_der_sig(r, s)).decode('ascii')


def norm_pem(v):
    v = (v or '').strip()
    if '\\n' in v and '\n' not in v:
        v = v.replace('\\n', '\n')
    return v


def env_device_keys():
    priv = norm_pem(os.getenv('TRAE_DEVICE_KEY_PEM', ''))
    pub = norm_pem(os.getenv('TRAE_DEVICE_PUB_PEM', ''))
    did = os.getenv('TRAE_DEVICE_ID', '').strip()
    mid = os.getenv('TRAE_MACHINE_ID', '').strip()
    if priv and pub and did:
        return {'DeviceID': did, 'privateKeyPem': priv, 'publicKeyPem': pub, 'MachineID': mid}
    return None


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


# ══════════════════ Token ══════════════════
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
                return None, None, '设备签名失败: %s' % e
            body = json.dumps({'ClientID': cid, 'ClientSecret': '', 'RefreshToken': refresh_token,
                               'DeviceInfo': info, 'DeviceProof': proof, 'IDEVersion': IdeVersion})
            status, text = _post(EP_EXCHANGE_PROOF, {'Content-Type': 'application/json', 'x-cloudide-token': ''}, body)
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
        body = json.dumps({'ClientID': ClientID, 'RefreshToken': refresh_token, 'ClientSecret': '-', 'UserID': ''})
        status, text = _post(EP_EXCHANGE, {'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': UA}, body)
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
        body = json.dumps({'ClientID': cid, 'RefreshToken': refresh_token, 'ClientSecret': '-', 'UserID': ''})
        status, text = _post(EP_EXCHANGE, {'Content-Type': 'application/json', 'Accept': 'application/json', 'User-Agent': UA}, body)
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
            10101: 'refreshToken 与客户端不匹配，请重新提取',
            20405: '需设备证明：请配置 TRAE_DEVICE_KEY_PEM / TRAE_DEVICE_PUB_PEM / TRAE_DEVICE_ID',
            20403: '设备与 token 不匹配：确认设备密钥来自签发该 token 的同一台机器'}.get(code, '')
    return 'code=%s %s%s' % (code, dirty, ('（%s）' % hint) if hint else '')


def _jwt_exp(token):
    try:
        parts = token.split('.')
        pad = parts[1] + '=' * (-len(parts[1]) % 4)
        return int(json.loads(base64.urlsafe_b64decode(pad)).get('exp', 0))
    except Exception:
        return 0


def _jwt_uid(token):
    try:
        parts = token.split('.')
        pad = parts[1] + '=' * (-len(parts[1]) % 4)
        return str(json.loads(base64.urlsafe_b64decode(pad)).get('data', {}).get('id', ''))
    except Exception:
        return ''


def stable_device_id(seed):
    h = hashlib.md5(('trae:' + seed).encode('utf-8')).hexdigest()
    return str(int(h[:15], 16))[:16].rjust(16, '0')


def acct_name(a, fallback=''):
    """统一展示名：remark.name；没有就显示 {uid:数字}；remark 里有手机号则追加在用户名后。"""
    rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
    n = str(rem.get('name') or '').strip()
    if n:
        base = n
    else:
        uid = str(a.get('uid') or '').strip()
        base = '{uid:%s}' % uid if uid else (fallback or '账号')
    phone = str(rem.get('phone') or rem.get('phoneMasked') or '').strip()
    return '%s %s' % (base, phone) if phone else base


def local_device_id():
    try:
        home = os.path.expanduser('~')
        names = ('Trae CN', 'TRAE SOLO CN', 'TRAE SOLO', 'Trae')
        sub = ('User', 'globalStorage', 'storage.json')
        base = os.environ.get('APPDATA') or os.path.join(home, 'AppData', 'Roaming')
        cands = [os.path.join(base, n, *sub) for n in names]
        cands += [os.path.join(home, 'Library', 'Application Support', n, *sub) for n in names]
        cands += [os.path.join(home, '.config', n, *sub) for n in ('trae', 'trae-cn')]
        env = os.environ.get('TRAE_STORAGE_PATH', '').strip()
        if env: cands.insert(0, env)
        for p in cands:
            if not os.path.isfile(p): continue
            with open(p, encoding='utf-8') as fh:
                s = json.load(fh)
            for k, v in s.items():
                if k.startswith('iCubeAuthInfo://icube-dc:'):
                    d = k[len('iCubeAuthInfo://icube-dc:'):].strip()
                    if d.isdigit() and 12 <= len(d) <= 20:
                        return d
                elif k.rstrip(':') == 'iCubeAuthInfo://icube-dc':
                    d = str(v).strip()
                    if d.isdigit() and 12 <= len(d) <= 20:
                        return d
    except Exception:
        pass
    return ''


def persist_refresh_token(uid, new_rt, seed_rt):
    d = os.environ.get('TRAE_ACCOUNT_DIR', '').strip()
    if not d or not os.path.isdir(d):
        return
    for fn in os.listdir(d):
        if not fn.endswith('.json'): continue
        p = os.path.join(d, fn)
        try:
            o = json.load(open(p, encoding='utf-8'))
        except Exception:
            continue
        a = o.get('auth') or {}
        fuid = str((o.get('account') or {}).get('uid') or '')
        hit = (uid and fuid == uid) or ((not uid) and a.get('refreshToken') == seed_rt)
        if hit:
            if a.get('refreshToken') != new_rt:
                a['refreshToken'] = new_rt
                o['auth'] = a
                try:
                    json.dump(o, open(p, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
                    print('  💾 [续期] %s 的 refreshToken 已回写' % fn)
                except Exception as e:
                    print('  ⚠️  [续期] 回写失败:', e)
            return


def _lookup_cache(cache, key, uid, at_env):
    """按 uid 优先取缓存记录，兼容旧的“序号键”缓存。
    签到脚本用 uid 作缓存键，本脚本以前用序号（1/2），导致同一份缓存互相看不到。"""
    ent = cache.get(key) or cache.get(uid) or {}
    if ent:
        return ent, key if key in cache else uid
    targets = {u for u in (uid, _jwt_uid(at_env)) if u}
    best, best_key, best_exp = {}, None, -1
    for k, rec in cache.items():
        if not isinstance(rec, dict):
            continue
        ru = _jwt_uid(rec.get('accessToken') or '')
        if ru and ru in targets and int(rec.get('expiresAt') or 0) > best_exp:
            best, best_key, best_exp = rec, k, int(rec.get('expiresAt') or 0)
    return best, best_key


def persist_local_json(uid, new_at, new_rt, seed_rt=''):
    """把轮换后的 token 写回脚本同目录的 !trae.json（与 save_cache 同一套写入）。"""
    uid = (uid or '').strip()
    if not (uid and new_at):
        return
    # 文件里已经是同一对 token 且到期时间一致时不再写盘（避免每轮刷新时间戳）
    exp = _jwt_exp(new_at)
    same = False
    _, items = _read_local_json()
    for a in items:
        if isinstance(a, dict) and str(a.get('uid') or '').strip() == uid:
            cred = a.get('credential') if isinstance(a.get('credential'), dict) else a
            rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
            same = cred.get('accessToken') == new_at and (not new_rt or cred.get('refreshToken') == new_rt)
            if same and _bj_text(exp) == str(rem.get('tokenExpiresAt') or ''):
                return
            break
    if save_cache({uid: {'accessToken': new_at, 'refreshToken': new_rt or '',
                         'expiresAt': exp, 'updatedAt': 0 if same else int(time.time())}}):
        print('  💾 [续期] !trae.json 中 %s 的 token 已回写' % uid)


def get_token(idx, rt_env, did_env, cache, force_refresh=False, keys=None, at_env='', uid=''):
    # 优先使用显式传入的设备号（!trae.json 的 DeviceID / TRAE_DEVICE_ID）
    did = did_env or local_device_id() or stable_device_id(rt_env)
    uid = (uid or _jwt_uid(at_env) or '').strip()
    ent, found_key = _lookup_cache(cache, str(idx), uid, at_env)
    key = uid or found_key or str(idx)
    at = ent.get('accessToken')
    rt_cache = ent.get('refreshToken')
    exp = ent.get('expiresAt') or 0
    at_use, rt_use, exp_use = at, (rt_cache or rt_env), exp
    if at_env:
        e_env = _jwt_exp(at_env)
        if e_env > exp_use:
            at_use, rt_use, exp_use = at_env, rt_env, e_env
    if at_use and not force_refresh:
        if exp_use and exp_use - 60 > time.time():
            return at_use, did, rt_use, None
        if token_ok(at_use, did):
            real_exp = _jwt_exp(at_use)
            if real_exp and real_exp != exp_use:
                cache[key] = {'accessToken': at_use, 'refreshToken': rt_use, 'expiresAt': real_exp, 'updatedAt': int(time.time())}
            return at_use, did, rt_use, None
    cands = []
    for c in (rt_cache, rt_env):
        if c and c not in cands:
            cands.append(c)
    last = 'no refreshToken'
    keys = keys or env_device_keys()
    for rt in cands:
        new_at, new_rt, msg = refresh(rt, keys)
        if new_at:
            new_rt = new_rt or rt
            cache[key] = {'accessToken': new_at, 'refreshToken': new_rt, 'expiresAt': _jwt_exp(new_at) or 0, 'updatedAt': int(time.time())}
            persist_refresh_token(_jwt_uid(new_at), new_rt, rt)
            persist_local_json(_jwt_uid(new_at), new_at, new_rt, rt)
            return new_at, did, new_rt, None
        last = msg
    return None, did, (rt_cache or rt_env), last


# ══════════════════ 积分接口 ══════════════════
def _fmt_amount(v):
    try:
        return '{:,.2f}'.format(float(v))
    except Exception:
        return str(v)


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


def fmt_expire(ts, amount=None):
    """时间戳 → 北京时间 + 剩余天数。"""
    try:
        ts = int(ts)
    except Exception:
        return ''
    left = ts - time.time()
    if left <= 0:
        return ''
    dt = datetime.datetime.fromtimestamp(ts, datetime.timezone(datetime.timedelta(hours=8)))
    if left >= 86400:
        left_s = '%d 天后' % (left // 86400)
    elif left >= 3600:
        left_s = '%d 小时后' % (left // 3600)
    else:
        left_s = '不到 1 小时'
    s = dt.strftime('%Y-%m-%d %H:%M')
    if amount is not None:
        s += '（%s 积分，%s）' % (_fmt_amount(amount), left_s)
    return s


def credits_summary(token, device_id, tries=3, detail=None):
    """detail 非 None 时，失败原因会写回 detail（status/text/parse），供调用方输出详情。"""
    for attempt in range(tries):
        status, text = _post(EP_ENTITLE, ug_headers(token, device_id), json.dumps({'require_usage': True, 'full_data': True}))
        if status < 0:
            if detail is not None:
                detail.update(status=status, text=text)
            time.sleep(4 + attempt * 4); continue
        try:
            b = json.loads(text)
        except Exception as e:
            if detail is not None:
                detail.update(status=status, text=text, parse=str(e))
            time.sleep(4 + attempt * 4); continue
        s = b.get('usage_summary', {})
        total = s.get('total_amount')
        used = s.get('consumed_amount')
        remain = round(total - used, 2) if (total is not None and used is not None) else None
        return {'total': total, 'used': used, 'remain': remain, 'code': b.get('code', -1),
                'message': _api_message(b),
                'expire': pack_expiry(b.get('user_entitlement_pack_list'))}
    return None


def _api_message(b):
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


def token_ok(token, device_id):
    r = credits_summary(token, device_id, tries=1)
    if r is None:
        return True
    return r.get('code') not in AUTH_FAIL_CODES


# ══════════════════ 推送 ══════════════════
def notify(url, text):
    if not url:
        return None
    try:
        payload = json.dumps({'msgtype': 'text', 'text': {'content': text}}, ensure_ascii=False).encode('utf-8')
        req = urllib.request.Request(url, data=payload, headers={'Content-Type': 'application/json; charset=utf-8'}, method='POST')
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status
    except Exception:
        return None


def bj_now():
    return datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=8)


def bj():
    return bj_now().strftime('%Y-%m-%d %H:%M:%S')


# ══════════════════ 账号选择 ══════════════════
_LOCAL_IDE = {}  # uid → {'name','phone'}，来自本机 Trae 客户端当前登录态


def _local_ide_credential():
    """读本机 Trae 客户端当前登录态（storage.json 解密）。

    客户端刷新 token 时会轮换 refreshToken，!trae.json 里的副本随之失效（20101）。
    以客户端为准，查询结果才能和 IDE 界面显示一致；任何异常都返回 None，不影响主流程。
    """
    try:
        import trae_remote_creds as _rc
        blob = _rc.local_blob()
        plain, _ = _rc.dec_storage((blob.get('cloudide') or '').strip())
        o = json.loads(plain)
        at = str(o.get('token') or '').strip()
        rt = str(o.get('refreshToken') or '').strip()
        uid = str(o.get('userId') or '').strip()
        if not (at and uid):
            return None
        acct = o.get('account') if isinstance(o.get('account'), dict) else {}
        did = str(blob.get('DeviceID') or '').strip()
        keys = None
        if did and blob.get('device'):
            try:
                dev = json.loads(_rc.dec_storage(blob['device'].strip())[0])
                priv = norm_pem(dev.get('privateKeyPEM') or '')
                pub = norm_pem(dev.get('publicKeyPEM') or '')
                if priv and pub:
                    keys = {'DeviceID': did, 'privateKeyPem': priv, 'publicKeyPem': pub,
                            'MachineID': str(blob.get('MachineID') or '').strip()}
            except Exception:
                keys = None
        return {'uid': uid, 'accessToken': at, 'refreshToken': rt, 'DeviceID': did, 'keys': keys,
                'name': str(acct.get('username') or '').strip(),
                'phone': str(acct.get('nonPlainTextMobile') or '').strip(),
                'storage': str(blob.get('storage') or '')}
    except Exception:
        return None


def _merge_local_ide(accounts):
    """用本机客户端的实时 token/用户名覆盖 !trae.json 里的同名账号；没有则追加。"""
    loc = _local_ide_credential()
    if not loc:
        return accounts
    uid = loc['uid']
    base = loc['name'] or '{uid:%s}' % uid
    label = '%s %s' % (base, loc['phone']) if loc['phone'] else base
    _LOCAL_IDE[uid] = {'name': loc['name'], 'phone': loc['phone']}
    for i, (idx, rt, did, _label, keys, at_env, auid) in enumerate(accounts):
        if auid == uid or (not auid and _jwt_uid(at_env) == uid):
            accounts[i] = (idx, loc['refreshToken'] or rt, loc['DeviceID'] or did, label,
                           loc['keys'] or keys, loc['accessToken'], uid)
            print('🖥️  [本机] %s 使用 Trae 客户端当前登录态' % label)
            return accounts
    accounts.append((len(accounts) + 1, loc['refreshToken'], loc['DeviceID'], label,
                     loc['keys'], loc['accessToken'], uid))
    print('🖥️  [本机] 追加 Trae 客户端当前登录账号 %s' % label)
    return accounts


def _accounts_from_local_json():
    """读取脚本同目录的 !trae.json；不存在或不可用返回 None。
    兼容 v2：{"machines":{...},"accounts":[{uid,machine,credential,device,remark}]}。"""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '!trae.json')
    if not os.path.isfile(path):
        return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except Exception as e:
        print('⚠️  读取 !trae.json 失败: %s' % e)
        return None
    if isinstance(data, dict):
        data = data['accounts'] if isinstance(data.get('accounts'), list) else [data]
    accounts = []
    for i, a in enumerate(data):
        if not isinstance(a, dict):
            continue
        if isinstance(a.get('credential'), dict) or isinstance(a.get('device'), dict):
            flat = dict(a)
            flat.pop('credential', None)
            flat.pop('device', None)
            flat.update({k: v for k, v in (a.get('credential') or {}).items() if v})
            flat.update({k: v for k, v in (a.get('device') or {}).items() if v})
            a = flat
        rt = (a.get('refreshToken') or '').strip()
        if not rt:
            continue
        idx = i + 1
        label = acct_name(a, '账号%d' % idx)
        did = (a.get('DeviceID') or '').strip()
        at = (a.get('accessToken') or '').strip()
        uid = str(a.get('uid') or '').strip()
        # 每个账号若自带设备密钥，也可用
        priv = norm_pem(a.get('deviceKeyPem', ''))
        pub = norm_pem(a.get('devicePubPem', ''))
        keys = None
        if priv and pub and did:
            keys = {'DeviceID': did, 'privateKeyPem': priv, 'publicKeyPem': pub,
                    'MachineID': (a.get('MachineID') or '').strip(),
                    'DeviceName': (a.get('DeviceName') or '').strip()}
        accounts.append((idx, rt, did, label, keys, at, uid))
    if not accounts:
        print('⚠️  !trae.json 中无可用 refreshToken，尝试本机 Trae 登录态')
        return _merge_local_ide([]) or None
    print('📁 检测到同目录 !trae.json，共 %d 个账号（已忽略环境变量账号配置）' % len(accounts))
    return _merge_local_ide(accounts)


def load_accounts():
    """账号来源优先级：
       ① 脚本同目录 !trae.json（存在即生效，忽略环境变量里的账号配置）
       ② TRAE_ACCOUNTS
       ③ TRAE_REFRESH_TOKEN[_2~_N]
    """
    local = _accounts_from_local_json()
    if local:
        return local

    local_ide = _merge_local_ide([])
    if local_ide:
        print('🖥️  未找到 !trae.json，使用本机 Trae 登录态（%d 个账号）' % len(local_ide))
        return local_ide

    raw = os.environ.get('TRAE_ACCOUNTS', '').strip()
    if raw:
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        only = os.environ.get('TRAE_ONLY', '').strip()
        accounts = []
        for i, a in enumerate(data):
            rt = a.get('refreshToken', '').strip()
            if not rt:
                continue
            idx = i + 1
            label = acct_name(a, '账号%d' % idx)
            if only and only not in (str(idx), str(a.get('uid', '')), label):
                continue
            priv = norm_pem(a.get('deviceKeyPem', ''))
            pub = norm_pem(a.get('devicePubPem', ''))
            did = a.get('DeviceID', '').strip()
            keys = None
            if priv and pub and did:
                keys = {'DeviceID': did, 'privateKeyPem': priv, 'publicKeyPem': pub,
                        'MachineID': (a.get('MachineID') or '').strip()}
            accounts.append((idx, rt, did, label, keys, (a.get('accessToken') or '').strip(),
                             str(a.get('uid') or '').strip()))
        if accounts:
            return accounts

    only = os.environ.get('TRAE_ONLY', '').strip()
    accounts = []
    for i in range(1, 10):
        name = 'TRAE_REFRESH_TOKEN' if i == 1 else 'TRAE_REFRESH_TOKEN_%d' % i
        rt = os.environ.get(name, '').strip()
        if not rt:
            continue
        did = os.environ.get('TRAE_DEVICE_ID' if i == 1 else 'TRAE_DEVICE_ID_%d' % i, '').strip()
        uid = os.environ.get('TRAE_UID' if i == 1 else 'TRAE_UID_%d' % i, '').strip()
        label = acct_name({'uid': uid}, '账号%d' % i)
        if only and only not in (str(i), uid, label):
            continue
        accounts.append((i, rt, did, label, None, '', uid))
    return accounts


def iter_accts():
    for idx, rt, did, label, keys, at_env, uid in load_accounts():
        yield idx, rt, did, label, keys, at_env, uid


def main():
    accts = list(iter_accts())
    if not accts:
        print('❌ 未找到账号配置（!trae.json / TRAE_ACCOUNTS / TRAE_REFRESH_TOKEN）')
        sys.exit(1)
    webhook = os.environ.get('QYWX_TOKEN') or os.environ.get('WECHAT_WEBHOOK') or ''
    if webhook and 'key=' in webhook:
        webhook = webhook.split('key=')[-1].strip()
    if webhook:
        webhook = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=' + webhook
    cache = load_cache()
    ok, fail = [], []
    out = ['📊 Trae 积分监控', '🕒 ' + bj()]
    for i, (idx, rt, did, label, keys, at_env, uid) in enumerate(accts):
        name = label if label else '账号%d' % idx
        token, did, new_rt, err = get_token(idx, rt, did, cache, keys=keys, at_env=at_env, uid=uid)
        if not token:
            print('❌ [%s] 凭证续期失败: %s' % (name, err))
            fail.append(name + ' 凭证续期失败'); out.append('❌ %s：凭证续期失败' % name); continue
        if uid:
            # 实际使用的 token 若比 !trae.json 里的新（来自缓存），顺手把文件同步成同一条链
            persist_local_json(uid, token, new_rt or '')
        detail = {}
        cs = credits_summary(token, did, detail=detail)
        if cs and cs.get('code') in AUTH_FAIL_CODES:
            print('🔑 [刷新] %s 查询返回 code=%s，尝试续期 ...' % (name, cs.get('code')))
            token, did, new_rt, err = get_token(idx, rt, did, cache, force_refresh=True, keys=keys, at_env=at_env, uid=uid)
            detail = {}
            cs = credits_summary(token, did, detail=detail) if token else None
            if not token:
                reason = 'token 已失效，续期失败：%s' % err
            else:
                reason = '续期后仍查询失败'
        else:
            reason = '查询失败'
        if not cs or cs.get('total') is None:
            if cs is not None:
                if cs.get('code') in AUTH_FAIL_CODES:
                    reason = '鉴权失败 code=%s：%s' % (cs.get('code'), cs.get('message') or 'token 被服务端拒绝，需重新登录')
                else:
                    reason = '接口返回异常 code=%s：%s' % (cs.get('code'), cs.get('message') or '无 usage_summary')
            elif detail.get('status') is not None and detail.get('status') < 0:
                reason = '网络错误：%s' % str(detail.get('text') or '')[:160]
            elif detail.get('parse'):
                reason = '响应解析失败：%s，原文 %s' % (detail.get('parse'), str(detail.get('text') or '')[:160])
            print('❌ [%s] 查询失败: %s' % (name, reason))
            fail.append('%s 查询失败' % name); out.append('❌ %s：查询失败（%s）' % (name, reason)); continue
        line = '%s：已用 %s · 剩余 %s' % (name, cs.get('used'), cs.get('remain'))
        exp = cs.get('expire')
        if exp:
            line += ' · 最近过期 %s' % fmt_expire(exp.get('ts'), exp.get('amount'))
        print('💰 ' + line)
        out.append('💰 ' + line)
        ok.append(name)
        if i < len(accts) - 1:
            time.sleep(3)
    save_cache(cache)
    if webhook and (ok or fail):
        st = notify(webhook, '\n'.join(out))
        print('📤 推送状态:', st)
    hard = [n for n in fail if '凭证续期失败' in n]
    if hard:
        sys.exit(1)
    print('🏁 全部完成')


if __name__ == '__main__':
    main()