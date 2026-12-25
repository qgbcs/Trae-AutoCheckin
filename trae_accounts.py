# -*- coding: utf-8 -*-
"""账号层：!trae.json 读写、账号归一化、设备身份、token 缓存与续期。

统一了原先 trae_checkin.py 与 trae_credit_monitor.py 各自维护的两套实现：
两边加载出来的账号结构、设备号规则、续期与回写行为都以本模块为准。
"""

import calendar
import glob
import hashlib
import json
import os
import re
import sys
import time

import trae_api as api
from trae_crypto import decrypt_storage_value, norm_pem

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(HERE, '!trae.json')
LOCAL_ACCOUNTS_FILE = CONFIG_FILE


# ══════════════════ 时间 ══════════════════
def bj_now():
    return time.gmtime(time.time() + 8 * 3600)


def bj():
    return time.strftime('%Y-%m-%d %H:%M:%S', bj_now())


def today_str():
    return time.strftime('%Y-%m-%d', bj_now())


def bj_text(ts):
    """epoch 秒 → 北京时间 YYYY-MM-DD HH:MM:SS（与 remark.tokenExpiresAt 同格式）。"""
    try:
        return time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(int(ts) + 8 * 3600))
    except Exception:
        return ''


def bj_epoch(text):
    """北京时间 YYYY-MM-DD HH:MM:SS → epoch 秒；解析不了返回 0。"""
    try:
        return int(calendar.timegm(time.strptime(str(text), '%Y-%m-%d %H:%M:%S'))) - 8 * 3600
    except Exception:
        return 0


# ══════════════════ !trae.json 读写 ══════════════════
def read_local_json():
    """读 !trae.json，返回 (data, items)；缺失/损坏/结构不认识时返回 (None, [])。"""
    try:
        with open(LOCAL_ACCOUNTS_FILE, 'r', encoding='utf-8') as fh:
            data = json.load(fh)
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


def remark_of(a, create=False):
    rem = a.get('remark')
    if isinstance(rem, dict):
        return rem
    if create:
        rem = {}
        a['remark'] = rem
        return rem
    return {}


_SKIP_VALUES = ('1', 'true', 'yes', 'on', 'skip', '忽略', '禁用')


def is_skipped(a):
    """账号级忽略标记：顶层或 remark 内的 skip / disabled / ignore，真值即本轮跳过。"""
    if not isinstance(a, dict):
        return False
    rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
    for src in (a, rem):
        for k in ('skip', 'disabled', 'ignore'):
            v = src.get(k)
            if v is True:
                return True
            if isinstance(v, str) and v.strip().lower() in _SKIP_VALUES:
                return True
    return False


def skipped_uids():
    """!trae.json 中已标记忽略的 uid 集合。"""
    _, items = read_local_json()
    return {str(a.get('uid') or '').strip() for a in items
            if isinstance(a, dict) and str(a.get('uid') or '').strip() and is_skipped(a)}


def find_item(items, key):
    key = str(key or '').strip()
    if not key:
        return None
    for a in items:
        if not isinstance(a, dict):
            continue
        if str(a.get('uid') or '').strip() == key:
            return a
        rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
        if str(rem.get('name') or '').strip() == key:
            return a
    return None


def update_local_json(key, mutate):
    """按 uid 定位账号 → 就地修改 → tmp+os.replace 原子写回；任何异常只降级。"""
    data, items = read_local_json()
    if data is None:
        print('[!]  [!trae.json] 不可读，本次状态不回写', file=sys.stderr)
        return False
    v2 = isinstance(data, dict) and isinstance(data.get('accounts'), list)
    a = find_item(items, key)
    if a is None:
        print('[!]  [!trae.json] 未找到账号 %s，本次状态不回写' % key, file=sys.stderr)
        return False
    try:
        mutate(a, v2)
        tmp = LOCAL_ACCOUNTS_FILE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, LOCAL_ACCOUNTS_FILE)
        return True
    except Exception as e:
        print('[!]  [!trae.json] 写入失败: %s' % e, file=sys.stderr)
        return False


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


def acct_key(acc):
    return (str(acc.get('uid') or '').strip()
            or str(acc.get('_name') or '').strip()
            or 'default')


# ══════════════════ 设备身份 ══════════════════
def normalize_mac(mac):
    """把任意 hex 串规范成 6 字节 MAC（与 trae_sms_login.py 同一算法）。

    只保留 hex 字符，不足 12 位末尾补 0，超长取前 12 位，输出小写冒号格式。
    """
    hexs = ''.join(c for c in str(mac or '').lower() if c in '0123456789abcdef')
    if not hexs:
        return ''
    hexs = (hexs + '0' * 12)[:12]
    return ':'.join(hexs[i:i + 2] for i in range(0, 12, 2))


def machine_id_from_mac(mac):
    """MachineID = sha256(小写冒号 MAC)，与 Trae 客户端算法一致。"""
    m = normalize_mac(mac)
    return hashlib.sha256(m.encode()).hexdigest() if m else ''


def machine_mid(m):
    """machines 条目的 MachineID：显式 MachineID 优先，否则由 mac 计算。"""
    if not isinstance(m, dict):
        return ''
    mid = str(m.get('MachineID') or '').strip()
    if not mid and m.get('mac'):
        mid = machine_id_from_mac(m.get('mac'))
    return mid


_DEVICE_ID_RE = re.compile(r'^\d{12,20}$')


def is_valid_device_id(d):
    return bool(_DEVICE_ID_RE.match(str(d or '').strip()))


def dc_device_id(storage):
    for k, v in storage.items():
        if k.startswith('iCubeAuthInfo://icube-dc:'):
            d = k[len('iCubeAuthInfo://icube-dc:'):].strip()
            if is_valid_device_id(d):
                return d
        elif k.rstrip(':') == 'iCubeAuthInfo://icube-dc' and is_valid_device_id(v):
            return str(v).strip()
    return ''


def find_storage_json():
    home = os.path.expanduser('~')
    names = ('Trae CN', 'TRAE SOLO CN', 'TRAE SOLO', 'Trae')
    sub = ('User', 'globalStorage', 'storage.json')
    candidates = []
    appdata = os.environ.get('APPDATA') or os.path.join(home, 'AppData', 'Roaming')
    for n in names:
        candidates.append(os.path.join(appdata, n, *sub))
    lib = os.path.join(home, 'Library', 'Application Support')
    for n in names:
        candidates.append(os.path.join(lib, n, *sub))
    for base in (home, os.path.join(home, '.config')):
        for n in ('.trae-cn', '.trae', 'Trae CN', 'TRAE SOLO CN'):
            candidates.append(os.path.join(base, n, *sub))
    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def load_from_storage(storage_path):
    with open(storage_path, 'r', encoding='utf-8') as fh:
        storage = json.load(fh)
    enc = (storage.get('iCubeAuthInfo://icube.cloudide') or '').strip()
    if not enc:
        raise ValueError('storage.json 里找不到 iCubeAuthInfo://icube.cloudide')
    if enc.startswith('{'):
        return json.loads(enc), dc_device_id(storage)
    return json.loads(decrypt_storage_value(enc)), dc_device_id(storage)


def local_device_keys():
    sp = os.getenv('TRAE_STORAGE_PATH', '').strip() or find_storage_json()
    if not sp or not os.path.isfile(sp):
        return None
    try:
        with open(sp, 'r', encoding='utf-8') as fh:
            storage = json.load(fh)
        did = dc_device_id(storage)
        if not did:
            return None
        env = storage.get('iCubeAuthInfo://icube-dc:%s' % did)
        if not env:
            return None
        dev = json.loads(decrypt_storage_value(env.strip()))
        priv = (dev.get('privateKeyPEM') or '').strip()
        pub = (dev.get('publicKeyPEM') or '').strip()
        if not (priv and pub):
            return None
        return {'DeviceID': did, 'privateKeyPem': priv, 'publicKeyPem': pub,
                'MachineID': (storage.get('telemetry.machineId') or '').strip()}
    except Exception:
        return None


def env_device_keys():
    priv = norm_pem(os.getenv('TRAE_DEVICE_KEY_PEM', ''))
    pub = norm_pem(os.getenv('TRAE_DEVICE_PUB_PEM', ''))
    did = os.getenv('TRAE_DEVICE_ID', '').strip()
    mid = os.getenv('TRAE_MACHINE_ID', '').strip()
    if priv and pub and did:
        return {'DeviceID': did, 'privateKeyPem': priv, 'publicKeyPem': pub, 'MachineID': mid}
    return None


def device_keys_for(acc):
    priv = norm_pem(str(acc.get('deviceKeyPem') or '') or os.getenv('TRAE_DEVICE_KEY_PEM', ''))
    pub = norm_pem(str(acc.get('devicePubPem') or '') or os.getenv('TRAE_DEVICE_PUB_PEM', ''))
    did = str(acc.get('DeviceID') or '').strip()
    mid = str(acc.get('MachineID') or '').strip() or os.getenv('TRAE_MACHINE_ID', '').strip()
    dname = str(acc.get('DeviceName') or '').strip()
    if priv and pub and did:
        return {'DeviceID': did, 'privateKeyPem': priv, 'publicKeyPem': pub,
                'MachineID': mid, 'DeviceName': dname}
    local = local_device_keys()
    if local and priv and pub:
        local['privateKeyPem'] = priv
        local['publicKeyPem'] = pub
        return local
    return local


def stable_device_id(seed):
    h = hashlib.sha256(seed.encode('utf-8')).digest()
    return str(int.from_bytes(h[:8], 'big') % (10 ** 16 - 10 ** 15) + 10 ** 15)


def load_device_ids():
    """uid → 稳定设备号：优先 device.DeviceID，其次 remark.DeviceID。"""
    ids = {}
    _, items = read_local_json()
    for a in items:
        if not isinstance(a, dict):
            continue
        key = str(a.get('uid') or '').strip()
        if not key:
            continue
        dev = a.get('device') if isinstance(a.get('device'), dict) else {}
        rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
        did = str(dev.get('DeviceID') or a.get('DeviceID') or rem.get('DeviceID') or '').strip()
        if is_valid_device_id(did):
            ids[key] = did
    return ids


def save_device_ids(ids):
    """把生成的稳定设备号写进 account.remark.DeviceID（device 块已有 DeviceID 时不覆盖）。"""
    for key, did in (ids or {}).items():
        did = str(did or '').strip()
        if not is_valid_device_id(did):
            continue

        def _mut(a, v2, did=did):
            dev = a.get('device') if isinstance(a.get('device'), dict) else {}
            if str(dev.get('DeviceID') or a.get('DeviceID') or '').strip():
                return
            remark_of(a, create=True)['DeviceID'] = did
        update_local_json(key, _mut)


def local_device_ids():
    out = []
    paths = []
    env = os.getenv('TRAE_STORAGE_PATH', '').strip()
    if env:
        paths.append(env)
    found = find_storage_json()
    if found:
        paths.append(found)
    for p in paths:
        if not p or not os.path.isfile(p):
            continue
        try:
            with open(p, 'r', encoding='utf-8') as fh:
                storage = json.load(fh)
        except Exception:
            continue
        if not isinstance(storage, dict):
            continue
        d = dc_device_id(storage)
        if d and d not in out:
            out.append(d)
    return out


def local_device_id():
    ids = local_device_ids()
    return ids[0] if ids else ''


def rotate_device_id(acc):
    key = acct_key(acc)
    name = acc.get('_name') or key
    tried = {str(acc.get('DeviceID') or '').strip()}
    for d in local_device_ids():
        if d not in tried:
            acc['DeviceID'] = d
            print('[SWAP] [设备号] %s 换用本机客户端的另一个真实设备号 %s' % (name, d))
            return d
    print('[i]  [设备号] %s 没有可切换的其它真实设备号（生成号注定 9074，不再更换）' % name)
    return None


def device_id_for(acc, manual=''):
    did = str(acc.get('DeviceID') or '').strip()
    if is_valid_device_id(did):
        return did
    if is_valid_device_id(manual):
        return str(manual).strip()
    seed = acct_key(acc)
    ids = load_device_ids()
    if seed in ids:
        return ids[seed]
    new_id = stable_device_id(seed)
    save_device_ids({seed: new_id})
    return new_id


# ══════════════════ token 缓存视图（实际数据就在 accounts[].credential） ══════════════════
def load_cache():
    _, items = read_local_json()
    cache = {}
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
                      'expiresAt': api.jwt_exp(at) or bj_epoch(rem.get('tokenExpiresAt')),
                      'updatedAt': upd}
    return cache


def save_cache(cache):
    """把 token 写回 !trae.json（只动 credential 与 remark 的时间戳）。"""
    if not isinstance(cache, dict) or not cache:
        return False
    data, items = read_local_json()
    if data is None:
        print('[!]  [缓存] !trae.json 不可读，token 仅本次运行有效', file=sys.stderr)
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
        rem = remark_of(a, create=True)
        exp = int(rec.get('expiresAt') or 0)
        if exp:
            txt = bj_text(exp)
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
        tmp = LOCAL_ACCOUNTS_FILE + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, LOCAL_ACCOUNTS_FILE)
        return True
    except Exception as e:
        print('[!]  [缓存] 写入失败:', e)
        return False


def put_cache(cache, acc):
    key = acct_key(acc)
    if not (key and acc.get('accessToken')):
        return
    cache[key] = {'accessToken': acc['accessToken'],
                  'refreshToken': acc.get('refreshToken', ''),
                  'expiresAt': api.jwt_exp(acc['accessToken']),
                  'updatedAt': int(time.time())}
    save_cache(cache)


def apply_cache(accounts, cache=None):
    cache = load_cache() if cache is None else cache
    if not cache:
        return accounts
    by_uid = {}
    for k, rec in cache.items():
        if not isinstance(rec, dict):
            continue
        at = rec.get('accessToken') or ''
        rt = rec.get('refreshToken') or ''
        if not (at and rt):
            continue
        u = api.jwt_uid(at) or str(k)
        exp = int(rec.get('expiresAt') or 0)
        if u not in by_uid or exp > by_uid[u][0]:
            by_uid[u] = (exp, rec)
    hit = 0
    for a in accounts:
        rec = None
        for key in (acct_key(a), str(a.get('uid') or '').strip()):
            if key and key in by_uid:
                rec = by_uid[key][1]
                break
        if rec and rec.get('accessToken'):
            if int(rec.get('expiresAt') or 0) >= api.jwt_exp(a.get('accessToken') or ''):
                if a.get('accessToken') != rec['accessToken']:
                    a['accessToken'] = rec['accessToken']
                    hit += 1
                if rec.get('refreshToken') and a.get('refreshToken') != rec['refreshToken']:
                    a['refreshToken'] = rec['refreshToken']
    if hit:
        print('[RETRY] [缓存] 已用上次续期的 token 覆盖 %d 个账号' % hit)
    return accounts


# ══════════════════ 账号读取 ══════════════════
def pick(d, *candidates):
    for c in candidates:
        if c in d and d[c]:
            return d[c]
    return ''


def normalize(d, src, name='', real=''):
    uid = str(pick(d, 'uid', 'userId', 'user_id'))
    rem = d.get('remark') if isinstance(d.get('remark'), dict) else {}
    remark = dict(rem)
    nm = str(rem.get('name') or '').strip() or str(name or '').strip()
    if nm:
        remark['name'] = nm
    return {'accessToken': pick(d, 'accessToken', 'token', 'access_token'),
            'refreshToken': pick(d, 'refreshToken', 'refresh_token'),
            'DeviceID': pick(d, 'DeviceID') or (real or ''),
            'deviceKeyPem': pick(d, 'deviceKeyPem'),
            'devicePubPem': pick(d, 'devicePubPem'),
            'MachineID': pick(d, 'MachineID'),
            'DeviceName': pick(d, 'DeviceName'),
            'uid': uid,
            'machine': pick(d, 'machine'),
            'remark': remark,
            '_src': src, '_name': acct_name({'uid': uid, 'remark': remark}, name or '账号')}


def build_account(raw, name):
    name = name or acct_name(raw, '账号')
    if isinstance(raw.get('credential'), dict) or isinstance(raw.get('device'), dict):
        flat = dict(raw)
        flat.pop('credential', None)
        flat.pop('device', None)
        flat.update({k: v for k, v in (raw.get('credential') or {}).items() if v})
        flat.update({k: v for k, v in (raw.get('device') or {}).items() if v})
        raw = flat
    if raw.get('accessToken'):
        return normalize(raw, 'accounts.json(明文token)', name, str(raw.get('DeviceID') or ''))
    if raw.get('icubeAuth'):
        return normalize(json.loads(decrypt_storage_value(raw['icubeAuth'].strip())),
                         'accounts.json(icubeAuth)', name)
    if raw.get('storagePath'):
        d, real = load_from_storage(raw['storagePath'])
        return normalize(d, raw['storagePath'], name, real)
    if raw.get('refreshToken'):
        # 只有 refreshToken 的条目也能用：运行期自动换取 accessToken
        return normalize(raw, 'accounts.json(仅 refreshToken)', name, str(raw.get('DeviceID') or ''))
    raise ValueError('账号 %s 缺少 accessToken / refreshToken / icubeAuth / storagePath' % (name or '(未命名)'))


def from_env_only():
    rts = []
    for i in range(1, 10):
        name = 'TRAE_REFRESH_TOKEN' if i == 1 else 'TRAE_REFRESH_TOKEN_%d' % i
        v = os.getenv(name, '').strip()
        if v:
            rts.append((i, v))
    if not rts or os.getenv('TRAE_ACCESS_TOKEN'):
        return []
    accs = []
    for i, rt in rts:
        idx = '' if i == 1 else '_%d' % i
        nm = os.getenv('TRAE_NAME%s' % idx, '')
        acc = {'accessToken': os.getenv('TRAE_ACCESS_TOKEN%s' % idx, '').strip(),
               'refreshToken': rt,
               'DeviceID': os.getenv('TRAE_DEVICE_ID%s' % idx, '').strip(),
               'uid': os.getenv('TRAE_UID%s' % idx, '').strip(),
               'remark': {'name': nm} if nm else {}}
        acc['_name'] = acct_name(acc, '账号%d' % i)
        accs.append(acc)
    print('[RETRY] [兼容] 从 TRAE_REFRESH_TOKEN* 读到 %d 个账号，accessToken 将自动续期换取' % len(accs))
    return accs


def filter_only(accounts):
    only = os.getenv('TRAE_ONLY', '').strip()
    if not only:
        return accounts
    picked = [a for i, a in enumerate(accounts)
              if only in (str(i + 1), str(a.get('uid')), a.get('_name') or '')]
    if picked:
        print('[ONLY] [筛选] TRAE_ONLY=%s -> 仅处理 %d 个账号' % (only, len(picked)))
        return picked
    print('[!] [筛选] TRAE_ONLY=%s 未匹配到账号，将处理全部' % only, file=sys.stderr)
    return accounts


def local_ide_account(local_only=False):
    """读本机 Trae 客户端当前登录态，返回账号 dict；失败返回 None。

    客户端刷新 token 会轮换 refreshToken，使 !trae.json 里的副本失效（20101）。
    以客户端为准才能续期成功、且签到态与 IDE 显示一致。
    """
    sp = os.getenv('TRAE_STORAGE_PATH', '').strip() or find_storage_json()
    if not sp:
        return None
    try:
        d, real = load_from_storage(sp)
        acc = normalize(d, '本机 Trae 登录态', '', real)
        if not (acc.get('accessToken') and acc.get('uid')):
            return None
        acct = d.get('account') if isinstance(d.get('account'), dict) else {}
        nm = str(acct.get('username') or '').strip()
        ph = str(acct.get('nonPlainTextMobile') or '').strip()
        if nm:
            acc['remark']['name'] = nm
        if ph:
            acc['remark']['phone'] = ph
        acc['_name'] = acct_name({'uid': acc['uid'], 'remark': acc['remark']}, '本机账号')
        keys = local_device_keys()
        if keys:
            acc['deviceKeyPem'] = keys['privateKeyPem']
            acc['devicePubPem'] = keys['publicKeyPem']
            acc['DeviceID'] = acc.get('DeviceID') or keys['DeviceID']
            acc['MachineID'] = acc.get('MachineID') or keys.get('MachineID', '')
        return acc
    except Exception:
        return None


def prefer_local_ide(accounts, respect_skip=True):
    """用本机客户端实时凭据覆盖同 uid 账号；本机账号不在列表时追加。"""
    loc = local_ide_account()
    if not loc:
        return accounts
    uid = loc['uid']
    if respect_skip and uid in skipped_uids():
        print('[SKIP]  [忽略] 本机客户端账号 %s 已标记 skip，本轮不参与签到'
              % (loc.get('_name') or uid))
        return accounts
    for a in accounts:
        if str(a.get('uid') or '').strip() != uid:
            continue
        a['accessToken'] = loc['accessToken']
        a['refreshToken'] = loc['refreshToken'] or a.get('refreshToken')
        for k in ('DeviceID', 'deviceKeyPem', 'devicePubPem', 'MachineID'):
            if loc.get(k):
                a[k] = loc[k]
        rem = remark_of(a, create=True)
        if loc['remark'].get('name'):
            rem['name'] = loc['remark']['name']
        if loc['remark'].get('phone'):
            rem['phone'] = loc['remark']['phone']
        a['_name'] = acct_name(a, a.get('_name') or '账号')
        print('[HOST]  [本机] %s 使用 Trae 客户端当前登录态' % a['_name'])
        return accounts
    accounts.append(loc)
    print('[HOST]  [本机] 追加 Trae 客户端当前登录账号 %s' % loc['_name'])
    return accounts


def load_local_json_accounts(respect_skip=True):
    """脚本同目录 !trae.json → 账号列表；文件不存在或不可用返回 None。"""
    if not os.path.isfile(LOCAL_ACCOUNTS_FILE):
        return None
    try:
        with open(LOCAL_ACCOUNTS_FILE, 'r', encoding='utf-8') as fh:
            data = json.load(fh)
    except Exception as e:
        print('[!]  [!trae.json] 读取失败: %s（回退环境变量）' % e, file=sys.stderr)
        return None
    if isinstance(data, dict):
        data = data['accounts'] if isinstance(data.get('accounts'), list) else [data]
    if not isinstance(data, list):
        print('[!]  [!trae.json] 结构不是数组或 {"accounts":[...]}（回退环境变量）', file=sys.stderr)
        return None
    accounts = []
    skipped = 0
    for i, raw in enumerate(data):
        if not isinstance(raw, dict):
            continue
        if respect_skip and is_skipped(raw):
            print('[SKIP]  [忽略] %s 已标记 skip，本轮跳过' % acct_name(raw, '账号%d' % (i + 1)))
            skipped += 1
            continue
        try:
            accounts.append(build_account(raw, acct_name(raw, '账号%d' % (i + 1))))
        except Exception as e:
            print('[X] [!trae.json] 账号%d 加载失败: %s' % (i + 1, e), file=sys.stderr)
    if not accounts:
        print('[!]  [!trae.json] 中无可用账号（回退环境变量）', file=sys.stderr)
        return None
    print('[DIR] [凭据] 检测到同目录 !trae.json，共 %d 个账号%s（已忽略环境变量账号配置）'
          % (len(accounts), '，跳过 %d 个' % skipped if skipped else ''))
    return accounts


def load_accounts(respect_skip=True):
    # 0) 优先：脚本同目录 !trae.json（存在即忽略环境变量账号配置）
    local = load_local_json_accounts(respect_skip)
    if local is not None:
        return filter_only(prefer_local_ide(apply_cache(local), respect_skip))

    # 0.5) 没有 !trae.json 时，本机 Trae 客户端登录态也可直接用
    ide = prefer_local_ide([], respect_skip)
    if ide:
        return filter_only(apply_cache(ide))

    # 1) 多账号：TRAE_ACCOUNTS 为 JSON 数组
    raw_list = os.getenv('TRAE_ACCOUNTS', '').strip()
    if raw_list:
        try:
            data = json.loads(raw_list)
        except Exception as e:
            print('[X] [凭据] TRAE_ACCOUNTS 不是合法 JSON: %s' % e, file=sys.stderr)
            print('   格式示例: [{"refreshToken":"AbCd...0000","uid":"账号1"}]', file=sys.stderr)
            print('   注意用英文双引号；推荐运行 trae_get_token.py --accounts 自动生成整行。', file=sys.stderr)
            sys.exit(1)
        data = [data] if isinstance(data, dict) else data
        accounts = []
        for i, raw in enumerate(data):
            try:
                accounts.append(build_account(raw, acct_name(raw, '账号%d' % (i + 1))))
            except Exception as e:
                print('[X] [凭据] 账号%d 加载失败: %s' % (i + 1, e), file=sys.stderr)
        accounts = filter_only(apply_cache(accounts))
        if accounts:
            return accounts
        print('[X] [凭据] TRAE_ACCOUNTS 中没有任何可用账号。', file=sys.stderr)
        sys.exit(1)

    # 2) 兼容旧部署：TRAE_REFRESH_TOKEN[_N]
    accs = from_env_only()
    if accs:
        return filter_only(apply_cache(accs))

    # 3) 单账号：环境变量直给
    storage_path = os.getenv('TRAE_STORAGE_PATH', '').strip()
    if not storage_path:
        storage_path = find_storage_json() or ''
    if os.getenv('TRAE_ACCESS_TOKEN') or os.getenv('TRAE_ICUBE_AUTH') or storage_path:
        if os.getenv('TRAE_ICUBE_AUTH'):
            acc = normalize(json.loads(decrypt_storage_value(os.getenv('TRAE_ICUBE_AUTH').strip())),
                            '环境变量 TRAE_ICUBE_AUTH')
        elif storage_path:
            d, real = load_from_storage(storage_path)
            acc = normalize(d, storage_path, '', real)
        else:
            access_token = os.getenv('TRAE_ACCESS_TOKEN', '').strip()
            refresh_token = os.getenv('TRAE_REFRESH_TOKEN', '').strip()
            if access_token and refresh_token and access_token == refresh_token:
                print('[X] [凭据] TRAE_ACCESS_TOKEN 和 TRAE_REFRESH_TOKEN 不能填成同一个值：'
                      'accessToken 是 eyJ 开头的长 JWT，refreshToken 形如 xxx=.18dxxx，两串完全不同。', file=sys.stderr)
                print('   单账号推荐只填 TRAE_REFRESH_TOKEN（脚本会自动换取 accessToken）；'
                      '请用 trae_get_token.py 重新提取。', file=sys.stderr)
                sys.exit(1)
            if access_token and refresh_token and not access_token.startswith('eyJ') and refresh_token.startswith('eyJ'):
                print('[X] [凭据] 两个变量可能填反了：TRAE_ACCESS_TOKEN 应以 eyJ 开头，'
                      '而 TRAE_REFRESH_TOKEN 不是。请把两串互换后重试。', file=sys.stderr)
                sys.exit(1)
            acc = {'accessToken': access_token,
                   'refreshToken': refresh_token,
                   'DeviceID': os.getenv('TRAE_DEVICE_ID', ''),
                   'uid': os.getenv('TRAE_UID', ''),
                   'remark': ({'name': os.getenv('TRAE_NAME', '')}
                              if os.getenv('TRAE_NAME', '') else {})}
        acc['DeviceID'] = os.getenv('TRAE_DEVICE_ID', '')
        acc['_name'] = acct_name(acc, '环境变量账号')
        return [acc]

    print('[X] [凭据] 未找到账号配置。可选写法：脚本同目录 !trae.json / TRAE_ACCOUNTS(JSON数组，推荐) / '
          'TRAE_REFRESH_TOKEN(_2.._9) / TRAE_ACCESS_TOKEN+TRAE_REFRESH_TOKEN / '
          'TRAE_ICUBE_AUTH / TRAE_STORAGE_PATH', file=sys.stderr)
    sys.exit(1)


# ══════════════════ token 续期与回写 ══════════════════
def lookup_cache(cache, uid, at_env=''):
    """按 uid 优先取缓存记录；缓存键可能是 uid，也可能是旧的序号（1/2）。"""
    ent = cache.get(uid) if uid else None
    if isinstance(ent, dict) and ent:
        return ent
    targets = {u for u in (uid, api.jwt_uid(at_env)) if u}
    best, best_exp = {}, -1
    for k, rec in cache.items():
        if not isinstance(rec, dict):
            continue
        ru = api.jwt_uid(rec.get('accessToken') or '')
        if ru and ru in targets and int(rec.get('expiresAt') or 0) > best_exp:
            best, best_exp = rec, int(rec.get('expiresAt') or 0)
    return best


def persist_refresh_token(uid, new_rt, seed_rt):
    d = os.environ.get('TRAE_ACCOUNT_DIR', '').strip()
    if not d or not os.path.isdir(d):
        return
    for fn in os.listdir(d):
        if not fn.endswith('.json'):
            continue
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
                    print('  [SAVE] [续期] %s 的 refreshToken 已回写' % fn)
                except Exception as e:
                    print('  [!]  [续期] 回写失败:', e)
            return


def persist_local_json(acc):
    """回写脚本同目录 !trae.json（本模式下的凭据来源）。
    refreshToken 是轮换链，若不回写，文件会一直停在被轮换掉的旧节点 → 另一方用旧值续期报 10101。"""
    if not os.path.isfile(LOCAL_ACCOUNTS_FILE):
        return
    uid = str(acc.get('uid') or '').strip()
    name = acct_name(acc, str(acc.get('_name') or '').strip())
    try:
        with open(LOCAL_ACCOUNTS_FILE, 'r', encoding='utf-8') as fh:
            data = json.load(fh)
        v2 = isinstance(data, dict) and isinstance(data.get('accounts'), list)
        items = data['accounts'] if v2 else (data if isinstance(data, list) else [data])
        for a in items:
            if not isinstance(a, dict):
                continue
            fuid = str(a.get('uid') or '').strip()
            fname = acct_name(a)
            if not ((uid and fuid == uid) or (name and fname == name)):
                continue
            node = a.setdefault('credential', {}) if v2 else a
            if node.get('accessToken') == acc['accessToken'] and node.get('refreshToken') == acc.get('refreshToken'):
                return
            node['accessToken'] = acc['accessToken']
            if acc.get('refreshToken'):
                node['refreshToken'] = acc['refreshToken']
            rem = remark_of(a, create=True)
            exp = api.jwt_exp(acc['accessToken'])
            if exp:
                rem['tokenExpiresAt'] = bj_text(exp)
            rem['tokenUpdatedAt'] = int(time.time())
            tmp = LOCAL_ACCOUNTS_FILE + '.tmp'
            with open(tmp, 'w', encoding='utf-8') as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, LOCAL_ACCOUNTS_FILE)
            print('[SAVE] [持久化] 已回写 !trae.json（%s）' % (fname or fuid or '账号'))
            return
    except Exception as e:
        print('[!] [持久化] !trae.json 回写失败: %s' % e)


def persist_token(uid, new_at, new_rt='', seed_rt=''):
    """按 uid 把轮换后的 token 写回 !trae.json；文件里已是同一对 token 时不重复写盘。"""
    uid = (uid or '').strip()
    if not (uid and new_at):
        return
    exp = api.jwt_exp(new_at)
    same = False
    _, items = read_local_json()
    for a in items:
        if isinstance(a, dict) and str(a.get('uid') or '').strip() == uid:
            cred = a.get('credential') if isinstance(a.get('credential'), dict) else a
            rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
            same = cred.get('accessToken') == new_at and (not new_rt or cred.get('refreshToken') == new_rt)
            if same and bj_text(exp) == str(rem.get('tokenExpiresAt') or ''):
                return
            break
    if save_cache({uid: {'accessToken': new_at, 'refreshToken': new_rt or '',
                         'expiresAt': exp, 'updatedAt': 0 if same else int(time.time())}}):
        print('  [SAVE] [续期] !trae.json 中 %s 的 token 已回写' % uid)


def persist_tokens(acc):
    persist_local_json(acc)
    uid = str(acc.get('uid', '') or '').strip()
    if not uid:
        return
    files = []
    for d in [os.getenv('TRAE_ACCOUNT_DIR', '').strip(), HERE]:
        if d and os.path.isdir(d):
            files += glob.glob(os.path.join(d, 'trae-%s*.json' % uid))
    if not files:
        return
    fp = files[0]
    try:
        with open(fp, 'r', encoding='utf-8') as fh:
            d = json.load(fh)
        node = d['auth'] if 'auth' in d else d
        node['accessToken'] = acc['accessToken']
        node['refreshToken'] = acc.get('refreshToken', '')
        with open(fp, 'w', encoding='utf-8') as fh:
            json.dump(d, fh, ensure_ascii=False, indent=2)
        print('[SAVE] [持久化] 已更新 %s' % os.path.basename(fp))
    except Exception as e:
        print('[!] [持久化] 写回失败: %s' % e)


def get_token(acc, cache, force_refresh=False):
    """取可用 accessToken：优先缓存/账号自带，过期或 force 时用 refreshToken 续期。

    返回 (accessToken, DeviceID, refreshToken, error)。
    """
    uid = str(acc.get('uid') or '').strip()
    rt_env = str(acc.get('refreshToken') or '').strip()
    at_env = str(acc.get('accessToken') or '').strip()
    did = (str(acc.get('DeviceID') or '').strip()
           or local_device_id() or stable_device_id(rt_env or uid or 'default'))
    ent = lookup_cache(cache, uid, at_env)
    key = uid or 'default'
    exp = int(ent.get('expiresAt') or 0)
    at_use, rt_use, exp_use = ent.get('accessToken'), (ent.get('refreshToken') or rt_env), exp
    if at_env:
        e_env = api.jwt_exp(at_env)
        if e_env > exp_use:
            at_use, rt_use, exp_use = at_env, rt_env, e_env
    if at_use and not force_refresh:
        if exp_use and exp_use - 60 > time.time():
            return at_use, did, rt_use, None
        if api.token_ok(at_use, did):
            real_exp = api.jwt_exp(at_use)
            if real_exp and real_exp != exp_use:
                cache[key] = {'accessToken': at_use, 'refreshToken': rt_use,
                              'expiresAt': real_exp, 'updatedAt': int(time.time())}
            return at_use, did, rt_use, None
    cands = []
    for c in (ent.get('refreshToken'), rt_env):
        if c and c not in cands:
            cands.append(c)
    last = 'no refreshToken'
    keys = device_keys_for(acc) or env_device_keys()
    for rt in cands:
        new_at, new_rt, msg = api.refresh(rt, keys)
        if not new_at:
            last = msg
            continue
        new_rt = new_rt or rt
        cache[key] = {'accessToken': new_at, 'refreshToken': new_rt,
                      'expiresAt': api.jwt_exp(new_at) or 0, 'updatedAt': int(time.time())}
        new_uid = api.jwt_uid(new_at) or uid
        persist_refresh_token(new_uid, new_rt, rt)
        persist_token(new_uid, new_at, new_rt, rt)
        return new_at, did, new_rt, None
    return None, did, (ent.get('refreshToken') or rt_env), last


def ensure_token(acc, cache):
    """强制续期一次（签到脚本在鉴权失败时用），成功后就地更新 acc 并回写。"""
    if not acc.get('refreshToken'):
        return False, '无 refreshToken，无法刷新'
    new_at, _did, new_rt, err = get_token(acc, cache, force_refresh=True)
    if not new_at:
        return False, err
    acc['accessToken'] = new_at
    if new_rt:
        acc['refreshToken'] = new_rt
    put_cache(cache, acc)
    persist_tokens(acc)
    return True, '已刷新 accessToken'


# ══════════════════ 调度（峰值时段 / 轮签） ══════════════════
def parse_hours(spec):
    hours = set()
    for part in (spec or '').replace('，', ',').split(','):
        part = part.strip()
        if '-' in part:
            a, _, b = part.partition('-')
            if a.strip().isdigit() and b.strip().isdigit():
                hours |= {h % 24 for h in range(int(a), int(b) + 1)}
        elif part.isdigit():
            hours.add(int(part) % 24)
    return hours


def in_peak_hour(now=None):
    return (now or bj_now()).tm_hour in parse_hours(os.getenv('TRAE_PEAK_HOURS', '0'))


def pick_batch(pending):
    raw = os.getenv('TRAE_BATCH', '').strip().lower()
    if raw in ('all', '0', ''):
        return pending
    if pending and in_peak_hour():
        return pending
    try:
        size = max(1, int(raw))
    except Exception:
        size = 1
    start = bj_now().tm_hour % max(1, len(pending))
    return (pending[start:] + pending[:start])[:size]


# 兼容旧名（原脚本内部使用下划线私有函数）
_read_local_json = read_local_json
_remark_of = remark_of
_is_skipped = is_skipped
_skipped_uids = skipped_uids
_find_item = find_item
_update_local_json = update_local_json
_bj_text = bj_text
_bj_epoch = bj_epoch
_acct_key = acct_key
_local_ide_account = local_ide_account
_prefer_local_ide = prefer_local_ide
_load_local_json_accounts = load_local_json_accounts
_lookup_cache = lookup_cache
_local_ide_credential = local_ide_account
_merge_local_ide = prefer_local_ide
_accounts_from_local_json = load_local_json_accounts
