#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Trae 远端账号切换 · trae_switch_account.py
────────────────────────────────────────────────────────────
通过 MQTT RPC 把任意一台远端机器上的 Trae CN 切换成 !trae.json 里
已有的任意账号，全程不需要重新登录、不需要短信验证码。

原理：
  1. 读取远端 storage.json 里的加密登录态，用 trae_remote_creds 解密；
  2. 用目标账号现成的 accessToken / refreshToken / 设备密钥，
     按同样格式重新加密，覆盖三个键：
       iCubeAuthInfo://icube.cloudide
       iCubeAuthInfo://icube-dc:<DeviceID>
       iCubeAuthInfo://usertag
  3. 备份原 storage.json → 结束远端 Trae CN → 写入 → 重启 → 校验。
  4. 设备 hook（默认开启）：把远端 main.js 的 this.mockDeviceId 固定为目标
     账号自己的 DeviceID，并把 machineId 换成目标账号的 MachineID，使远端
     设备身份与账号一致（可用 --no-device-hook 关闭）。

使用：
  python trae_switch_account.py --host x230 --account 958324
  python trae_switch_account.py --host x230 --account 120262275367641
  python trae_switch_account.py --host x230 --account 958324 --dry-run
  python trae_switch_account.py --host x230 --account 958324 --no-restart
  python trae_switch_account.py --host x230 --account 958324 --no-device-hook
  python trae_switch_account.py --host x230 --restore            # 回到最近一次备份
  python trae_switch_account.py --host x230 --restore storage.json.bak_20261130_210739

  省略 --host 即操作本机：
  python trae_switch_account.py --account 958324
  python trae_switch_account.py --account 958324 -y             # 全自动，不询问
  python trae_switch_account.py --restore

注意：
  - 不写 --host 时直接在本机执行切换/恢复（会杀掉并重启本机 Trae）。
  - 指定 --host 时只操作远端，绝不碰本机；若远端 hostname 与本机相同（--allow-local 除外）会直接拒绝。
  - 切换后登录态以目标 token 的有效期为准。token 到期后客户端续期时，
    若签发设备和当前机器不一致，服务端可能拒绝，届时需要重新切一次。
"""

import argparse, contextlib, io, json, os, platform, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import trae_remote_creds as rc

DEFAULT_CONFIG = os.path.join(HERE, '!trae.json')
LOG_FILE = os.path.join(HERE, '.trae_switch_account.log')
# 机器在 !trae.json 里没写 mqtt 通道时，用与手工 rpc 调用一致的默认参数
DEFAULT_CHANNEL = {'k': '2**222', 'mb': 6, 'timeout': 30}

# ───────────────────────── 远端代码 ─────────────────────────
REMOTE_STATE = r'''
import os, json, platform, subprocess
base = os.path.join(os.environ['APPDATA'], 'Trae CN', 'User', 'globalStorage')
p = os.path.join(base, 'storage.json')
s = json.load(open(p, encoding='utf-8'))
did = ''
for k in s:
    if k.startswith('iCubeAuthInfo://icube-dc:'):
        d = k.split(':')[-1].strip()
        if d.isdigit():
            did = d
            break
exe = ''
try:
    out = subprocess.run(['wmic', 'process', 'where', "name='Trae CN.exe'",
                          'get', 'ExecutablePath', '/format:list'],
                         capture_output=True, text=True, errors='replace', timeout=20).stdout
    for line in out.splitlines():
        if line.startswith('ExecutablePath='):
            exe = line.split('=', 1)[1].strip()
            if exe:
                break
except Exception:
    pass
print(json.dumps({'ok': True, 'path': p, 'host': platform.node(), 'did': did, 'exe': exe,
                  'cloudide': s.get('iCubeAuthInfo://icube.cloudide') or '',
                  'device': s.get('iCubeAuthInfo://icube-dc:' + did) if did else '',
                  'usertag': s.get('iCubeAuthInfo://usertag') or ''}, ensure_ascii=False))
'''

SWITCH_TEMPLATE = r'''
import os, json, subprocess, time, platform, shutil, re
CLOUDIDE = __CLOUDIDE__
DEVICE = __DEVICE__
USERTAG = __USERTAG__
TARGET_UID = __TARGET_UID__
DEVICE_ID = __DEVICE_ID__
MACHINE_ID = __MACHINE_ID__
EXE_OVERRIDE = __EXE__
RESTART = __RESTART__
base = os.path.join(os.environ['APPDATA'], 'Trae CN', 'User', 'globalStorage')
p = os.path.join(base, 'storage.json')
r = {'ok': True, 'host': platform.node()}
exe = EXE_OVERRIDE
if not exe:
    try:
        out = subprocess.run(['wmic', 'process', 'where', "name='Trae CN.exe'",
                              'get', 'ExecutablePath', '/format:list'],
                             capture_output=True, text=True, errors='replace', timeout=20).stdout
        for line in out.splitlines():
            if line.startswith('ExecutablePath='):
                exe = line.split('=', 1)[1].strip()
                if exe:
                    break
    except Exception:
        pass
if not exe:
    for c in (r'D:\Trae CN\Trae CN.exe',
              os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Programs', 'Trae CN', 'Trae CN.exe'),
              os.path.join(os.environ.get('PROGRAMFILES', ''), 'Trae CN', 'Trae CN.exe')):
        if os.path.isfile(c):
            exe = c
            break
r['exe'] = exe
bak = p + '.bak_' + time.strftime('%Y%m%d_%H%M%S')
data_bytes = open(p, 'rb').read()
open(bak, 'wb').write(data_bytes)
r['backup'] = bak
left = []
for _ in range(4):
    subprocess.run(['taskkill', '/IM', 'Trae CN.exe', '/F'], capture_output=True, text=True, timeout=30)
    time.sleep(2)
    out = subprocess.run(['tasklist', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                         errors='replace', timeout=20).stdout
    left = [l for l in out.splitlines() if 'Trae CN.exe' in l]
    if not left:
        break
r['left_procs'] = len(left)
main_js = os.path.join(os.path.dirname(exe), 'resources', 'app', 'out', 'main.js') if exe else ''
orig_js = (main_js + '.orig_trae_switch') if main_js else ''
hook_ok = False
hook_msg = ''
MOCK_PAT = r'this\.mockDeviceId\s*=\s*"[^"]*"'
EMPTY_PAT = r'this\.mockDeviceId\s*=\s*""'
HOOKED_PAT = r'this\.mockDeviceId\s*=\s*"\d{12,20}"'


def _rd(p):
    return open(p, encoding='utf-8', newline='').read()


def _wr(p, t):
    tmp = p + '.tmp_trae_switch'
    with open(tmp, 'w', encoding='utf-8', newline='') as f:
        f.write(t)
    os.replace(tmp, p)


def _bak_js(p):
    bp = p + '.bak_trae_switch_' + time.strftime('%Y%m%d_%H%M%S')
    shutil.copyfile(p, bp)
    return bp


if left:
    hook_msg = '进程未退出，跳过 main.js 修改'
elif DEVICE_ID:
    try:
        if not main_js or not os.path.isfile(main_js):
            raise RuntimeError('找不到 main.js: %s' % main_js)
        cur = _rd(main_js)
        target_expr = 'this.mockDeviceId="%s"' % DEVICE_ID
        if target_expr in cur:
            hook_ok = True
            hook_msg = '已是目标设备号'
        else:
            n = len(re.findall(MOCK_PAT, cur))
            if n < 1:
                raise RuntimeError('main.js 缺少 mockDeviceId 注入点(版本可能已变)')
            # 始终基于当前文件改写，Trae 升级后重跑即可重新注入，不会回退旧版本
            patched = re.sub(MOCK_PAT, target_expr, cur)
            if n == 1 and re.search(EMPTY_PAT, cur):
                open(orig_js, 'w', encoding='utf-8', newline='').write(cur)
            r['hook_backup_js'] = _bak_js(main_js)
            _wr(main_js, patched)
            hook_ok = True
            hook_msg = 'mockDeviceId=%s（替换 %d 处）' % (DEVICE_ID, n)
    except Exception as e:
        hook_msg = repr(e)
elif main_js and os.path.isfile(main_js):
    try:
        cur = _rd(main_js)
        patched = re.sub(HOOKED_PAT, 'this.mockDeviceId=""', cur)
        if patched != cur:
            r['hook_backup_js'] = _bak_js(main_js)
            _wr(main_js, patched)
            hook_msg = '已解除 mockDeviceId'
        else:
            hook_msg = 'main.js 未处于 hook 状态'
    except Exception as e:
        hook_msg = repr(e)
else:
    hook_msg = '未启用设备 hook'
r['hook'] = {'on': bool(DEVICE_ID), 'ok': hook_ok, 'msg': hook_msg}
s = json.loads(data_bytes.decode('utf-8'))
did = ''
for k in list(s.keys()):
    if k.startswith('iCubeAuthInfo://icube-dc:'):
        d = k.split(':')[-1].strip()
        if d.isdigit():
            did = d
            break
if left:
    r['ok'] = False
    r['error'] = 'Trae CN 未能完全退出，已中止写入'
elif not did and not hook_ok:
    r['ok'] = False
    r['error'] = 'storage.json 里没有设备号键'
else:
    if hook_ok:
        for k in list(s.keys()):
            if k.startswith('iCubeAuthInfo://icube-dc:'):
                del s[k]
        s['iCubeAuthInfo://icube-dc:' + DEVICE_ID] = DEVICE
        r['device_key'] = 'iCubeAuthInfo://icube-dc:' + DEVICE_ID
        if MACHINE_ID:
            s['telemetry.machineId'] = MACHINE_ID
            r['machine_id'] = MACHINE_ID
    else:
        s['iCubeAuthInfo://icube-dc:' + did] = DEVICE
        r['device_key'] = 'iCubeAuthInfo://icube-dc:' + did
    s['iCubeAuthInfo://icube.cloudide'] = CLOUDIDE
    s['iCubeAuthInfo://usertag'] = USERTAG
    tmp = p + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(s, f, ensure_ascii=False, separators=(',', ':'))
    os.replace(tmp, p)
    r['userId_written'] = TARGET_UID
    if RESTART and exe:
        try:
            os.startfile(exe)
            r['started'] = True
        except Exception as e:
            r['started'] = False
            r['start_error'] = repr(e)
    else:
        r['started'] = False
print(json.dumps(r, ensure_ascii=False))
'''

RESTORE_TEMPLATE = r'''
import os, json, subprocess, time, glob, platform, shutil, re
WANT = __WANT__
base = os.path.join(os.environ['APPDATA'], 'Trae CN', 'User', 'globalStorage')
p = os.path.join(base, 'storage.json')
r = {'ok': True, 'host': platform.node()}
files = sorted(glob.glob(p + '.bak_*'))
cand = files if not WANT else [f for f in files if os.path.basename(f) == os.path.basename(WANT) or WANT in f]
r['backups'] = [os.path.basename(x) for x in files]
if not cand:
    r['ok'] = False
    r['error'] = '远端没有可用备份'
else:
    src = cand[-1]
    data = open(src, 'rb').read()
    cur = p + '.bakrestore_' + time.strftime('%Y%m%d_%H%M%S')
    open(cur, 'wb').write(open(p, 'rb').read())
    exe = ''
    try:
        out = subprocess.run(['wmic', 'process', 'where', "name='Trae CN.exe'",
                              'get', 'ExecutablePath', '/format:list'],
                             capture_output=True, text=True, errors='replace', timeout=20).stdout
        for line in out.splitlines():
            if line.startswith('ExecutablePath='):
                exe = line.split('=', 1)[1].strip()
                if exe:
                    break
    except Exception:
        pass
    if not exe:
        for c in (r'D:\Trae CN\Trae CN.exe',
                  os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Programs', 'Trae CN', 'Trae CN.exe'),
                  os.path.join(os.environ.get('PROGRAMFILES', ''), 'Trae CN', 'Trae CN.exe')):
            if os.path.isfile(c):
                exe = c
                break
    left = []
    for _ in range(4):
        subprocess.run(['taskkill', '/IM', 'Trae CN.exe', '/F'], capture_output=True, text=True, timeout=30)
        time.sleep(2)
        out = subprocess.run(['tasklist', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                             errors='replace', timeout=20).stdout
        left = [l for l in out.splitlines() if 'Trae CN.exe' in l]
        if not left:
            break
    r['left_procs'] = len(left)
    if left:
        r['ok'] = False
        r['error'] = 'Trae CN 未能完全退出，已中止恢复'
    else:
        open(p, 'wb').write(data)
        r['restored_from'] = src
        r['current_backup'] = cur
        main_js = os.path.join(os.path.dirname(exe), 'resources', 'app', 'out', 'main.js') if exe else ''
        if main_js and os.path.isfile(main_js):
            try:
                cur = open(main_js, encoding='utf-8', newline='').read()
                patched = re.sub(r'this\.mockDeviceId\s*=\s*"\d{12,20}"',
                                 'this.mockDeviceId=""', cur)
                if patched != cur:
                    bp = main_js + '.bak_trae_switch_' + time.strftime('%Y%m%d_%H%M%S')
                    shutil.copyfile(main_js, bp)
                    tmp_js = main_js + '.tmp_trae_switch'
                    with open(tmp_js, 'w', encoding='utf-8', newline='') as f:
                        f.write(patched)
                    os.replace(tmp_js, main_js)
                    r['main_js_restored'] = True
                else:
                    r['main_js_restored'] = False
            except Exception as e:
                r['main_js_restored'] = False
                r['main_js_error'] = repr(e)
        if exe:
            try:
                os.startfile(exe)
                r['started'] = True
            except Exception as e:
                r['started'] = False
                r['start_error'] = repr(e)
        else:
            r['started'] = False
print(json.dumps(r, ensure_ascii=False))
'''

VERIFY_TEMPLATE = r'''
import os, json, subprocess, time
base = os.path.join(os.environ['APPDATA'], 'Trae CN', 'User', 'globalStorage')
p = os.path.join(base, 'storage.json')
s = json.load(open(p, encoding='utf-8'))
did = ''
for k in s:
    if k.startswith('iCubeAuthInfo://icube-dc:'):
        d = k.split(':')[-1].strip()
        if d.isdigit():
            did = d
            break
out = subprocess.run(['tasklist', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                     errors='replace', timeout=20).stdout
procs = [l for l in out.splitlines() if 'Trae CN.exe' in l]
logs = []
root = os.path.join(os.environ['APPDATA'], 'Trae CN', 'logs')
now = time.time()
files = []
for dp, dn, fns in os.walk(root):
    for fn in fns:
        fp = os.path.join(dp, fn)
        try:
            if now - os.path.getmtime(fp) < 900:
                files.append((os.path.getmtime(fp), fp))
        except Exception:
            pass
files.sort(reverse=True)
kw = ('updateUserInfo', 'checkToken', 'ICDRS', 'OAuthMarscode', 'exchangeToken',
      'login success', 'loginSucceeded', 'user_is_login', 'logged out')
for mt, fp in files[:20]:
    try:
        txt = open(fp, encoding='utf-8', errors='replace').read()
    except Exception:
        continue
    for line in txt.splitlines():
        if any(k in line for k in kw):
            logs.append(os.path.basename(fp) + ' | ' + line.strip()[:300])
print(json.dumps({'ok': True, 'did': did, 'procs': len(procs),
                  'cloudide': s.get('iCubeAuthInfo://icube.cloudide') or '',
                  'logs': logs[-40:]}, ensure_ascii=False))
'''


# ───────────────────────── 工具 ─────────────────────────
def _log(msg):
    rc.log(msg)


def _hosts(values):
    out = []
    for v in values:
        for x in str(v).replace('，', ',').split(','):
            x = x.strip()
            if x and x not in out:
                out.append(x)
    return out


def _digits(s):
    return ''.join(ch for ch in str(s or '') if ch.isdigit())


def _acct_phones(a):
    r = a.get('remark') or {}
    return [str(r.get(k) or '') for k in ('phone', 'phoneMasked', 'phone_masked')]


def _pick_account(items, query):
    q = str(query or '').strip()
    if not q:
        raise SystemExit('❌ 需要 --account（uid / 用户名 / 手机号片段，支持 151******98 这类掩码）')
    for a in items:
        if str(a.get('uid') or '').strip() == q:
            return a
    qd = _digits(q)

    def _hit(a):
        if q in rc.acct_name(a) or q in str(a.get('uid') or ''):
            return True
        for ph in _acct_phones(a):
            if ph and (q in ph or (qd and qd in _digits(ph))):
                return True
        return False

    hits = [a for a in items if _hit(a)]
    if not hits:
        raise SystemExit('❌ !trae.json 里找不到账号 %s' % q)
    if len(hits) > 1:
        raise SystemExit('❌ 账号 %s 匹配到多条：%s' % (q, ' / '.join(rc.acct_name(a) for a in hits)))
    return hits[0]


SECRET_KEYS = ('accessToken', 'refreshToken', 'access_token', 'refresh_token',
               'deviceKeyPem', 'devicePubPem')


def _mask_secrets(obj):
    """打印账号时隐藏凭据正文，避免 token/私钥进控制台与日志。"""
    if isinstance(obj, dict):
        return {k: ('%s…(%d chars)' % (v[:6], len(v))
                    if k in SECRET_KEYS and isinstance(v, str) and len(v) > 12
                    else _mask_secrets(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_mask_secrets(x) for x in obj]
    return obj


def _device_ids(item):
    """取目标账号自己的 DeviceID / MachineID（扁平条目或 device 子字典均可）。"""
    dev = item.get('device') if isinstance(item.get('device'), dict) else {}
    did = str(item.get('DeviceID') or dev.get('DeviceID') or '').strip()
    mid = str(item.get('MachineID') or dev.get('MachineID') or '').strip()
    return did, mid


def _build_payload(template, item, tag_b64):
    """用远端当前登录态做模板，构建目标账号的三个加密块。"""
    at = str(item.get('accessToken') or '').strip()
    rt = str(item.get('refreshToken') or '').strip()
    priv = str(item.get('deviceKeyPem') or '').strip()
    pub = str(item.get('devicePubPem') or '').strip()
    if not (at and rt and priv and pub):
        raise SystemExit('❌ 账号 %s 缺少 accessToken/refreshToken/设备密钥，无法切换'
                         % rc.acct_name(item))
    info = rc.fetch_userinfo(at) or {}
    uid = str(item.get('uid') or info.get('UserID') or '').strip()
    if not uid:
        raise SystemExit('❌ 账号缺少 uid')
    acc = dict(template)
    acc['token'] = at
    acc['refreshToken'] = rt
    exp = rc.jwt_exp(at)
    acc['expiredAt'] = (time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime(exp))
                        if exp else template.get('expiredAt'))
    acc['tokenReleaseAt'] = time.strftime('%Y-%m-%dT%H:%M:%S.000Z', time.gmtime())
    acc['userId'] = uid
    acc['account'] = {
        'username': info.get('ScreenName') or (item.get('remark') or {}).get('name') or ('用户' + uid),
        'iss': '', 'iat': 0, 'organization': '', 'work_country': '', 'email': '',
        'avatar_url': info.get('AvatarUrl') or '',
        'description': '', 'scope': 'marscode', 'loginScope': 'trae',
        'nonPlainTextMobile': info.get('NonPlainTextMobile')
        or (item.get('remark') or {}).get('phone') or (item.get('remark') or {}).get('phoneMasked') or '',
        'storeCountryCode': '', 'storeCountrySrc': '',
        'storeRegion': info.get('Region') or 'CN', 'userTag': 'cn',
        'migrateToSG': bool(info.get('MigrateToSG')),
    }
    cloudide = rc.enc_storage(json.dumps(acc, ensure_ascii=False, separators=(',', ':')))
    device = rc.enc_storage(json.dumps({'privateKeyPEM': priv, 'publicKeyPEM': pub},
                                       ensure_ascii=False, separators=(',', ':')))
    try:
        tag = json.loads(rc.dec_storage(tag_b64)[0])
    except Exception:
        tag = {}
    tag[uid] = 'cn'
    usertag = rc.enc_storage(json.dumps(tag, ensure_ascii=False, separators=(',', ':')))
    assert json.loads(rc.dec_storage(cloudide)[0])['userId'] == uid
    return uid, cloudide, device, usertag


def _fill(template, **kw):
    out = template
    for k, v in kw.items():
        out = out.replace('__%s__' % k, repr(v))
    return out


def _run_local(code):
    """在本机直接执行远端模板（模板本身只用标准库并 print 一行 JSON）。"""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        exec(compile(code, '<local-trae-switch>', 'exec'), {})
    lines = [l for l in buf.getvalue().strip().splitlines() if l.strip()]
    if not lines:
        raise SystemExit('❌ 本机模板没有输出')
    return json.loads(lines[-1])


def _remote_json(machine_cfg, code):
    if machine_cfg.get('__local__'):
        return _run_local(code)
    return rc.rpc_call(machine_cfg, code)


def _guard_local(remote_host, allow):
    if remote_host and remote_host.lower() == platform.node().lower() and not allow:
        raise SystemExit('❌ 远端 hostname 与本机相同（%s），为避免杀掉本机 Trae 已中止；'
                         '确需操作本机请加 --allow-local' % remote_host)


def _verify(machine_cfg, target_uid, wait, expected_device=''):
    time.sleep(max(wait, 0))
    data = _remote_json(machine_cfg, VERIFY_TEMPLATE)
    ok = False
    uid = ''
    try:
        acc = json.loads(rc.dec_storage(data['cloudide'])[0])
        uid = str(acc.get('userId') or '')
    except Exception as e:
        _log('  ⚠️ storage.json 解密失败: %s' % e)
    dev = str(data.get('did') or '')
    login_ok = any(('login success' in l) or ('loginSucceeded=true' in l)
                   or ('"user_is_login":true' in l) for l in data.get('logs', []))
    dev_ok = (not expected_device) or (dev == expected_device)
    if uid == target_uid and dev_ok:
        ok = True
    _log('  校验: 进程=%d 存储userId=%s 设备号=%s 日志login=%s'
         % (data.get('procs', 0), uid or '-', dev or '-', login_ok))
    for l in data.get('logs', [])[-8:]:
        _log('    ' + l)
    return ok, uid


def _machine(machines, host):
    key = rc.find_machine(machines, host)
    if not key:
        raise SystemExit('❌ 找不到机器 %s（可用: %s）' % (host, ', '.join(machines.keys())))
    cfg = machines.get(key) or {}
    if not rc.mqtt_channels(cfg):
        cfg = dict(cfg)
        ch = dict(DEFAULT_CHANNEL)
        ch['request_topic'] = key
        cfg['mqtt'] = [ch]
        _log('  机器 %s 未配置 mqtt，使用默认通道 topic=%s' % (key, key))
    return key, cfg


def _targets(machines, args):
    """没写 --host 时目标就是本机；否则按机器名解析成 MQTT 通道。"""
    hosts = _hosts(args.host)
    if not hosts:
        yield '本机', {'__local__': True}
        return
    for host in hosts:
        yield _machine(machines, host)


def _ask_yes(tip):
    """读一个按键做确认：Ctrl+C 只会被当成“取消”，不会生成 CTRL_C_EVENT。

    默认的 input() 在 Windows 控制台里按 Ctrl+C 会向整个控制台进程组广播
    CTRL_C_EVENT，Trae 本身也挂在这个控制台上时会被一起带走；这里临时关闭
    ENABLE_PROCESSED_INPUT，让 Ctrl+C 退化成普通字符 '\\x03'，只影响本脚本。
    """
    sys.stdout.write(tip)
    sys.stdout.flush()
    try:
        import ctypes
        import msvcrt
    except ImportError:
        try:
            return input().strip().lower() in ('y', 'yes', '是')
        except (EOFError, KeyboardInterrupt):
            return False
    k32 = ctypes.windll.kernel32
    h = k32.GetStdHandle(-10)          # STD_INPUT_HANDLE
    mode = ctypes.c_uint()
    if not k32.GetConsoleMode(h, ctypes.byref(mode)):
        try:
            return input().strip().lower() in ('y', 'yes', '是')
        except (EOFError, KeyboardInterrupt):
            print()
            return False
    old = mode.value
    k32.SetConsoleMode(h, old & ~0x0001)   # 清 ENABLE_PROCESSED_INPUT
    ans = False
    try:
        while True:
            ch = msvcrt.getwch()
            if ch in ('\x00', '\xe0'):         # 方向键等双字节键，吞掉
                msvcrt.getwch()
                continue
            if ch in ('y', 'Y'):
                ans = True
                break
            if ch in ('n', 'N', '\r', '\n', '\x1b', '\x03'):
                break
    except (KeyboardInterrupt, EOFError):
        ans = False
    finally:
        k32.SetConsoleMode(h, old)
        sys.stdout.write('\n')
        sys.stdout.flush()
    return ans


def _confirm_local_kill():
    """本机切换会杀掉并重启本机 Trae，首次杀进程前必须让用户确认。"""
    tip = ('\n⚠️ 即将结束本机 Trae CN 进程并切换账号。\n'
           '   注意：改动账号会切换工作区（当前工作区/会话会随账号变化）。\n'
           '   是否继续杀进程？[y/N] ')
    if not _ask_yes(tip):
        raise SystemExit('已取消，未做任何改动')


# ───────────────────────── 主流程 ─────────────────────────
def run_switch(machines, args):
    target = _pick_account(rc.load_config(args.config)['accounts'], args.account)
    print('🔎 解析到账号（凭据已脱敏）:')
    print(json.dumps(_mask_secrets(target), ensure_ascii=False, indent=2))
    _log('目标账号: %s (uid=%s, 机器=%s)' % (rc.acct_name(target), target.get('uid'), target.get('machine') or '-'))
    for key, cfg in _targets(machines, args):
        _log('── 机器 %s ──' % key)
        state = _remote_json(cfg, REMOTE_STATE)
        if not cfg.get('__local__'):
            _guard_local(state.get('host'), args.allow_local)
        old_uid = ''
        try:
            old_uid = str(json.loads(rc.dec_storage(state['cloudide'])[0]).get('userId') or '')
        except Exception:
            pass
        _log('  远端 host=%s 当前登录 uid=%s 设备号=%s exe=%s'
             % (state.get('host'), old_uid or '-', state.get('did') or '-', state.get('exe') or '-'))
        dev_did, dev_mid = _device_ids(target)
        want_uid = str(target.get('uid') or '').strip()
        hook_did = dev_did if (args.device_hook and dev_did) else ''
        hook_mid = dev_mid if hook_did else ''
        # 已经是目标账号且设备号一致时直接跳过：重复执行不会改文件、不会杀进程
        if (want_uid and old_uid == want_uid
                and (not hook_did or (state.get('did') or '') == hook_did)):
            _log('  ✅ 已是目标账号（uid=%s 设备号=%s），跳过改文件/杀进程'
                 % (old_uid, state.get('did') or '-'))
            continue
        if not state.get('cloudide') or not state.get('device'):
            raise SystemExit('❌ 远端 storage.json 缺少登录凭据（Trae 未登录？）')
        template = json.loads(rc.dec_storage(state['cloudide'])[0])
        uid, cloudide, device, usertag = _build_payload(template, target, state.get('usertag') or '')
        if args.device_hook and not dev_did:
            _log('  ⚠️ 目标账号缺少 DeviceID，自动关闭设备 hook')
        _log('  设备 hook=%s%s' % ('开启' if hook_did else '关闭',
                                  (' (%s / %s)' % (hook_did, hook_mid or '-')) if hook_did else ''))
        if args.dry_run:
            _log('  --dry-run：已构建云登录块=%d bytes、设备块=%d bytes，未写入'
                 % (len(cloudide), len(device)))
            continue
        exe = args.exe or str(cfg.get('traeExe') or '')
        code = _fill(SWITCH_TEMPLATE, CLOUDIDE=cloudide, DEVICE=device, USERTAG=usertag,
                     TARGET_UID=uid, DEVICE_ID=hook_did, MACHINE_ID=hook_mid,
                     EXE=exe, RESTART=not args.no_restart)
        if cfg.get('__local__') and not args.yes:
            _confirm_local_kill()
        res = _remote_json(cfg, code)
        if not res.get('ok'):
            raise SystemExit('❌ 切换失败: %s' % res.get('error'))
        hook = res.get('hook') or {}
        _log('  设备 hook 结果: on=%s ok=%s %s' % (hook.get('on'), hook.get('ok'), hook.get('msg')))
        _log('  已备份: %s' % res.get('backup'))
        _log('  已写入 userId=%s 设备键=%s，重启=%s' % (uid, res.get('device_key'), res.get('started')))
        if args.no_restart:
            _log('  --no-restart：未启动 Trae，跳过在线校验')
            continue
        ok, got = _verify(cfg, uid, args.wait, expected_device=hook_did)
        if not ok:
            raise SystemExit('❌ 校验未通过（userId=%s）；可执行 --restore 回滚' % (got or '-'))
        _log('  ✅ 切换成功，当前登录 userId=%s 设备号=%s' % (got, hook_did or '原生'))


def run_restore(machines, args):
    want = args.restore or ''
    for key, cfg in _targets(machines, args):
        _log('── 机器 %s ──' % key)
        state = _remote_json(cfg, REMOTE_STATE)
        if not cfg.get('__local__'):
            _guard_local(state.get('host'), args.allow_local)
        res = _remote_json(cfg, _fill(RESTORE_TEMPLATE, WANT=want))
        if not res.get('ok'):
            raise SystemExit('❌ 恢复失败: %s（备份: %s）'
                             % (res.get('error'), ', '.join(res.get('backups') or []) or '无'))
        _log('  已从 %s 恢复，恢复前备份=%s，重启=%s'
             % (res.get('restored_from'), res.get('current_backup'), res.get('started')))
        _verify(cfg, '', args.wait)


def main():
    ap = argparse.ArgumentParser(description='通过 MQTT RPC 切换远端 Trae CN 登录账号')
    ap.add_argument('--host', action='append', default=[],
                    help='机器名 / request_topic（可重复或逗号分隔）；不写则操作本机')
    ap.add_argument('--account','--acount','-a','-u', default='', help='目标账号：uid / 用户名 / 手机号片段')
    ap.add_argument('--restore', nargs='?', const='', default=None,
                    help='恢复远端最近一次备份；可指定备份文件名')
    ap.add_argument('--config', default=DEFAULT_CONFIG, help='配置文件（默认同目录 !trae.json）')
    ap.add_argument('--exe', default='', help='远端 Trae CN.exe 路径（默认自动探测）')
    ap.add_argument('--dry-run', action='store_true', help='只构建不写入')
    ap.add_argument('--no-restart', action='store_true', help='写入后不启动 Trae')
    ap.add_argument('--no-device-hook', dest='device_hook', action='store_false',
                    help='关闭设备号 hook（默认开启：把 main.js 的 mockDeviceId 固定为目标账号 DeviceID）')
    ap.add_argument('--wait', type=int, default=40, help='重启后等待校验秒数，默认 40')
    ap.add_argument('--repo', default=os.environ.get('TRAE_MQTT_REPO', ''), help='multi_mqtt 仓库路径')
    ap.add_argument('--allow-local', action='store_true', help='允许操作本机（危险，会杀掉本机 Trae）')
    ap.add_argument('--yes', '--no-ask', '-y', dest='yes', action='store_true',
                    help='全自动执行，不再询问（本机切换直接杀进程）')
    ap.add_argument('--no-log', action='store_true', help='不写日志文件')
    args = ap.parse_args()

    if not args.no_log:
        rc._LOG_PATH = LOG_FILE
    if args.repo:
        os.environ['TRAE_MQTT_REPO'] = args.repo
    elif not os.environ.get('TRAE_MQTT_REPO'):
        sibling = os.path.join(os.path.dirname(HERE), 'multi_mqtt')
        if os.path.isdir(sibling):
            os.environ['TRAE_MQTT_REPO'] = sibling
    if not args.host:
        _log('未指定 --host，操作本机（会杀掉并重启本机 Trae）')

    machines = rc.load_config(args.config)['machines']
    if args.restore is not None:
        run_restore(machines, args)
    else:
        run_switch(machines, args)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print('\n已中断（Ctrl+C）')
        sys.exit(130)
