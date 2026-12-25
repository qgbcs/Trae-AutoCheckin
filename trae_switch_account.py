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
  4. 设备 hook（默认开启）：把远端 main.js 里的设备号固定为目标账号自己的
     DeviceID，并把 machineId 换成目标账号的 MachineID，使远端设备身份与账号
     一致（可用 --no-device-hook 关闭）。不同 Trae build 的字段名会混淆
     （mockDeviceId / r 等），按构造器结构自动识别，无需按版本维护。
     Trae 静默升级会整包替换 main.js，hook 值被清空，之后续期就是
     20403 Token device not match → 掉登录；重跑同一条命令会自动重注入，
     也可以只用 --ensure 做"只修复不换账号"的守护（适合挂计划任务）。

使用：
  python trae_switch_account.py --host x230 --account 958324
  python trae_switch_account.py --host x230 --account 120262275367641
  python trae_switch_account.py --host x230 --account 958324 --dry-run
  python trae_switch_account.py --host x230 --account 958324 --no-restart
  python trae_switch_account.py --host x230 --account 958324 --no-device-hook
  python trae_switch_account.py --host x230 --ensure             # 只对齐 hook/机器号并重启
  python trae_switch_account.py --host x230 --windows            # 列出远端可见窗口（调试）
  python trae_switch_account.py --host x230 --console-log --lines 200   # 读 Trae 日志（文件）
  python trae_switch_account.py --host x230 --log-window                # 重开被关掉的日志窗口
  python trae_switch_account.py --host x230 --restore            # 回到最近一次备份
  python trae_switch_account.py --host x230 --restore storage.json.bak_20261130_210739

  省略 --host 即操作本机：
  python trae_switch_account.py --account 958324
  python trae_switch_account.py --account 958324 -y             # 全自动，不询问
  python trae_switch_account.py --restore

注意：
  - 不写 --host 时直接在本机执行切换/恢复（会杀掉并重启本机 Trae）。
  - 已经是目标账号且设备号/hook 一致时不再改文件、不杀进程；此时若 Trae 没有界面
    在跑（含只剩无窗口残留进程）会先清理再启动（--no-restart 可关闭）。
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

# 设备号 hook 的多版本实现。Trae 不同 build 会对属性名做混淆（同一版本号下
# 既有 mockDeviceId/deviceId 也有 r/j），所以不写死字段名，而是按构造器结构
# 匹配：this.<mock>="<val>",this.<mock>?(this.<dev>=this.<mock>,...)。四个远端
# 模板（状态/切换/修复/还原）共用这一份代码。
HOOK_FUNC = r'''
import re, os, json, time, hashlib

HOOK_SIDECAR = 'trae_switch_hook.json'
HOOK_MARK = '[ICDRS] (constructor)'
HOOK_RE = re.compile(
    r'this\.(\w+)="([^"]*)"\s*,\s*this\.\1\?\(\s*this\.(\w+)=this\.\1\s*,'
    r'\s*this\.(\w+)=this\.\1\s*,\s*this\.(\w+)=this\.\1\s*\)')
HOOK_LEGACY_RE = re.compile(r'this\.mockDeviceId\s*=\s*"[^"]*"')


def hook_scan(text):
    """识别设备号注入点，字段名按实际 build 捕获；找不到返回 None。"""
    mark = text.find(HOOK_MARK)
    found = []
    for m in HOOK_RE.finditer(text):
        mock, val, dev, rdid, ldid = m.groups()
        if 'has_device_id_updated_to_aha' not in text:
            continue
        if mark < 0 or abs(m.start() - mark) > 2048:
            continue
        if ('this.%s&&(this.%s=this.%s' % (mock, dev, mock)) not in text:
            continue
        found.append((m, mock, val, [dev, rdid, ldid]))
    if len(found) == 1:
        m, mock, val, fields = found[0]
        return {'strategy': 'structural', 'mock': mock, 'value': val,
                'fields': fields, 'start': m.start(), 'expr': m.group(0)}
    legacy = list(HOOK_LEGACY_RE.finditer(text))
    if len(legacy) == 1 and 'this.mockDeviceId&&(this.deviceId=this.mockDeviceId' in text:
        m = legacy[0]
        val = m.group(0).split('"')[1] if '"' in m.group(0) else ''
        return {'strategy': 'legacy', 'mock': 'mockDeviceId', 'value': val,
                'fields': [], 'start': m.start(), 'expr': m.group(0)}
    return None


def hook_meta_path(main_js):
    return os.path.join(os.path.dirname(main_js), HOOK_SIDECAR)


def hook_save_meta(main_js, text, info, did):
    ver = build = ''
    try:
        pkg = json.load(open(os.path.join(os.path.dirname(os.path.dirname(main_js)),
                                          'package.json'), encoding='utf-8'))
        ver = pkg.get('version') or ''
        build = pkg.get('buildId') or ''
    except Exception:
        pass
    meta = {'strategy': info['strategy'], 'mock': info['mock'],
            'original': info['value'], 'did': did, 'version': ver, 'buildId': build,
            'sha256': hashlib.sha256(text.encode('utf-8', 'replace')).hexdigest(),
            'at': time.strftime('%Y-%m-%d %H:%M:%S')}
    try:
        p = hook_meta_path(main_js)
        tmp = p + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(meta, f, ensure_ascii=False, indent=2)
        os.replace(tmp, p)
    except Exception:
        pass
    return meta


def hook_load_meta(main_js):
    try:
        return json.load(open(hook_meta_path(main_js), encoding='utf-8'))
    except Exception:
        return {}


def hook_apply(text, did, main_js):
    """写入设备号；已是目标值时不改文件。返回 (new_text, state)。"""
    info = hook_scan(text)
    if not info:
        return text, 'unsupported'
    if info['value'] == did:
        return text, 'already'
    old = 'this.%s="%s"' % (info['mock'], info['value'])
    new = text[:info['start']] + 'this.%s="%s"' % (info['mock'], did) \
        + text[info['start'] + len(old):]
    hook_save_meta(main_js, new, info, did)
    return new, 'applied'


def hook_clear(text, main_js):
    """还原注入点：优先用 sidecar 记录的原值；字段名不匹配则回退为空串。"""
    info = hook_scan(text)
    if not info:
        return text, 'unsupported'
    meta = hook_load_meta(main_js)
    original = meta.get('original') if meta.get('mock') == info['mock'] else ''
    original = original or ''
    if info['value'] == original:
        return text, 'already'
    old = 'this.%s="%s"' % (info['mock'], info['value'])
    new = text[:info['start']] + 'this.%s="%s"' % (info['mock'], original) \
        + text[info['start'] + len(old):]
    return new, 'applied'
'''

# ───────────────────────── 远端代码 ─────────────────────────
# 进程/界面探测：进程数不等于“Trae 在跑”——崩溃或被掐掉窗口后只剩无窗口的残留
# 进程，单实例锁会把新进程挡掉，所以必须看有没有可见顶层窗口。
PROC_FUNC = r'''
def trae_pids():
    try:
        out = subprocess.run(['tasklist', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                             errors='replace', timeout=20).stdout
    except Exception:
        return []
    pids = []
    for line in out.splitlines():
        if 'Trae CN.exe' not in line:
            continue
        cells = [c.strip('"') for c in line.split('","')]
        if len(cells) >= 2 and cells[1].strip().isdigit():
            pids.append(int(cells[1].strip()))
    return pids


def trae_ui(pids):
    """属于这些 pid 的可见顶层窗口数；枚举失败返回 -1（此时不允许据此杀进程）。"""
    if not pids:
        return 0
    try:
        import ctypes
        from ctypes import wintypes
        u32 = ctypes.windll.user32
        hit = []
        PROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)

        def _cb(hwnd, lp):
            if u32.IsWindowVisible(hwnd):
                pid = wintypes.DWORD()
                u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value in pids:
                    hit.append(pid.value)
            return True

        u32.EnumWindows(PROC(_cb), 0)
        return len(hit)
    except Exception:
        return -1
'''

REMOTE_STATE = HOOK_FUNC + PROC_FUNC + r'''
import os, json, platform, subprocess, re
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
# 是否真的在跑：账号/hook 已一致时，脚本要能把没起来的 Trae 拉起来，而不是什么都不做
pids = trae_pids()
ui = trae_ui(pids)
# Trae 没在跑时进程探测不到 exe，按安装路径兜底，这样 hook 现状和启动路径都还能拿到
if not exe:
    for c in (r'D:\Trae CN\Trae CN.exe',
              os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Programs', 'Trae CN', 'Trae CN.exe'),
              os.path.join(os.environ.get('PROGRAMFILES', ''), 'Trae CN', 'Trae CN.exe')):
        if os.path.isfile(c):
            exe = c
            break
# 版本与 hook 现状：Trae 静默升级会整包替换 main.js，hook 值随之被清空
ver = ''
try:
    ver = json.load(open(os.path.join(os.path.dirname(exe), 'resources', 'app', 'package.json'),
                         encoding='utf-8')).get('version') or ''
except Exception:
    pass
mock = ''
main_js = os.path.join(os.path.dirname(exe), 'resources', 'app', 'out', 'main.js') if exe else ''
try:
    _cur = open(main_js, encoding='utf-8', newline='', errors='replace').read()
    _h = hook_scan(_cur) or {}
    mock = _h.get('value') or ''
except Exception:
    pass
print(json.dumps({'ok': True, 'path': p, 'host': platform.node(), 'did': did, 'exe': exe,
                  'running': len(pids), 'ui': ui,
                  'ui_alive': 1 if ((ui > 0) or (ui < 0 and pids)) else 0,
                  'cloudide': s.get('iCubeAuthInfo://icube.cloudide') or '',
                  'device': s.get('iCubeAuthInfo://icube-dc:' + did) if did else '',
                  'usertag': s.get('iCubeAuthInfo://usertag') or '',
                  'machine_id': (s.get('telemetry.machineId') or ''),
                  'ver': ver, 'mock': mock}, ensure_ascii=False))
'''

REMOTE_TEMPLATE = r'''
import os, json, glob
base = os.path.join(os.environ['APPDATA'], 'Trae CN', 'User', 'globalStorage')
p = os.path.join(base, 'storage.json')
picked = cloudide = usertag = device = did = ''
for f in sorted(glob.glob(p + '.bak_*'), reverse=True):
    try:
        s = json.load(open(f, encoding='utf-8'))
    except Exception:
        continue
    c = s.get('iCubeAuthInfo://icube.cloudide') or ''
    if not c:
        continue
    for k in s:
        if k.startswith('iCubeAuthInfo://icube-dc:'):
            d = k.split(':')[-1].strip()
            if d.isdigit():
                did = d
                break
    picked, cloudide = os.path.basename(f), c
    usertag = s.get('iCubeAuthInfo://usertag') or ''
    device = s.get('iCubeAuthInfo://icube-dc:' + did) if did else ''
    break
print(json.dumps({'ok': True, 'picked': picked, 'cloudide': cloudide,
                  'usertag': usertag, 'device': device, 'did': did}, ensure_ascii=False))
'''

# 远端启动 Trae 的公共函数：Trae 本体用 DETACHED_PROCESS 起（不附着任何控制台），
# stdout/stderr 写日志文件；另外开一个 powershell tail 窗口显示同一份日志。
# 关掉那个日志窗口只结束 tail，Trae 继续跑。
# （旧做法是 cmd + CREATE_NEW_CONSOLE，Trae 附着在控制台上，关窗口会发
#   CTRL_CLOSE_EVENT，控制台里所有进程包括 Trae 一起被杀。）
START_FUNC = r'''
def _log_path(exe=''):
    return os.path.join(os.environ.get('TEMP') or os.path.dirname(exe or '') or '.',
                        'trae_cn_stdout.log')


def _tail(exe='', log=''):
    """开一个独立的日志窗口（powershell tail）。关掉只结束 tail，Trae 不受影响。
    日志窗口被误关后可以再调一次重新显示，不需要重启 Trae。"""
    log = log or _log_path(exe)
    script = ('$Host.UI.RawUI.WindowTitle = "Trae CN 日志 - 关闭本窗口不会退出 Trae"; '
              'Write-Host "提示：本窗口只显示 Trae 日志，关闭它不会退出 Trae CN。" '
              '-ForegroundColor Yellow; '
              "Get-Content -LiteralPath '%s' -Encoding UTF8 -Wait -Tail 300"
              % log.replace("'", "''"))
    errs = []
    try:
        import base64
        b64 = base64.b64encode(script.encode('utf-16-le')).decode('ascii')
        for extra in (0x01000000, 0):
            try:
                subprocess.Popen(['powershell', '-NoProfile', '-EncodedCommand', b64],
                                 creationflags=0x00000010 | extra, close_fds=True)
                return True, 'tail'
            except Exception as e:
                errs.append(repr(e))
    except Exception as e:
        errs.append(repr(e))
    return False, ' | '.join(errs)


def _start(exe):
    errs = []
    log = _log_path(exe)
    try:
        open(log, 'wb').close()                     # 每次启动清空日志
        fh = open(log, 'ab', buffering=0)
        try:
            for extra in (0x01000000, 0):           # 尝试从 RPC server 的 job 里脱离
                try:
                    subprocess.Popen([exe], cwd=os.path.dirname(exe) or None,
                                     stdout=fh, stderr=subprocess.STDOUT,
                                     creationflags=0x00000008 | extra, close_fds=True)
                    break
                except Exception as e:
                    errs.append(repr(e))
            else:
                raise RuntimeError('DETACHED_PROCESS 启动失败')
        finally:
            fh.close()
    except Exception:
        try:
            os.startfile(exe)
            return True, 'fallback:startfile'
        except Exception as e:
            errs.append(repr(e))
        return False, ' | '.join(errs)
    # 日志窗口：powershell 是控制台程序，CREATE_NEW_CONSOLE 一定建得出独立窗口
    ok, msg = _tail(exe, log)
    return True, ('detached+tail' if ok else 'detached(日志窗口未开: %s)' % msg)
'''

# 只重开日志窗口：日志窗口被关掉后用，不改账号、不动 Trae 进程。
REMOTE_TAIL_TEMPLATE = START_FUNC + r'''
import os, json, platform
log = _log_path('')
r = {'ok': True, 'host': platform.node(), 'path': log}
if not os.path.isfile(log):
    r['ok'] = False
    r['error'] = '日志文件不存在（Trae 不是本脚本启动的，或还没启动过）'
else:
    try:
        r['total'] = len(open(log, encoding='utf-8', errors='replace').read().splitlines())
        r['mtime'] = int(os.path.getmtime(log))
    except Exception as e:
        r['total'] = -1
    r['shown'], r['mode'] = _tail('', log)
    if not r['shown']:
        r['ok'] = False
        r['error'] = r['mode']
print(json.dumps(r, ensure_ascii=False))
'''

# Trae 已经脱离控制台，读日志窗口的屏幕缓冲区意义不大；--console-log 直接读日志文件。
REMOTE_LOG_TEMPLATE = r'''
import os, json
LINES = __LINES__
log = os.path.join(os.environ.get('TEMP') or '.', 'trae_cn_stdout.log')
r = {'ok': False, 'path': log}
try:
    rows = open(log, encoding='utf-8', errors='replace').read().splitlines()
    while rows and not rows[-1].strip():
        rows.pop()
    r.update({'ok': True, 'total': len(rows), 'lines': rows[-LINES:] if LINES else rows,
              'mtime': int(os.path.getmtime(log))})
except Exception as e:
    r['error'] = repr(e)
print(json.dumps(r, ensure_ascii=False))
'''

REMOTE_WINDOWS = r'''
import ctypes, json, subprocess
from ctypes import wintypes
u32 = ctypes.windll.user32
names = {}
try:
    out = subprocess.run(['tasklist', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                         errors='replace', timeout=20).stdout
    for line in out.splitlines():
        cells = [c.strip('"') for c in line.split('","')]
        if len(cells) >= 2:
            names.setdefault(int(cells[1]), cells[0])
except Exception:
    pass
rows = []
PROC = ctypes.WINFUNCTYPE(ctypes.c_bool, wintypes.HWND, wintypes.LPARAM)
def _cb(hwnd, lp):
    pid = wintypes.DWORD()
    u32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    title = ctypes.create_unicode_buffer(512)
    u32.GetWindowTextW(hwnd, title, 512)
    cls = ctypes.create_unicode_buffer(256)
    u32.GetClassNameW(hwnd, cls, 256)
    vis = bool(u32.IsWindowVisible(hwnd))
    if vis or title.value:
        rows.append({'pid': pid.value, 'name': names.get(pid.value, '?'),
                     'cls': cls.value, 'vis': vis, 'title': title.value[:90]})
    return True
u32.EnumWindows(PROC(_cb), 0)
print(json.dumps({'ok': True, 'host': __import__('platform').node(), 'windows': rows},
                 ensure_ascii=False))
'''

CONSOLE_LOG_TEMPLATE = r'''
import os, json, subprocess, sys, tempfile
LINES = __LINES__
# RPC server 自己占着控制台，AttachConsole 必须换个没有控制台的进程来做，
# 所以用 DETACHED_PROCESS 起一个 helper 读屏幕缓冲区，读完回传文本。
HELPER = r"""
import ctypes, sys
from ctypes import wintypes
k32 = ctypes.windll.kernel32
if not k32.AttachConsole(int(sys.argv[1])):
    sys.stdout.write('ATTACH_FAIL:%d' % k32.GetLastError())
    raise SystemExit(2)
k32.CreateFileW.restype = wintypes.HANDLE
h = k32.CreateFileW('CONOUT$', 0x80000000 | 0x40000000, 3, None, 3, 0, None)
class COORD(ctypes.Structure):
    _fields_ = [('X', ctypes.c_short), ('Y', ctypes.c_short)]
class RECT(ctypes.Structure):
    _fields_ = [('Left', ctypes.c_short), ('Top', ctypes.c_short),
                ('Right', ctypes.c_short), ('Bottom', ctypes.c_short)]
class CSBI(ctypes.Structure):
    _fields_ = [('dwSize', COORD), ('dwCursorPosition', COORD), ('wAttributes', ctypes.c_ushort),
                ('srWindow', RECT), ('dwMaximumWindowSize', COORD)]
csbi = CSBI()
k32.GetConsoleScreenBufferInfo(h, ctypes.byref(csbi))
w, hgt = csbi.dwSize.X, csbi.dwSize.Y
buf = ctypes.create_unicode_buffer(w + 1)
rows = []
for y in range(hgt):
    n = wintypes.DWORD()
    k32.ReadConsoleOutputCharacterW(h, buf, w, COORD(0, y), ctypes.byref(n))
    rows.append(buf.value.rstrip())
sys.stdout.write('\n'.join(rows))
"""
tmp = os.path.join(tempfile.gettempdir(), '_trae_conread_%d.py' % os.getpid())
with open(tmp, 'w', encoding='utf-8') as f:
    f.write(HELPER)
res = {'ok': False, 'errors': []}
try:
    tl = subprocess.run(['tasklist', '/fo', 'csv', '/nh'], capture_output=True, text=True,
                        errors='replace', timeout=20).stdout
    pids = []
    for line in tl.splitlines():
        if 'Trae CN.exe' in line:
            cells = [c.strip('"') for c in line.split('","')]
            if len(cells) >= 2 and cells[1].isdigit():
                pids.append(int(cells[1]))
    res['trae_pids'] = pids
    for pid in sorted(pids):
        r = subprocess.run([sys.executable, tmp, str(pid)], capture_output=True, text=True,
                           errors='replace', timeout=40, creationflags=0x00000008)
        body = (r.stdout or '')
        if body.strip() and not body.startswith('ATTACH_FAIL'):
            rows = body.splitlines()
            while rows and not rows[-1].strip():   # 缓冲区尾部是空白，先裁掉再取尾部 N 行
                rows.pop()
            res.update({'ok': True, 'pid': pid, 'total': len(rows),
                        'lines': rows[-LINES:] if LINES else rows})
            break
        res['errors'].append({'pid': pid, 'err': (body or r.stderr or '')[:80]})
finally:
    try:
        os.remove(tmp)
    except Exception:
        pass
print(json.dumps(res, ensure_ascii=False))
'''

SWITCH_TEMPLATE = START_FUNC + HOOK_FUNC + r'''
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
hook_ok = False
hook_msg = ''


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
        patched, st = hook_apply(_rd(main_js), DEVICE_ID, main_js)
        if st == 'unsupported':
            raise RuntimeError('main.js 没有可识别的设备号注入点(版本可能已变)')
        if st == 'applied':
            r['hook_backup_js'] = _bak_js(main_js)
            _wr(main_js, patched)
        info = hook_scan(_rd(main_js)) or {}
        hook_ok = info.get('value') == DEVICE_ID
        hook_msg = ('%s=%s（%s）' % (info.get('mock') or DEVICE_ID, DEVICE_ID,
                                     info.get('strategy') or '-')) if hook_ok else '注入未生效'
    except Exception as e:
        hook_msg = repr(e)
elif main_js and os.path.isfile(main_js):
    try:
        patched, st = hook_clear(_rd(main_js), main_js)
        if st == 'applied':
            r['hook_backup_js'] = _bak_js(main_js)
            _wr(main_js, patched)
            hook_msg = '已解除设备号 hook'
        elif st == 'already':
            hook_msg = 'main.js 未处于 hook 状态'
        else:
            hook_msg = 'main.js 没有可识别的设备号注入点'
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
        r['started'], r['start_mode'] = _start(exe)
        if not r['started']:
            r['start_error'] = r['start_mode']
    else:
        r['started'] = False
print(json.dumps(r, ensure_ascii=False))
'''

# 只启动、不改任何东西：账号/设备号已经一致时，用它把没在跑的 Trae 拉起来。
START_ONLY_TEMPLATE = START_FUNC + PROC_FUNC + r'''
import os, json, subprocess, time, platform
EXE_OVERRIDE = __EXE__


def _find_exe():
    cands = [EXE_OVERRIDE]
    try:
        out = subprocess.run(['wmic', 'process', 'where', "name='Trae CN.exe'",
                              'get', 'ExecutablePath', '/format:list'],
                             capture_output=True, text=True, errors='replace', timeout=20).stdout
        for line in out.splitlines():
            if line.startswith('ExecutablePath='):
                cands.append(line.split('=', 1)[1].strip())
    except Exception:
        pass
    cands += [r'D:\Trae CN\Trae CN.exe',
              os.path.join(os.environ.get('LOCALAPPDATA', ''), 'Programs', 'Trae CN', 'Trae CN.exe'),
              os.path.join(os.environ.get('PROGRAMFILES', ''), 'Trae CN', 'Trae CN.exe')]
    for c in cands:
        if c and os.path.isfile(c):
            return c
    return ''


def _kill_all():
    left = []
    for _ in range(4):
        subprocess.run(['taskkill', '/IM', 'Trae CN.exe', '/F'], capture_output=True, text=True,
                       timeout=30)
        time.sleep(2)
        left = trae_pids()
        if not left:
            break
    return left


r = {'ok': True, 'host': platform.node()}
pids = trae_pids()
ui = trae_ui(pids)
r['exe'] = exe = _find_exe()
r['running'] = len(pids)
r['ui'] = ui
r['started'] = False
r['killed'] = 0
# 有可见窗口才算“真在跑”；只剩无窗口的残留进程（崩溃/窗口被掐）时先清掉，
# 否则单实例锁会把新进程挡回去，看起来启动了却没有界面。
if (ui > 0) or (ui < 0 and pids):
    r['already_running'] = 1
elif not exe:
    r['ok'] = False
    r['error'] = '找不到 Trae CN.exe（可用 --exe 指定）'
else:
    if pids:
        left = _kill_all()
        r['killed'] = len(pids)
        r['after_kill'] = len(left)
        if left:
            r['ok'] = False
            r['error'] = '残留 Trae 进程 %d 个杀不掉，未启动' % len(left)
    if r['ok']:
        r['started'], r['start_mode'] = _start(exe)
        for _ in range(20):          # 等进程真的出现，别把“起来就退”当成启动成功
            if not r['started'] or trae_pids():
                break
            time.sleep(1)
        pids = trae_pids()
        r['running'] = len(pids)
        r['ui'] = trae_ui(pids)
        if r['started'] and not pids:
            r['started'] = False
            r['error'] = '启动后进程未出现'
print(json.dumps(r, ensure_ascii=False))
'''

RESTORE_TEMPLATE = START_FUNC + HOOK_FUNC + r'''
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
                patched, st = hook_clear(cur, main_js)
                if st == 'applied':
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
            r['started'], r['start_mode'] = _start(exe)
            if not r['started']:
                r['start_error'] = r['start_mode']
        else:
            r['started'] = False
print(json.dumps(r, ensure_ascii=False))
'''

ENSURE_TEMPLATE = START_FUNC + HOOK_FUNC + r'''
import os, json, subprocess, time, platform, shutil, re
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
    r['error'] = 'Trae CN 未能完全退出，已中止修复'
else:
    main_js = os.path.join(os.path.dirname(exe), 'resources', 'app', 'out', 'main.js') if exe else ''
    if main_js and os.path.isfile(main_js):
        try:
            cur = open(main_js, encoding='utf-8', newline='', errors='replace').read()
            patched, st = hook_apply(cur, DEVICE_ID, main_js)
            if st == 'applied':
                shutil.copyfile(main_js, main_js + '.bak_trae_switch_' + time.strftime('%Y%m%d_%H%M%S'))
                tmp_js = main_js + '.tmp_trae_switch'
                with open(tmp_js, 'w', encoding='utf-8', newline='') as f:
                    f.write(patched)
                os.replace(tmp_js, main_js)
                r['hook_patched'] = True
            elif st == 'already':
                r['hook_patched'] = False
            else:
                r['hook_patched'] = False
                r['hook_error'] = 'main.js 没有可识别的设备号注入点(版本可能已变)'
        except Exception as e:
            r['hook_patched'] = False
            r['hook_error'] = repr(e)
    else:
        r['hook_patched'] = False
        r['hook_error'] = '找不到 main.js'
    s = json.load(open(p, encoding='utf-8'))
    if MACHINE_ID and s.get('telemetry.machineId') != MACHINE_ID:
        s['telemetry.machineId'] = MACHINE_ID
        tmp = p + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(s, f, ensure_ascii=False, separators=(',', ':'))
        os.replace(tmp, p)
        r['machine_id'] = MACHINE_ID
    if RESTART and exe:
        r['started'], r['start_mode'] = _start(exe)
        if not r['started']:
            r['start_error'] = r['start_mode']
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
        raise SystemExit('[X] 需要 --account（uid / 用户名 / 手机号片段，支持 151******98 这类掩码）')
    for a in items:
        if str(a.get('uid') or '').strip() == q or q in rc.uid_aliases(a):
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
        raise SystemExit('[X] !trae.json 里找不到账号 %s' % q)
    if len(hits) > 1:
        raise SystemExit('[X] 账号 %s 匹配到多条：%s' % (q, ' / '.join(rc.acct_name(a) for a in hits)))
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
        raise SystemExit('[X] 账号 %s 缺少 accessToken/refreshToken/设备密钥，无法切换'
                         % rc.acct_name(item))
    info = rc.fetch_userinfo(at) or {}
    uid = str(item.get('uid') or info.get('UserID') or '').strip()
    if not uid:
        raise SystemExit('[X] 账号缺少 uid')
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
        raise SystemExit('[X] 本机模板没有输出')
    return json.loads(lines[-1])


def _remote_json(machine_cfg, code):
    if machine_cfg.get('__local__'):
        return _run_local(code)
    return rc.rpc_call(machine_cfg, code)


def _guard_local(remote_host, allow):
    if remote_host and remote_host.lower() == platform.node().lower() and not allow:
        raise SystemExit('[X] 远端 hostname 与本机相同（%s），为避免杀掉本机 Trae 已中止；'
                         '确需操作本机请加 --allow-local' % remote_host)


def _template_from_backup(cfg, state):
    """远端已登出（storage.json 没有 cloudide 块）时，用历史备份里的登录块当模板。

    模板只提供 JSON 结构（host / userRegion / uidFusionInfo 等），token、设备块
    和 usertag 全部由目标账号重新生成，不会把备份里的旧账号凭据写回去。
    """
    _log('  [!] 远端未登录（storage.json 无 cloudide 块，uid=%s），改用历史备份登录块作模板'
         % (state.get('uid') or '-'))
    data = _remote_json(cfg, REMOTE_TEMPLATE)
    if not data.get('cloudide') or not data.get('device'):
        raise SystemExit('[X] 远端 storage.json 缺少登录凭据，备份里也没有可用模板（Trae 未登录？）')
    _log('  模板来源: %s（备份设备号 %s）' % (data.get('picked') or '-', data.get('did') or '-'))
    return data


def _verify(machine_cfg, target_uid, wait, expected_device='', aliases=()):
    time.sleep(max(wait, 0))
    data = _remote_json(machine_cfg, VERIFY_TEMPLATE)
    ok = False
    uid = ''
    try:
        acc = json.loads(rc.dec_storage(data['cloudide'])[0])
        uid = str(acc.get('userId') or '')
    except Exception as e:
        _log('  [!] storage.json 解密失败: %s' % e)
    dev = str(data.get('did') or '')
    login_ok = any(('login success' in l) or ('loginSucceeded=true' in l)
                   or ('"user_is_login":true' in l) for l in data.get('logs', []))
    dev_ok = (not expected_device) or (dev == expected_device)
    # 服务端会把账号 uid 融合成新 uid（日志里的 old_uid → new_uid），两者都算命中
    want = {str(target_uid or '').strip()} | {str(x or '').strip() for x in (aliases or ())}
    want.discard('')
    if uid and uid in want and dev_ok:
        ok = True
    elif uid and want and login_ok and dev_ok:
        # 设备一致且客户端自己报登录成功，uid 却对不上：就是服务端刚做的 uid 融合，
        # 记为成功并让调用方把新 uid 写进 uidAlias。
        ok = True
        _log('  [i] uid 与目标不一致但设备一致且登录成功，判定为服务端 uid 融合（%s → %s）'
             % ('/'.join(sorted(want)), uid))
    _log('  校验: 进程=%d 存储userId=%s 设备号=%s 日志login=%s'
         % (data.get('procs', 0), uid or '-', dev or '-', login_ok))
    for l in data.get('logs', [])[-8:]:
        _log('    ' + l)
    return ok, uid


def _machine(machines, host):
    key = rc.find_machine(machines, host)
    if not key:
        raise SystemExit('[X] 找不到机器 %s（可用: %s）' % (host, ', '.join(machines.keys())))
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
    tip = ('\n[!] 即将结束本机 Trae CN 进程并切换账号。\n'
           '   注意：改动账号会切换工作区（当前工作区/会话会随账号变化）。\n'
           '   是否继续杀进程？[y/N] ')
    if not _ask_yes(tip):
        raise SystemExit('已取消，未做任何改动')


# ───────────────────────── 主流程 ─────────────────────────
def run_switch(machines, args):
    target = _pick_account(rc.load_config(args.config)['accounts'], args.account)
    print('[?] 解析到账号（凭据已脱敏）:')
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
        _log('  远端 Trae 版本=%s 当前 hook 设备号=%s 机器号=%s 进程=%s 窗口=%s'
             % (state.get('ver') or '-', state.get('mock') or '(空)',
                (state.get('machine_id') or '')[:16] or '-',
                state.get('running'), state.get('ui')))
        dev_did, dev_mid = _device_ids(target)
        want_uid = str(target.get('uid') or '').strip()
        want_uids = {want_uid} | set(rc.uid_aliases(target))
        want_uids.discard('')
        hook_did = dev_did if (args.device_hook and dev_did) else ''
        hook_mid = dev_mid if hook_did else ''
        # Trae 静默升级会整包替换 main.js，把 hook 值冲掉；这时即使账号没变
        # 也要重注入并重启，否则下次续期就是 20403 Token device not match → 掉登录。
        if hook_did and (state.get('mock') or '') != hook_did:
            _log('  [!] hook 已失效（当前值=%s ≠ 目标 %s），Trae %s 升级会覆盖它，本次重新注入'
                 % (state.get('mock') or '(空)', hook_did, state.get('ver') or '-'))
        # 已经是目标账号且设备号/hook 都一致时不再改文件、不杀进程；但 Trae 没在跑就要拉起来
        if (old_uid and old_uid in want_uids
                and (not hook_did or ((state.get('did') or '') == hook_did
                                      and (state.get('mock') or '') == hook_did))):
            _log('  [OK] 已是目标账号（uid=%s 设备号=%s hook 一致），跳过改文件/杀进程'
                 % (old_uid, state.get('did') or '-'))
            if state.get('ui_alive'):
                _log('  [OK] Trae 已在运行（进程 %s，可见窗口 %s），无需启动'
                     % (state.get('running'), state.get('ui')))
            elif args.dry_run:
                _log('  --dry-run：Trae 没有界面在跑（进程 %s，窗口 %s），不启动'
                     % (state.get('running'), state.get('ui')))
            elif args.no_restart:
                _log('  --no-restart：Trae 没有界面在跑（进程 %s，窗口 %s），不启动'
                     % (state.get('running'), state.get('ui')))
            else:
                res = _remote_json(cfg, _fill(START_ONLY_TEMPLATE,
                                              EXE=args.exe or str(cfg.get('traeExe') or '')
                                              or str(state.get('exe') or '')))
                if res.get('killed'):
                    _log('  [i] 先清理 %s 个无窗口的残留 Trae 进程（剩余 %s）'
                         % (res.get('killed'), res.get('after_kill')))
                if res.get('started'):
                    _log('  [OK] Trae 没在跑，已启动（%s）进程=%s 窗口=%s exe=%s'
                         % (res.get('start_mode') or '-', res.get('running'),
                            res.get('ui'), res.get('exe') or '-'))
                else:
                    _log('  [!] Trae 没在跑且启动失败: %s（exe=%s）'
                         % (res.get('error') or res.get('start_mode') or res, res.get('exe') or '-'))
            continue
        if not state.get('cloudide') or not state.get('device'):
            state = _template_from_backup(cfg, state)
        template = json.loads(rc.dec_storage(state['cloudide'])[0])
        uid, cloudide, device, usertag = _build_payload(template, target, state.get('usertag') or '')
        if args.device_hook and not dev_did:
            _log('  [!] 目标账号缺少 DeviceID，自动关闭设备 hook')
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
            raise SystemExit('[X] 切换失败: %s' % res.get('error'))
        hook = res.get('hook') or {}
        _log('  设备 hook 结果: on=%s ok=%s %s' % (hook.get('on'), hook.get('ok'), hook.get('msg')))
        _log('  已备份: %s' % res.get('backup'))
        _log('  已写入 userId=%s 设备键=%s，重启=%s' % (uid, res.get('device_key'), res.get('started')))
        if args.no_restart:
            _log('  --no-restart：未启动 Trae，跳过在线校验')
            continue
        ok, got = _verify(cfg, uid, args.wait, expected_device=hook_did,
                          aliases=rc.uid_aliases(target))
        if not ok:
            raise SystemExit('[X] 校验未通过（userId=%s）；可执行 --restore 回滚' % (got or '-'))
        _log('  [OK] 切换成功，当前登录 userId=%s 设备号=%s' % (got, hook_did or '原生'))
        if got and got != uid:
            _log('  [i] 服务端已把 uid %s 融合为 %s，记为别名，后续按任意一个都能匹配到同一账号'
                 % (uid, got))
            _remember_uid_alias(args, target.get('uid'), got)


def _remember_uid_alias(args, primary_uid, fused_uid):
    """把服务端融合出来的新 uid 追加到账号的 uidAlias，避免下次抓取变成两条账号。

    只是附加信息，写失败一律降级为日志，不影响切换主流程。
    """
    try:
        cfg = rc.load_config(args.config)
        item = rc.find_account(cfg['accounts'], primary_uid, '')
        if not item or not rc.add_uid_alias(item, fused_uid):
            return
        rc.save_items(args.config, cfg['accounts'])
        _log('  已写回 uidAlias=%s → %s' % (rc.uid_aliases(item), os.path.basename(args.config)))
    except Exception as e:
        _log('  [!] uidAlias 写回失败（不影响本次切换）: %r' % e)


def run_windows(machines, args):
    """列出远端可见窗口（调试用）：确认 Trae 有没有自己的控制台窗口。"""
    for key, cfg in _targets(machines, args):
        _log('── 机器 %s ──' % key)
        data = _remote_json(cfg, REMOTE_WINDOWS)
        rows = data.get('windows') or []
        print('  %-6s %-20s %-24s %s' % ('PID', '进程', '窗口类', '标题'))
        for w in rows:
            print('  %-6s %-20s %-24s %s' % (w.get('pid'), (w.get('name') or '?')[:20],
                                             (w.get('cls') or '')[:24], w.get('title') or ''))
        _log('  共 %d 个窗口' % len(rows))


def run_log_window(machines, args):
    """只重开日志窗口（不改账号、不重启 Trae）。日志窗口被关掉后用。"""
    for key, cfg in _targets(machines, args):
        _log('── 机器 %s ──' % key)
        data = _remote_json(cfg, REMOTE_TAIL_TEMPLATE)
        if not data.get('ok'):
            _log('  [!] 日志窗口没起来: %s（%s）' % (data.get('error'), data.get('path')))
            continue
        _log('  [OK] 日志窗口已重开（日志 %s，%s 行）'
             % (data.get('path'), data.get('total')))


def run_console_log(machines, args):
    """读远端 Trae 的输出（只读，不重启、不改任何文件）。

    Trae 现在脱离控制台启动，输出落在 %TEMP%\\trae_cn_stdout.log，优先读这个文件；
    读不到（老版本起的进程）再退回读控制台窗口的屏幕缓冲区。
    """
    lines = int(getattr(args, 'lines', 200) or 0)
    for key, cfg in _targets(machines, args):
        _log('── 机器 %s ──' % key)
        data = _remote_json(cfg, _fill(REMOTE_LOG_TEMPLATE, LINES=lines))
        if data.get('ok'):
            rows = data.get('lines') or []
            print('  ── 日志文件 %s，共 %s 行，显示尾部 %s 行 ──'
                  % (data.get('path'), data.get('total'), len(rows)))
            for l in rows:
                print('  ' + l)
            continue
        _log('  [!] 读不到日志文件（%s），改读控制台缓冲区' % (data.get('error') or '-'))
        data = _remote_json(cfg, _fill(CONSOLE_LOG_TEMPLATE, LINES=lines))
        if not data.get('ok'):
            _log('  [!] 读不到控制台缓冲区（Trae 可能没有独立控制台）：%s'
                 % (data.get('errors') or data))
            continue
        rows = data.get('lines') or []
        print('  ── Trae pid=%s，缓冲区共 %s 行，显示尾部 %s 行 ──'
              % (data.get('pid'), data.get('total'), len(rows)))
        for l in rows:
            print('  ' + l)


def run_ensure(machines, args):
    """守护：只对齐远端设备号 / hook / 机器号并重启，不碰账号。

    Trae 静默升级会整包替换 main.js，把 hook 值冲掉，之后续期必然
    20403 Token device not match → 掉登录。这个模式只做修复，已在状态就什么都不做，
    可以直接挂计划任务反复跑。
    """
    for key, cfg in _targets(machines, args):
        _log('── 机器 %s ──' % key)
        state = _remote_json(cfg, REMOTE_STATE)
        if not cfg.get('__local__'):
            _guard_local(state.get('host'), args.allow_local)
        did = str(state.get('did') or '').strip()
        mock = str(state.get('mock') or '').strip()
        old_uid = ''
        try:
            old_uid = str(json.loads(rc.dec_storage(state['cloudide'])[0]).get('userId') or '')
        except Exception:
            pass
        mid = ''
        if old_uid:
            acc = rc.find_account(rc.load_config(args.config)['accounts'], old_uid)
            if acc:
                acc_did, acc_mid = _device_ids(acc)
                did = did or acc_did
                mid = acc_mid
        _log('  远端 host=%s 版本=%s 账号uid=%s 设备号=%s hook=%s 机器号=%s'
             % (state.get('host'), state.get('ver') or '-', old_uid or '-', did or '-',
                mock or '(空)', (state.get('machine_id') or '')[:16] or '-'))
        if not did:
            _log('  [!] storage.json 里没有设备号键，无法对齐（请先用 --account 完整切一次）')
            continue
        mid_ok = (not mid) or (state.get('machine_id') or '') == mid
        if mock == did and mid_ok:
            _log('  [OK] hook 与账号设备号一致，无需修复')
            continue
        _log('  [!] 需要修复: 设备号 hook %s→%s，machineId %s'
             % (mock or '(空)', did, ('→' + mid) if (mid and not mid_ok) else '保持不变'))
        if args.dry_run:
            _log('  --dry-run：未改动')
            continue
        code = _fill(ENSURE_TEMPLATE, DEVICE_ID=did, MACHINE_ID=mid,
                     EXE=args.exe or str(cfg.get('traeExe') or ''), RESTART=not args.no_restart)
        if cfg.get('__local__') and not args.yes:
            _confirm_local_kill()
        res = _remote_json(cfg, code)
        if not res.get('ok'):
            raise SystemExit('[X] 修复失败: %s' % res.get('error'))
        _log('  main.js 改写=%s 机器号=%s 重启=%s'
             % (res.get('hook_patched'), res.get('machine_id') or '未改', res.get('started')))
        if res.get('hook_error'):
            _log('  [!] %s' % res.get('hook_error'))


def run_restore(machines, args):
    want = args.restore or ''
    for key, cfg in _targets(machines, args):
        _log('── 机器 %s ──' % key)
        state = _remote_json(cfg, REMOTE_STATE)
        if not cfg.get('__local__'):
            _guard_local(state.get('host'), args.allow_local)
        res = _remote_json(cfg, _fill(RESTORE_TEMPLATE, WANT=want))
        if not res.get('ok'):
            raise SystemExit('[X] 恢复失败: %s（备份: %s）'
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
    ap.add_argument('--console-log', action='store_true',
                    help='读远端 Trae 日志（只读，不重启）')
    ap.add_argument('--log-window', action='store_true',
                    help='只重开日志窗口（日志窗口被关掉后用，不重启 Trae）')
    ap.add_argument('--lines', type=int, default=200, help='--console-log 显示尾部行数（0=全部）')
    ap.add_argument('--windows', action='store_true',
                    help='列出远端可见窗口（调试用：看 Trae 是否拿到独立控制台窗口）')
    ap.add_argument('--ensure', action='store_true',
                    help='守护：只对齐设备号/hook/机器号并重启，不换账号（升级覆盖 hook 后用）')
    ap.add_argument('--dry-run', action='store_true', help='只构建不写入')
    ap.add_argument('--no-restart', action='store_true', help='写入后不启动 Trae')
    ap.add_argument('--no-device-hook', dest='device_hook', action='store_false',
                    help='关闭设备号 hook（默认开启：把 main.js 的设备号固定为目标账号 DeviceID，自动适配不同 build）')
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
    if args.console_log:
        run_console_log(machines, args)
    elif args.log_window:
        run_log_window(machines, args)
    elif args.windows:
        run_windows(machines, args)
    elif args.ensure:
        run_ensure(machines, args)
    elif args.restore is not None:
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
