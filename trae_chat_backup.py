# -*- coding: utf-8 -*-
"""TraeChatBackup · Trae 对话记录备份（只备份可读产物）

把当前机器上 Trae 的「可读对话记录」按账号手机号分门别类保存到
``<dest>\\<手机号>\\``，本机采集就写本机；远端采集就在远端写（只通过
MQTT RPC 把本脚本源码发过去执行，不回传任何文件）。

采集内容（都是明文可读，不含 ai-agent 加密库 database.db）：
  memory\\                 ~/.trae-cn/memory 里的对话摘要
                           projects/<项目>/<日期>/{topics.md,session_memory_*.jsonl}
                           user_profile.md、project_memory.md
  hub_event_cache\\        ~/.trae-cn/hub_event_cache 里的原始事件流
                           TraeCode/<工作区>/<会话>.jsonl（提问/回答/工具调用）
  state_vscdb\\            state.vscdb 里的会话索引类键（chat./draft:session/
                           sessionRelation/attachment-meta/...）导出成 JSON
  meta.json                机器、账号、时间、统计

用法:
  python trae_chat_backup.py                                  # 本机采集→本机
  python trae_chat_backup.py --dest D:\\bak\\trae              # 换存储根目录
  python trae_chat_backup.py --name 173xxxxxx83               # 指定账号目录名
  python trae_chat_backup.py --host <topic> --key "2**222"    # 远端采集→远端
  python trae_chat_backup.py --host <topic> --key "$env:TRAE_RPC_KEY"

[ENV] 环境变量
TRAE_RPC_KEY    远端模式的 RPC 私钥（也可用 --key；支持 2**222 这种表达式）
MULTI_MQTT_DIR  含 client/client_mqtt.py 的 multi_mqtt 目录（默认 C:\\test\\github\\multi_mqtt）
TRAE_CN_HOME    Trae 用户数据目录名（默认自动探测 Trae CN / TRAE SOLO CN / ...）
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import shutil
import sqlite3
import sys
import tempfile
import time

DEFAULT_DEST = r'C:\test\github\.trae'
APP_NAMES = ('Trae CN', 'TRAE SOLO CN', 'TRAE SOLO', 'Trae')

# 只导出与会话/对话相关的键，跳过大块的模型列表等无关数据
CHAT_KEY_HINTS = (
    'chat.chatsessionstore', 'chat.setupcontext', 'chat.custommodes',
    'draft:session', 'sessionrelation', 'all_session_badges',
    'revert:attachment-meta', 'ai.agent.session_agent_map',
    'currentagentdata_', 'icube-ai-agent-storage-input-history',
    'ai-chat.chatquerycompletion', 'ai-chat-v2.lastactivesessionid',
    'chathistoryneedtobemigrated',
)
SKIP_KEY_HINTS = ('model_list_map', 'modelistmap', 'model.op_version')


def log(msg):
    print(msg, flush=True)


# ══════════════════ storage.json 解密（纯标准库） ══════════════════
SALT_A = bytes([82, 9, 106, 213, 48, 54, 165, 56, 191, 64, 163, 158, 129, 243, 215, 251,
                124, 227, 57, 130, 155, 47, 255, 135, 52, 142, 67, 68, 196, 222, 233, 203,
                84, 123, 148, 50, 166, 194, 35, 61, 238, 76, 149, 11, 66, 250, 195, 78,
                8, 46, 161, 102, 40, 217, 36, 178, 118, 91, 162, 73, 109, 139, 209, 37])
SALT_B = bytes([31, 221, 168, 51, 136, 7, 199, 49, 177, 18, 16, 89, 39, 128, 236, 95,
                96, 81, 127, 169, 25, 181, 74, 13, 45, 229, 122, 159, 147, 201, 156, 239,
                160, 224, 59, 77, 174, 42, 245, 176, 200, 235, 187, 60, 131, 83, 153, 97,
                23, 43, 4, 126, 186, 119, 214, 38, 225, 105, 20, 99, 85, 33, 12, 125])
SALT_C = bytes([191, 192, 216, 250, 122, 246, 220, 97, 31, 254, 98, 27, 8, 72, 71, 176,
                135, 99, 96, 18, 127, 101, 203, 104, 211, 102, 191, 125, 37, 72, 150, 156,
                51, 229, 121, 35, 17, 153, 141, 177, 110, 131, 150, 128, 172, 255, 254, 6,
                18, 140, 55, 62, 236, 249, 135, 64, 135, 12, 117, 4, 89, 149, 168, 209])
SALT_D = bytes([246, 204, 26, 232, 232, 70, 129, 109, 223, 146, 169, 242, 23, 241, 105, 145,
                50, 196, 165, 42, 254, 120, 3, 54, 244, 207, 209, 85, 53, 6, 138, 106,
                175, 148, 31, 204, 186, 186, 165, 182, 87, 142, 49, 10, 39, 110, 26, 154,
                86, 56, 173, 125, 18, 64, 198, 225, 99, 99, 83, 82, 191, 134, 76, 170])
SALT_AES = bytes(a ^ b for a, b in zip(SALT_A, SALT_B))
SALT_AES_PRIVATE = bytes(a ^ b for a, b in zip(SALT_C, SALT_D))
ENC_AES = bytes([0x74, 0x63, 0x05, 0x10, 0x00, 0x00])
ENC_AES_PRIVATE = bytes([18, 57, 32, 32, 2, 3])


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _build_sbox():
    inv = [0] * 256
    for i in range(1, 256):
        for j in range(1, 256):
            if _gmul(i, j) == 1:
                inv[i] = j
                break
    sb = [0] * 256
    for i in range(256):
        x = inv[i] if i else 0
        s = x
        for _ in range(4):
            x = ((x << 1) | (x >> 7)) & 0xFF
            s ^= x
        sb[i] = s ^ 0x63
    return sb


SBOX = _build_sbox()
INV = [0] * 256
for _i, _v in enumerate(SBOX):
    INV[_v] = _i
RC = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _expand(key):
    w = [list(key[i * 4:i * 4 + 4]) for i in range(4)]
    for i in range(4, 44):
        t = w[i - 1][:]
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RC[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def _rk(w, r):
    ws = w[r * 4:r * 4 + 4]
    return [ws[c][k] for c in range(4) for k in range(4)]


def _addrk(s, k):
    return [s[i] ^ k[i] for i in range(16)]


def _isub(s):
    return [INV[b] for b in s]


def _ishift(s):
    return [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15], s[12], s[9], s[6], s[3]]


def _imix(s):
    o = []
    for c in range(4):
        a = s[c * 4:c * 4 + 4]
        o += [_gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9),
              _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13),
              _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11),
              _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)]
    return o


def aes128_cbc_decrypt(key, iv, data):
    w = _expand(key)
    out = b''
    prev = list(iv)
    for off in range(0, len(data), 16):
        blk = list(data[off:off + 16])
        s = _addrk(blk, _rk(w, 10))
        for r in range(9, 0, -1):
            s = _ishift(s)
            s = _isub(s)
            s = _addrk(s, _rk(w, r))
            s = _imix(s)
        s = _ishift(s)
        s = _isub(s)
        s = _addrk(s, _rk(w, 0))
        out += bytes(a ^ b for a, b in zip(s, prev))
        prev = blk
    return out


def decrypt_storage_value(b64):
    """解密 storage.json 里 iCubeAuthInfo://* 的 Base64 值，返回明文 JSON 文本。"""
    buf = base64.b64decode(b64)
    if len(buf) < 38:
        raise ValueError('密文长度不足')
    head = buf[0:6]
    if head == ENC_AES:
        salt = SALT_AES
    elif head == ENC_AES_PRIVATE:
        salt = SALT_AES_PRIVATE
    else:
        raise ValueError('未知加密头: %s' % head.hex())
    fh = hashlib.sha512(hashlib.sha512(buf[6:38]).digest() + salt).digest()
    pt = aes128_cbc_decrypt(fh[:16], fh[16:32], buf[38:])
    stored_hash, plain = pt[:64], pt[64:]
    pad = plain[-1] if plain else 0
    plain = plain[:-pad] if 1 <= pad <= 16 else plain.rstrip(b'\x00').rstrip()
    if stored_hash != hashlib.sha512(plain).digest():
        raise ValueError('SHA-512 校验失败，解密密钥不对')
    return plain.decode('utf-8')


# ══════════════════ 账号与路径探测 ══════════════════
def _appdata_dir(appdata=None):
    if appdata:
        return appdata
    return os.environ.get('APPDATA') or os.path.join(os.path.expanduser('~'), 'AppData', 'Roaming')


def find_storage_json(appdata=None):
    """按 Trae 各产品线的常见位置找 storage.json。"""
    home = os.path.expanduser('~')
    ad = _appdata_dir(appdata)
    names = (os.environ.get('TRAE_CN_HOME') or '').strip()
    names = [names] if names else []
    names += [n for n in APP_NAMES if n not in names]
    cands = [os.path.join(ad, n, 'User', 'globalStorage', 'storage.json') for n in names]
    cands += [os.path.join(home, '.trae-cn', 'User', 'globalStorage', 'storage.json'),
              os.path.join(home, '.config', 'Trae CN', 'User', 'globalStorage', 'storage.json'),
              os.path.join(home, 'Library', 'Application Support', 'Trae CN',
                           'User', 'globalStorage', 'storage.json')]
    for p in cands:
        if os.path.isfile(p):
            return p
    return None


def current_account(appdata=None):
    """读本机 Trae 当前登录账号：uid / 用户名 / 掩码手机号（读不到就返回空字段）。"""
    acc = {'uid': '', 'username': '', 'phone': '', 'storage': ''}
    sp = find_storage_json(appdata)
    if not sp:
        return acc
    acc['storage'] = sp
    try:
        with open(sp, 'r', encoding='utf-8') as fh:
            storage = json.load(fh)
    except Exception as e:
        log('[!] 读取 storage.json 失败: %s' % e)
        return acc
    enc = (storage.get('iCubeAuthInfo://icube.cloudide') or '').strip()
    if not enc:
        return acc
    try:
        data = json.loads(enc) if enc.startswith('{') else json.loads(decrypt_storage_value(enc))
        acct = data.get('account') if isinstance(data.get('account'), dict) else {}
        acc['uid'] = str(data.get('userId') or '').strip()
        acc['username'] = str(acct.get('username') or '').strip()
        acc['phone'] = str(acct.get('nonPlainTextMobile') or acct.get('mobile') or '').strip()
    except Exception as e:
        log('[!] storage.json 解密失败（账号目录将退回 uid/unknown）: %s' % e)
    return acc


def safe_name(text):
    """Windows 目录名合法化：掩码手机号里的 * 换成 x，其余非法字符换成 x。"""
    s = str(text or '').strip()
    for ch in '\\/:*?"<>|\r\n\t':
        s = s.replace(ch, 'x')
    return s.strip(' .') or 'unknown'


def trae_home(trae_dir=None):
    if trae_dir:
        return trae_dir
    home = os.path.expanduser('~')
    for n in ('.trae-cn', '.trae'):
        p = os.path.join(home, n)
        if os.path.isdir(p):
            return p
    return os.path.join(home, '.trae-cn')


def app_user_dir(appdata=None, app_name=None):
    ad = _appdata_dir(appdata)
    n = app_name or (os.environ.get('TRAE_CN_HOME') or APP_NAMES[0])
    p = os.path.join(ad, n, 'User')
    return p if os.path.isdir(p) else None


# ══════════════════ 采集与写入 ══════════════════
def _copy_tree(src, dst, skip_names=()):
    """递归复制，返回 (文件数, 字节数)；单个文件失败只记日志不中断。"""
    files = 0
    size = 0
    if not os.path.isdir(src):
        return files, size
    for root, dirs, names in os.walk(src):
        dirs[:] = [d for d in dirs if d not in skip_names]
        rel = os.path.relpath(root, src)
        out_dir = dst if rel == '.' else os.path.join(dst, rel)
        try:
            os.makedirs(out_dir, exist_ok=True)
        except Exception as e:
            log('[!] 建目录失败 %s: %s' % (out_dir, e))
            continue
        for name in names:
            sp = os.path.join(root, name)
            dp = os.path.join(out_dir, name)
            try:
                shutil.copy2(sp, dp)
                files += 1
                size += os.path.getsize(dp)
            except Exception as e:
                log('[!] 复制失败 %s: %s' % (sp, e))
    return files, size


def _is_chat_key(key):
    kl = key.lower()
    if any(h in kl for h in SKIP_KEY_HINTS):
        return False
    return any(h in kl for h in CHAT_KEY_HINTS)


def _export_state_db(db_path, out_path):
    """把 state.vscdb 里会话相关的键导出成 JSON，返回 (键数, 字节数)。"""
    if not os.path.isfile(db_path):
        return 0, 0
    tmp = tempfile.mkdtemp(prefix='trae_state_')
    try:
        name = os.path.basename(db_path)
        for suffix in ('', '-wal', '-shm'):
            src = db_path + suffix
            if os.path.isfile(src):
                shutil.copy2(src, os.path.join(tmp, name + suffix))
        con = sqlite3.connect(os.path.join(tmp, name))
        try:
            rows = con.execute('SELECT key, value FROM ItemTable').fetchall()
        finally:
            con.close()
        keys = {}
        for key, value in rows:
            try:
                k = key.decode('utf-8', 'replace') if isinstance(key, bytes) else str(key)
            except Exception:
                continue
            if not _is_chat_key(k):
                continue
            keys[k] = _decode_state_value(value)
        if not keys:
            return 0, 0
        payload = {
            'db': db_path,
            'exported_at': time.strftime('%Y-%m-%d %H:%M:%S'),
            'key_count': len(keys),
            'keys': keys,
        }
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, 'w', encoding='utf-8') as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=1)
        return len(keys), os.path.getsize(out_path)
    except Exception as e:
        log('[!] 导出失败 %s: %s' % (db_path, e))
        return 0, 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _decode_state_value(value):
    if isinstance(value, bytes):
        try:
            text = value.decode('utf-8')
        except Exception:
            return {'__type__': 'bytes', 'b64': base64.b64encode(value).decode()}
    else:
        text = str(value)
    try:
        return json.loads(text)
    except Exception:
        return text


def _collect_state(app_user, dest_dir):
    """导出 globalStorage 与各 workspaceStorage 的会话键。"""
    files = 0
    size = 0
    keys = 0
    if not app_user:
        log('[!] 找不到 Trae User 目录，跳过 state.vscdb 导出')
        return files, size, keys
    g_db = os.path.join(app_user, 'globalStorage', 'state.vscdb')
    n, b = _export_state_db(g_db, os.path.join(dest_dir, 'global_storage.json'))
    if n:
        files += 1
        size += b
        keys += n
        log('  state/global_storage.json  %d 个会话键' % n)
    ws_root = os.path.join(app_user, 'workspaceStorage')
    if os.path.isdir(ws_root):
        ws_files = 0
        ws_keys = 0
        for name in sorted(os.listdir(ws_root)):
            db = os.path.join(ws_root, name, 'state.vscdb')
            if not os.path.isfile(db):
                continue
            n, b = _export_state_db(db, os.path.join(dest_dir, 'workspace_%s.json' % name))
            if n:
                ws_files += 1
                ws_keys += n
        files += ws_files
        size += sum(os.path.getsize(os.path.join(dest_dir, f))
                    for f in os.listdir(dest_dir) if f.startswith('workspace_'))
        keys += ws_keys
        if ws_files:
            log('  state/workspace_*.json  %d 个工作区，%d 个会话键' % (ws_files, ws_keys))
    return files, size, keys


def _uids_seen(app_user):
    """从 state 键前缀里收集出现过的账号 uid，方便核对备份归属。"""
    seen = set()
    if not app_user:
        return []
    for rel in ('globalStorage/state.vscdb',):
        db = os.path.join(app_user, os.sep.join(rel.split('/')))
        if not os.path.isfile(db):
            continue
        tmp = tempfile.mkdtemp(prefix='trae_uid_')
        try:
            name = os.path.basename(db)
            for suffix in ('', '-wal', '-shm'):
                src = db + suffix
                if os.path.isfile(src):
                    shutil.copy2(src, os.path.join(tmp, name + suffix))
            con = sqlite3.connect(os.path.join(tmp, name))
            try:
                rows = con.execute('SELECT key FROM ItemTable').fetchall()
            finally:
                con.close()
            for (key,) in rows:
                k = key.decode('utf-8', 'replace') if isinstance(key, bytes) else str(key)
                head = k.split('_', 1)[0].split(':', 1)[0]
                if head.isdigit() and len(head) >= 12:
                    seen.add(head)
        except Exception:
            pass
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    return sorted(seen)


def run_backup(dest_root=DEFAULT_DEST, name=None, trae_dir=None, appdata=None,
               app_name=None, dry_run=False):
    """采集当前机器的可读对话记录，写入 dest_root/<账号>/，返回统计 dict。

    远端模式也是执行这个函数：采集和写入都在同一台机器上完成，
    RPC 只传脚本源码和这个函数的返回摘要。
    """
    stamp = time.strftime('%Y-%m-%d %H:%M:%S')
    acc = current_account(appdata)
    folder = safe_name(name) if name else safe_name(acc.get('phone') or acc.get('username') or acc.get('uid'))
    dest = os.path.join(dest_root, folder)
    th = trae_home(trae_dir)
    au = app_user_dir(appdata, app_name)
    summary = {
        'generated_at': stamp,
        'machine': platform.node(),
        'platform': platform.platform(),
        'account': acc,
        'trae_home': th,
        'app_user': au or '',
        'dest': dest,
        'dry_run': bool(dry_run),
        'counts': {'memory_files': 0, 'memory_bytes': 0,
                   'hub_files': 0, 'hub_bytes': 0,
                   'state_files': 0, 'state_bytes': 0, 'state_keys': 0},
    }
    log('[DIR] 账号: %s (uid=%s)  手机号: %s'
        % (acc.get('username') or '-', acc.get('uid') or '-', acc.get('phone') or '-'))
    log('[DIR] 采集: %s' % th)
    log('[DIR] 写入: %s' % dest)
    if dry_run:
        log('[DRY] 只列目录，不写文件')
        summary['uids_seen'] = _uids_seen(au)
        return summary

    mem_src = os.path.join(th, 'memory')
    hub_src = os.path.join(th, 'hub_event_cache')
    files, size = _copy_tree(mem_src, os.path.join(dest, 'memory'),
                             skip_names=('.tmp', '.cleanup'))
    summary['counts']['memory_files'] = files
    summary['counts']['memory_bytes'] = size
    if files:
        log('  memory/  %d 个文件 %.1f KiB' % (files, size / 1024.0))
    files, size = _copy_tree(hub_src, os.path.join(dest, 'hub_event_cache'))
    summary['counts']['hub_files'] = files
    summary['counts']['hub_bytes'] = size
    if files:
        log('  hub_event_cache/  %d 个文件 %.1f KiB' % (files, size / 1024.0))
    files, size, keys = _collect_state(au, os.path.join(dest, 'state_vscdb'))
    summary['counts']['state_files'] = files
    summary['counts']['state_bytes'] = size
    summary['counts']['state_keys'] = keys
    summary['uids_seen'] = _uids_seen(au)
    try:
        os.makedirs(dest, exist_ok=True)
        with open(os.path.join(dest, 'meta.json'), 'w', encoding='utf-8') as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2)
    except Exception as e:
        log('[!] 写 meta.json 失败: %s' % e)
    log('[OK] 完成: %s' % dest)
    return summary


# ══════════════════ 远端模式（MQTT RPC，只传源码和摘要） ══════════════════
def _eval_rpc_key(expr):
    """把 2**222 这类表达式还原成整数；不是表达式就按字符串私钥处理。"""
    expr = str(expr or '').strip()
    if not expr:
        return None
    try:
        return int(expr, 0)
    except (TypeError, ValueError):
        pass
    try:
        import ast
        node = ast.parse(expr, mode='eval')
        allowed = (ast.Expression, ast.BinOp, ast.Pow, ast.Constant, ast.UnaryOp,
                   ast.USub, ast.UAdd, ast.Mult, ast.Add, ast.Sub, ast.Div, ast.Mod)
        if all(isinstance(n, allowed) for n in ast.walk(node)):
            return eval(compile(node, '<rpc-key>', 'eval'), {'__builtins__': {}}, {})
    except Exception:
        pass
    return expr


def run_remote(host, key='', timeout=60.0, mb=6, client_dir='', dest=DEFAULT_DEST, name=None):
    """在远端执行本脚本：远端采集、远端写入，只把源码发过去、摘要传回来。"""
    client_dir = client_dir or os.environ.get('MULTI_MQTT_DIR') or r'C:\test\github\multi_mqtt'
    if client_dir not in sys.path:
        sys.path.insert(0, client_dir)
    from client import client_mqtt  # noqa: E402  仅远端模式导入

    with open(os.path.abspath(__file__), 'r', encoding='utf-8') as fh:
        src = fh.read()
    payload = (
        "__src__ = %r\n"
        "__g__ = {'__name__': 'trae_chat_backup_remote'}\n"
        "exec(compile(__src__, '<trae_chat_backup_remote>', 'exec'), __g__)\n"
        "__g__['run_backup'](%r, %r)\n"
    ) % (src, dest, name or '')
    key_val = _eval_rpc_key(key if key else os.environ.get('TRAE_RPC_KEY', ''))
    kwargs = {'t': host, 'o': float(timeout), 'mb': int(mb)}
    if key_val is not None:
        kwargs['k'] = key_val
    log('[RPC] 发往远端 topic=%s（%.1f KiB 源码）' % (host, len(payload) / 1024.0))
    res = client_mqtt.rpc(payload, **kwargs)
    log('[RPC] 远端返回: %s' % (res,))
    return res


def main():
    ap = argparse.ArgumentParser(description='Trae 对话记录备份（可读产物，按手机号分目录）')
    ap.add_argument('--dest', default=DEFAULT_DEST, help='存储根目录，默认 %s' % DEFAULT_DEST)
    ap.add_argument('--name', default='', help='账号目录名覆盖（默认用手机号/用户名/uid）')
    ap.add_argument('--trae-dir', default='', help='Trae 用户数据目录（默认 ~/.trae-cn）')
    ap.add_argument('--appdata', default='', help='AppData/Roaming 目录覆盖')
    ap.add_argument('--app-name', default='', help='Trae 产品目录名（默认 Trae CN）')
    ap.add_argument('--host', default='', help='远端 MQTT topic；留空则本机采集→本机')
    ap.add_argument('--key', default='', help='RPC 私钥，支持 2**222 表达式；也可用 TRAE_RPC_KEY')
    ap.add_argument('--timeout', type=float, default=60.0, help='远端 RPC 超时秒数')
    ap.add_argument('--mb', type=int, default=6, help='RPC 最少 broker 数')
    ap.add_argument('--client-dir', default='', help='multi_mqtt 目录（含 client/client_mqtt.py）')
    ap.add_argument('--dry-run', action='store_true', help='只打印探测结果，不写文件')
    args = ap.parse_args()

    if args.host:
        run_remote(args.host, args.key, args.timeout, args.mb,
                   args.client_dir, args.dest, args.name or None)
        return
    run_backup(args.dest, args.name or None, args.trae_dir, args.appdata,
               args.app_name or None, args.dry_run)


if __name__ == '__main__':
    main()
