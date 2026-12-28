# -*- coding: utf-8 -*-
"""TraeChatDbExport · 解出 ai-agent 加密库并导出完整对话记录

ai-agent 的历史记录不在 memory/hub 里，而在 SQLCipher 加密的
``%APPDATA%<产品>\\ModularData\\ai-agent\\database.db``（本机约 940MB~1.4GB）。
本脚本用「只读内存扫描」拿运行期注入的 raw key，再逐页解密、按会话导出，
全程不注入 DLL、不写目标进程内存、不挂起进程。

流程（都在采集机本地完成，RPC 只传源码与摘要）：
  1. 定位 ai-agent 宿主进程：命令行含 ``--vscode-crash-reporter-process-type=ai``
     的 Trae 进程（实测只有它加载 harness.dll；取不到时退回全部 Trae 进程）
  2. 扫该进程私有堆，抓 SQLCipher 实际拼接的
     ``PRAGMA key = "x'<64位hex>'"``，得到 32 字节 raw key，并用第 1 页
     解密结果反校验（页大小 0x1000、reserved 0x50）
  3. 解密主库（AES-256-CBC / page 4096 / 每页尾部 IV16+HMAC-SHA512 64），
     再按 WAL 帧头 pgno 校验后应用 WAL（脏帧/越界帧跳过，不扩展文件）
  4. 用标准 sqlite3 读明文副本，按 项目\\会话 分门别类导出 gzip JSONL，
     导出完成后删除明文副本（除非 --keep-plain）

导出结构（``<dest>\\<手机号>\\ai_chat_db\\``）：
  _index.json                    总索引（会话/项目/表行数/history_v2 统计）
  sessions.json                  全部 chat_session 行
  projects\\<项目>__<项目id>\\<session_id>\\
      session.json               会话元数据 + 归属项目
      messages.jsonl.gz          chat_message + general/task 内容（按 message_index）
      history_v2.jsonl.gz        history_v2 全量（含 raw_messages/summary/token_usage）
      tasks.jsonl.gz             task 表
  tables\\<表>.jsonl.gz            toolcall/plan/plan_item/chat_turn/snapshot/... 全量表
  tables\\server_history_info\\<session_id>.jsonl.gz
  _orphan\\history_v2\\           只存在于 history_v2、已无 chat_session 的会话

依赖：``cryptography``（AES-256 用 C 实现，1.4GB 库约 2 分钟内解完；纯 Python
实现要一小时以上，故不做回退）。其余全部标准库。

用法:
  python trae_chat_db_export.py                        # 本机：取 key→解密→导出→清理
  python trae_chat_db_export.py --text                 # 只导出文本索引 + 离线 HTML 查看器
  python trae_chat_db_export.py --dry-run              # 只探测进程/key/库大小/磁盘
  python trae_chat_db_export.py --dest D:\\bak\\trae    # 换存储根目录
  python trae_chat_db_export.py --plain-dir D:\\tmp     # 明文副本放别的盘（C 盘紧张时）
  python trae_chat_db_export.py --host <topic> --key "2**222"   # 远端：远端取 key→远端导出

[ENV]
TRAE_RPC_KEY    远端模式 RPC 私钥（也可用 --key；支持 2**222 表达式）
MULTI_MQTT_DIR  含 client/client_mqtt.py 的 multi_mqtt 目录
"""

import argparse
import base64
import ctypes
import ctypes.wintypes as _w
import gzip
import hashlib
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

DEFAULT_DEST = r'C:\test\github\.trae'
APP_NAMES = ('Trae CN', 'TRAE SOLO CN', 'TRAE SOLO', 'Trae')

PAGE_SIZE = 4096          # SQLCipher 4 默认页大小
RESERVE = 80              # 每页尾部 IV(16) + HMAC-SHA512(64)
IV_OFF = PAGE_SIZE - RESERVE
KEY_HINT = b'PRAGMA key = "x\''
HEX_LEN = 64              # 32 字节 raw key

BAD_CHARS = '\\/:*?"<>|\r\n\t'


def log(msg):
    print(msg, flush=True)


# ══════════════════ storage.json 解密（纯标准库，取账号手机号做目录名） ══════════════════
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
    return [s[0], s[13], s[10], s[7], s[4], s[1], s[14], s[11], s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3]]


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


def _appdata_dir(appdata=None):
    return appdata or os.environ.get('APPDATA') or os.path.join(
        os.path.expanduser('~'), 'AppData', 'Roaming')


def find_storage_json(appdata=None):
    home = os.path.expanduser('~')
    ad = _appdata_dir(appdata)
    names = [n for n in APP_NAMES]
    cands = [os.path.join(ad, n, 'User', 'globalStorage', 'storage.json') for n in names]
    cands += [os.path.join(home, '.trae-cn', 'User', 'globalStorage', 'storage.json'),
              os.path.join(home, '.config', 'Trae CN', 'User', 'globalStorage', 'storage.json')]
    for p in cands:
        if os.path.isfile(p):
            return p
    return None


def current_account(appdata=None):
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
        log('[!] storage.json 解密失败（账号目录退回 uid）: %s' % e)
    return acc


def safe_name(text):
    """Windows 目录名合法化：掩码手机号里的 * 换成 x。"""
    s = str(text or '').strip()
    for ch in BAD_CHARS:
        s = s.replace(ch, 'x')
    return s.strip(' .') or 'unknown'


def condition_name(s, default='na', limit=60):
    s = re.sub(r'[\\/:*?"<>|\r\n\t]', '_', (s or '').strip()).strip(' ._')
    return s[:limit] or default


def find_db_paths(appdata=None):
    """返回 (database.db 路径, ModularData 目录)；找不到返回 ('', '')。"""
    ad = _appdata_dir(appdata)
    for n in APP_NAMES:
        db = os.path.join(ad, n, 'ModularData', 'ai-agent', 'database.db')
        if os.path.isfile(db):
            return db, os.path.dirname(db)
    return '', ''


# ══════════════════ 只读内存扫描：拿 SQLCipher raw key ══════════════════
_k32 = ctypes.WinDLL('kernel32', use_last_error=True)
PROCESS_QUERY_INFORMATION, PROCESS_VM_READ = 0x0400, 0x0010
MEM_COMMIT, MEM_PRIVATE, PAGE_GUARD = 0x1000, 0x20000, 0x100
READABLE_PROTECT = {0x02, 0x04, 0x08, 0x20, 0x40, 0x80}


class _MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_ulonglong), ('AllocationBase', ctypes.c_ulonglong),
                ('AllocationProtect', _w.DWORD), ('Pad1', _w.DWORD),
                ('RegionSize', ctypes.c_ulonglong), ('State', _w.DWORD),
                ('Protect', _w.DWORD), ('Type', _w.DWORD), ('Pad2', _w.DWORD)]


_k32.OpenProcess.restype = _w.HANDLE
_k32.OpenProcess.argtypes = [_w.DWORD, _w.BOOL, _w.DWORD]
_k32.VirtualQueryEx.argtypes = [_w.HANDLE, ctypes.c_void_p, ctypes.POINTER(_MBI),
                                ctypes.c_size_t]
_k32.ReadProcessMemory.argtypes = [_w.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
_k32.CloseHandle.argtypes = [_w.HANDLE]


def _pids_by_name(name='Trae CN.exe'):
    out = subprocess.check_output(['tasklist', '/fo', 'csv', '/nh'], text=True,
                                  errors='replace', timeout=30)
    pids = []
    for line in out.splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 2 and parts[0].strip('"') == name:
            try:
                pids.append(int(parts[1].strip('"')))
            except ValueError:
                pass
    return pids


def ai_pids():
    """ai-agent 宿主进程：命令行带 --vscode-crash-reporter-process-type=ai。"""
    try:
        ps = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "
              "'*crash-reporter-process-type=ai*' } | ForEach-Object { $_.ProcessId }")
        out = subprocess.check_output(['powershell', '-NoProfile', '-Command', ps],
                                      text=True, timeout=60)
        pids = [int(x) for x in out.split() if x.strip().isdigit()]
        if pids:
            return pids, 'commandline'
    except Exception as e:
        log('[!] 查询进程命令行失败: %s' % e)
    return _pids_by_name(), 'name-only'


def _scan_pid(pid, pattern=KEY_HINT):
    """扫某进程私有可读内存里的 pattern 后续 hex，返回候选 key 集合。"""
    h = _k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        raise OSError('OpenProcess(%d) 失败 err=%d' % (pid, ctypes.get_last_error()))
    found = {}
    addr, mbi = 0x10000, _MBI()
    buf = ctypes.create_string_buffer(4 << 20)
    read = ctypes.c_size_t(0)
    try:
        while addr < 0x7FFFFFFEFFFF:
            if not _k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                                       ctypes.sizeof(mbi)):
                break
            base, size = mbi.BaseAddress, mbi.RegionSize
            if size == 0:
                break
            if (mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE
                    and not (mbi.Protect & PAGE_GUARD)
                    and (mbi.Protect & 0xFF) in READABLE_PROTECT):
                off = 0
                while off < size:
                    n = min(len(buf), size - off)
                    if _k32.ReadProcessMemory(h, ctypes.c_void_p(base + off), buf, n,
                                              ctypes.byref(read)):
                        data = buf.raw[:read.value]
                        i = data.find(pattern)
                        while i != -1:
                            seg = data[i + len(pattern):i + len(pattern) + HEX_LEN]
                            try:
                                if len(seg) == HEX_LEN:
                                    found[bytes.fromhex(seg.decode())] = 1
                            except (UnicodeDecodeError, ValueError):
                                pass
                            i = data.find(pattern, i + 1)
                    off += n
            nxt = base + size
            if nxt <= addr:
                break
            addr = nxt
    finally:
        _k32.CloseHandle(h)
    return list(found)


def _aes256_cbc_decrypt(key, iv, data):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def decrypt_page(key, page, pgno):
    """解一页：page1 前 16 字节是 salt，尾部 IV+HMAC 保留区在明文里补零。"""
    if pgno == 1:
        pt = _aes256_cbc_decrypt(key, page[IV_OFF:IV_OFF + 16], page[16:IV_OFF])
        return b'SQLite format 3\x00' + pt + b'\x00' * RESERVE
    pt = _aes256_cbc_decrypt(key, page[IV_OFF:IV_OFF + 16], page[:IV_OFF])
    return pt + b'\x00' * RESERVE


def _looks_sqlite(key, page1):
    """用第 1 页判断 key 是否可用：页大小 4096 + reserved 80（都在 salt 之后）。"""
    try:
        body = _aes256_cbc_decrypt(key, page1[IV_OFF:IV_OFF + 16], page1[16:IV_OFF])
    except Exception:
        return False
    return body[0] == 0x10 and body[4] == RESERVE


def find_key(db_path, pids=None):
    """返回 (key, pid, 候选数)；找不到返回 (None, None, 0)。"""
    if not os.path.isfile(db_path):
        return None, None, 0
    with open(db_path, 'rb') as fh:
        page1 = fh.read(PAGE_SIZE)
    if len(page1) < PAGE_SIZE:
        return None, None, 0
    if pids is None:
        pids, how = ai_pids()
        log('  候选进程: %s (%s)' % (pids, how))
    total = 0
    for pid in pids:
        try:
            cands = _scan_pid(pid)
        except Exception as e:
            log('  [!] PID %s 扫描失败: %s' % (pid, e))
            continue
        total += len(cands)
        for key in cands:
            if _looks_sqlite(key, page1):
                return key, pid, total
        if cands:
            log('  [!] PID %s 命中 %d 个候选但都解不开第 1 页' % (pid, len(cands)))
    return None, None, total


# ══════════════════ 解密主库 + 应用 WAL ══════════════════
def decrypt_db(db_path, out_path, key):
    """逐页解密主库；返回 (页数, 异常页数)。"""
    total = os.path.getsize(db_path) // PAGE_SIZE
    pgno, bad = 1, 0
    t0 = time.time()
    with open(db_path, 'rb') as fin, open(out_path, 'wb') as fout:
        while True:
            chunk = fin.read(PAGE_SIZE * 256)
            if len(chunk) < PAGE_SIZE:
                break
            pages = []
            for i in range(0, len(chunk), PAGE_SIZE):
                pt = decrypt_page(key, chunk[i:i + PAGE_SIZE], pgno)
                if pgno > 1 and pt[0] not in (0, 2, 5, 10, 13):
                    bad += 1
                pages.append(pt)
                pgno += 1
            fout.write(b''.join(pages))
            if pgno % 25600 < 256:
                log('  解密 %d/%d 页 (%.0f%%) 异常 %d' %
                    (pgno, total, 100.0 * pgno / total, bad))
    log('  主库解密完成 %d 页，异常 %d 页，%.0fs' % (pgno - 1, bad, time.time() - t0))
    return pgno - 1, bad


def apply_wal(db_path, plain_path, key):
    """把 WAL 里已提交的帧解出来覆盖到明文库；pgno 越界的脏帧跳过。"""
    wal = db_path + '-wal'
    if not os.path.isfile(wal):
        return 0, 0
    with open(wal, 'rb') as fh:
        raw = fh.read()
    pages = os.path.getsize(plain_path) // PAGE_SIZE
    limit = pages + 1024
    pos, last_commit, last_dbsize, pending, skipped = 32, 0, 0, [], 0
    while pos + 24 + PAGE_SIZE <= len(raw):
        hdr = raw[pos:pos + 24]
        pgno = int.from_bytes(hdr[0:4], 'little')
        dbsize = int.from_bytes(hdr[4:8], 'little')
        data = raw[pos + 24:pos + 24 + PAGE_SIZE]
        if 1 <= pgno <= limit and 0 <= dbsize <= limit:
            pending.append((pgno, data))
            if dbsize:
                last_commit = len(pending)
                last_dbsize = dbsize
        else:
            skipped += 1
            last_commit = 0
            pending = []
        pos += 24 + PAGE_SIZE
    pending = pending[:last_commit]
    if pending:
        with open(plain_path, 'r+b') as f:
            for pgno, data in pending:
                if pgno > pages:      # 新页，用零页占位后再覆盖
                    f.seek(0, os.SEEK_END)
                    while f.tell() < pgno * PAGE_SIZE:
                        f.write(b'\x00' * PAGE_SIZE)
                f.seek((pgno - 1) * PAGE_SIZE)
                page = decrypt_page(key, data, pgno)
                if pgno <= pages and page[0] not in (0, 2, 5, 10, 13):
                    skipped += 1
                    continue
                f.write(page)
            if last_dbsize and last_dbsize * PAGE_SIZE < os.path.getsize(plain_path):
                f.truncate(last_dbsize * PAGE_SIZE)
    log('  WAL 应用 %d 帧，跳过 %d 帧' % (len(pending), skipped))
    return len(pending), skipped


# ══════════════════ 导出 ══════════════════
def _dump_jsonl(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    n = 0
    with gzip.open(path, 'wt', encoding='utf-8', compresslevel=6) as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + '\n')
            n += 1
    return n


GLOBAL_TABLES = ('toolcall', 'plan', 'plan_item', 'todo_list', 'history_todo_list',
                 'agent_run', 'snapshot', 'snapshot_file', 'local_artifact',
                 'local_artifact_version', 'rules_attachment', 'chat_turn',
                 'fast_apply_record', 'multi_root_path')

MSG_SQL = '''select m.message_index, m.message_role, m.message_type, m.message_id,
       m.created_at, m.updated_at, m.reply_to_message_id, m.user_message_context,
       m.is_archived, m.deleted_at,
       g.content as general_content, t.content as task_content, t.summary as task_summary
from chat_message m
left join chat_message_general g on g.message_id = m.message_id
left join chat_message_task t on t.message_id = m.message_id
where m.session_id = ? order by m.message_index'''
TASK_SQL = ('select task_id, message_id, status, summary, created_at, messages '
            'from task where session_id = ? order by id')
HIST_COLS = '''session_id as _sid, history_v2_id, message_id, summary, accumulated_summary,
    token_usage, agent_type, content_source, created_at, updated_at, summarized_above,
    micro_compacted, agent_run_id, messages'''


def export_tables(plain_path, dest):
    """读明文库，按项目/会话导出 gzip JSONL；返回统计 dict。"""
    con = sqlite3.connect('file:%s?mode=ro&immutable=1' % plain_path.replace('\\', '/'),
                          uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    projects = {r['project_id']: dict(r) for r in cur.execute('select * from project')}
    sessions = [dict(r) for r in cur.execute('select * from chat_session order by created_at')]
    log('  会话 %d，项目 %d' % (len(sessions), len(projects)))

    os.makedirs(dest, exist_ok=True)
    with open(os.path.join(dest, 'sessions.json'), 'w', encoding='utf-8') as fh:
        json.dump(sessions, fh, ensure_ascii=False, indent=1)

    index = {'generated_at': time.strftime('%Y-%m-%d %H:%M:%S'),
             'sessions': [], 'projects': {}, 'tables': {}}
    dirs = {}
    t0 = time.time()
    for i, s in enumerate(sessions, 1):
        sid = s['session_id']
        pid = s.get('project_id') or ''
        proj = projects.get(pid, {})
        pname = proj.get('name') or os.path.basename((proj.get('absolute_path') or '')
                                                     .rstrip('\\'))
        pdir = condition_name(pname, 'unknown') + '__' + condition_name(pid, 'nopid', 12)
        sdir = os.path.join(dest, 'projects', pdir, condition_name(sid, 'nosid'))
        dirs[sid] = sdir
        os.makedirs(sdir, exist_ok=True)
        meta = dict(s)
        meta['_project'] = {k: proj.get(k) for k in
                            ('project_id', 'name', 'absolute_path',
                             'workspace_folders', 'user_id')}
        with open(os.path.join(sdir, 'session.json'), 'w', encoding='utf-8') as fh:
            json.dump(meta, fh, ensure_ascii=False, indent=1)
        n_msg = _dump_jsonl(os.path.join(sdir, 'messages.jsonl.gz'),
                            (dict(r) for r in cur.execute(MSG_SQL, (sid,))))
        n_task = _dump_jsonl(os.path.join(sdir, 'tasks.jsonl.gz'),
                             (dict(r) for r in cur.execute(TASK_SQL, (sid,))))
        index['sessions'].append({'session_id': sid, 'title': s.get('session_title'),
                                  'project': pname, 'dir': os.path.relpath(sdir, dest),
                                  'messages': n_msg, 'tasks': n_task})
        index['projects'][pdir] = pname or pid
        if i % 50 == 0 or i == len(sessions):
            log('  会话进度 %d/%d，%.0fs' % (i, len(sessions), time.time() - t0))

    # history_v2：按 session_id 排序单遍扫描，边扫边按会话写（不依赖索引）
    orphan = os.path.join(dest, '_orphan', 'history_v2')
    os.makedirs(orphan, exist_ok=True)
    cur_sid, fh, per_hist, n_hist = None, None, {}, 0
    for row in cur.execute('select %s from history_v2 order by session_id, id' % HIST_COLS):
        r = dict(row)
        sid = r.pop('_sid') or 'nosid'
        if sid != cur_sid:
            if fh:
                fh.close()
            cur_sid = sid
            d = dirs.get(sid) or orphan
            os.makedirs(d, exist_ok=True)
            fh = gzip.open(os.path.join(d, 'history_v2.jsonl.gz'), 'wt',
                           encoding='utf-8', compresslevel=6)
        fh.write(json.dumps(r, ensure_ascii=False) + '\n')
        n_hist += 1
        per_hist[sid] = per_hist.get(sid, 0) + 1
        if n_hist % 20000 == 0:
            log('  history_v2 进度 %d 行' % n_hist)
    if fh:
        fh.close()
    log('  history_v2 完成 %d 行，覆盖 %d 会话' % (n_hist, len(per_hist)))

    # 全局表
    tdir = os.path.join(dest, 'tables')
    for t in GLOBAL_TABLES:
        try:
            index['tables'][t] = _dump_jsonl(
                os.path.join(tdir, t + '.jsonl.gz'),
                (dict(r) for r in cur.execute('select * from "%s"' % t)))
        except Exception as e:
            log('  [!] 表 %s 导出失败: %s' % (t, e))

    # server_history_info：同样单遍扫描按会话落文件
    sh_dir = os.path.join(tdir, 'server_history_info')
    os.makedirs(sh_dir, exist_ok=True)
    cur_sid, fh, n_sh, n_sh_sess = None, None, 0, 0
    sql = ('select session_id as _sid, * from server_history_info '
           'order by session_id, created_at')
    for row in cur.execute(sql):
        r = dict(row)
        sid = r.pop('_sid') or 'nosid'
        if sid != cur_sid:
            if fh:
                fh.close()
                n_sh_sess += 1
            cur_sid = sid
            fh = gzip.open(os.path.join(sh_dir, condition_name(sid, 'nosid') + '.jsonl.gz'),
                           'wt', encoding='utf-8', compresslevel=6)
        fh.write(json.dumps(r, ensure_ascii=False) + '\n')
        n_sh += 1
    if fh:
        fh.close()
        n_sh_sess += 1
    log('  server_history_info %d 行，%d 个会话' % (n_sh, n_sh_sess))

    for x in index['sessions']:
        x['history_v2'] = per_hist.get(x['session_id'], 0)
    index['total_history_v2'] = n_hist
    index['total_server_history'] = n_sh
    index['server_history_sessions'] = n_sh_sess
    with open(os.path.join(dest, '_index.json'), 'w', encoding='utf-8') as fh:
        json.dump(index, fh, ensure_ascii=False, indent=1)
    con.close()
    files = bytes_ = 0
    for root, _dirs, fs in os.walk(dest):
        for name in fs:
            files += 1
            bytes_ += os.path.getsize(os.path.join(root, name))
    return {'sessions': len(sessions), 'projects': len(projects),
            'history_v2': n_hist, 'server_history': n_sh,
            'files': files, 'bytes': bytes_}


# ══════════════════ 纯文本索引 + HTML 查看器 ══════════════════
TEXT_CAP = 12000          # 单条消息文本上限（工具返回全文往往几十万字符）
CHUNK_CHARS = 4 * 1024 * 1024   # 每个数据分片约 4M 字符
DEBUG_TEXT = False        # 调试：打印 content JSON 结构骨架

# 人可读文本字段（用户消息 text_content；assistant 任务消息在 plan_item 里）
TEXT_KEYS = ('text_content', 'text', 'thought', 'reasoning_content', 'reasoning',
             'content', 'output', 'result', 'summary', 'messages', 'parts',
             'plan_item', 'tool_call_info')


def _collect_text(obj, out, depth=0):
    """从 content/task 的 JSON 里抽人可读文本：文本块、工具名+参数、工具输出。"""
    if depth > 8:
        return
    if isinstance(obj, str):
        if obj.strip():
            out.append(obj)
        return
    if isinstance(obj, (int, float, bool)) or obj is None:
        return
    if isinstance(obj, list):
        for v in obj:
            _collect_text(v, out, depth + 1)
        return
    if not isinstance(obj, dict):
        return
    t = str(obj.get('type') or '').lower()
    name = obj.get('name') or obj.get('tool_name') or obj.get('tool')
    params = obj.get('params') or obj.get('arguments') or obj.get('input') or obj.get('tool_params')
    # 工具调用块：带上工具名与参数，result 交给下面的 TEXT_KEYS 收集
    if isinstance(name, str) and name and (params is not None or obj.get('result') is not None):
        try:
            arg_s = json.dumps(params, ensure_ascii=False) if params is not None else ''
        except Exception:
            arg_s = str(params)
        out.append('[工具: %s] %s' % (name, arg_s[:2000]))
    hit = False
    for key in TEXT_KEYS:
        if key in obj:
            hit = True
            _collect_text(obj[key], out, depth + 1)
    if not hit and not t:
        for key, val in obj.items():
            if key in ('id', 'type', 'status', 'created_at', 'updated_at',
                       'message_id', 'task_id', 'session_id', 'agent_run_id'):
                continue
            _collect_text(val, out, depth + 1)


def message_text(row, cap=TEXT_CAP):
    """把一条消息的 content JSON 转成纯文本；返回 (文本, 是否截断)。"""
    parts = []
    for raw in (row.get('general_content'), row.get('task_content')):
        if not raw:
            continue
        try:
            _collect_text(json.loads(raw), parts)
        except Exception:
            parts.append(str(raw))
    text = '\n'.join(p for p in parts if p.strip())
    cut = False
    if len(text) > cap:
        text = text[:cap] + '\n…[已截断 %d 字符]' % (len(text) - cap)
        cut = True
    return text, cut


VIEWER_HTML = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>Trae 对话文本索引</title>
<style>
*{box-sizing:border-box}body{margin:0;font:14px/1.6 "Segoe UI","Microsoft YaHei",sans-serif;
background:#1e1f22;color:#d7d9dd;height:100vh;display:flex}
main{flex:1;display:flex;min-height:0}
#bar{padding:8px 12px;background:#2b2d31;border-bottom:1px solid #3a3d42;display:flex;gap:10px;
align-items:center;flex-wrap:wrap}
#q{flex:1;min-width:220px;padding:7px 10px;border-radius:6px;border:1px solid #4a4d53;background:#1b1c1f;color:#e6e8eb}
#stat{color:#8b8f96;font-size:12px}
#side{width:300px;border-right:1px solid #3a3d42;overflow:auto;background:#232428}
#side div.s{padding:6px 10px;border-bottom:1px solid #2d2f34;cursor:pointer;font-size:13px}
#side div.s:hover{background:#2f3237}#side div.s.on{background:#33507a}
#side .p{color:#8b8f96;font-size:11px}
#pane{flex:1;display:flex;flex-direction:column;min-width:0}
#body{flex:1;overflow:auto;padding:10px 16px}
.msg{border-bottom:1px solid #2d2f34;padding:8px 0}
.r{font-size:11px;color:#8b8f96;margin-bottom:2px}
.r.user{color:#7fc4ff}.r.assistant{color:#9be09b}
.x{white-space:pre-wrap;word-break:break-word;font-family:Consolas,"Courier New",monospace;font-size:12.5px}
.hit{background:#6b5b00;color:#fff}
#res .item{padding:6px 8px;border-bottom:1px solid #2d2f34;cursor:pointer}
#res .item:hover{background:#2f3237}#res .who{color:#8b8f96;font-size:11px}
.hint{color:#8b8f96;padding:10px 0}
</style></head><body>
<main><div id="side"></div>
<div id="pane">
<div id="bar">
<input id="q" placeholder="搜索全部聊天记录，例如：MQTT RPC">
<span id="stat">加载中…</span></div>
<div id="body">
<div id="res" style="display:none"></div><div id="chat"><div class="hint">
左侧选会话，或上方输入关键词搜索全部记录（加载完分片后可用）。</div></div>
</div></div></main>
<script src="manifest.js" charset="utf-8"></script>
<script>
var META=window.TRAE_META||{sessions:[],chunks:0},RECS=[],LOW=[],loaded=0,cur=-1;
function esc(s){return s.replace(/[&<>]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;'}[c]})}
function stat(t){document.getElementById('stat').textContent=t}
function addChunk(list){for(var i=0;i<list.length;i++){RECS.push(list[i]);LOW.push((list[i].x||'').toLowerCase())}
 loaded++;stat('已载入 '+loaded+'/'+META.chunks+' 片，共 '+RECS.length+' 条记录');}
function loadNext(){
 if(loaded>=META.chunks){stat('就绪：'+RECS.length+' 条记录，可搜索');return}
 var idx=loaded,s=document.createElement('script');s.charset='utf-8';
 s.src='chunk_'+String(idx).padStart(3,'0')+'.js';
 s.onload=function(){addChunk(window.TRAE_CHUNK[idx]||[]);setTimeout(loadNext,0)};
 s.onerror=function(){stat('分片 '+idx+' 载入失败')};
 document.head.appendChild(s);}
function sessions(){return META.sessions}
function dt(t,dateOnly){if(!t)return '';var ms=t>1e12?t:t*1000;var d=new Date(ms);
 return dateOnly?d.toLocaleDateString():d.toLocaleString()}
function drawSide(kw){
 var box=document.getElementById('side');box.innerHTML='';var n=0;
 sessions().forEach(function(s,idx){
  if(kw&&((s.title||'')+' '+(s.proj||'')).toLowerCase().indexOf(kw)<0)return;
  var d=document.createElement('div');d.className='s'+(idx===cur?' on':'');
  d.innerHTML='<div>'+(esc(s.title||'(无标题)'))+'</div><div class="p">'+esc(s.proj||'')+
   ' · '+s.n+' 条 · '+dt(s.ts,1)+'</div>';
  d.onclick=function(){openSession(idx)};box.appendChild(d);n++;});
 stat('会话 '+n+' 个');
}
function openSession(idx,recI){
 cur=idx;drawSide('');
 document.getElementById('res').style.display='none';
 var s=sessions()[idx],box=document.getElementById('chat');box.style.display='';
 var out=['<div style="color:#8b8f96;font-size:12px;margin-bottom:6px">'+esc(s.proj||'')+' / '+
  esc(s.id)+'</div>'];
 RECS.forEach(function(r,j){if(r.s!==idx)return;
  out.push('<div class="msg" id="m'+j+'"><div class="r '+r.r+'">'+esc(r.r)+' · '+dt(r.t)+
   '</div><div class="x">'+esc(r.x)+'</div></div>');});
 box.innerHTML=out.join('');
 if(typeof recI==='number'){var el=document.getElementById('m'+recI);
  if(el)el.scrollIntoView({block:'center'})}else{box.scrollTop=0}}
function doSearch(q){
 q=(q||'').trim().toLowerCase();var box=document.getElementById('res');
 document.getElementById('chat').style.display='none';box.style.display='';
 if(!q){box.innerHTML='';return}
 var out=[],cap=300;
 for(var i=0;i<RECS.length&&out.length<cap;i++){
  var p=LOW[i].indexOf(q);if(p<0)continue;
  var s=sessions()[RECS[i].s]||{},t=RECS[i].x;
  var a=Math.max(0,p-40),b=Math.min(t.length,p+q.length+80);
  out.push({i:i,txt:(a>0?'…':'')+t.slice(a,b)+(b<t.length?'…':''),
   who:(s.title||'')+' · '+dt(RECS[i].t,1)});}
 var h=['<div style="color:#8b8f96;font-size:12px;margin-bottom:6px">命中 '+out.length+
  (out.length>=cap?'+（仅显示前 '+cap+' 条）':'')+'</div>'];
 out.forEach(function(o){h.push('<div class="item" data-i="'+o.i+'"><div class="who">'+
  esc(o.who)+'</div><div class="x">'+esc(o.txt)+'</div></div>')});
 box.innerHTML=h.join('');
 Array.prototype.forEach.call(box.querySelectorAll('.item'),function(el){
  el.onclick=function(){openSession(RECS[+el.dataset.i].s,+el.dataset.i)}});}
document.getElementById('q').oninput=function(){var v=this.value.trim();
 if(v.length>=2){doSearch(v)}else if(!v){document.getElementById('res').style.display='none';
  document.getElementById('chat').style.display=''}};
document.getElementById('q').onkeydown=function(e){if(e.key==='Enter')doSearch(this.value)};
drawSide('');loadNext();
</script></body></html>
"""


def _skel(o, d=0):
    """把 JSON 结构压成一行骨架，用于排错。"""
    if d > 4:
        return '…'
    if isinstance(o, dict):
        return '{' + ', '.join('%s:%s' % (k, _skel(v, d + 1))
                               for k, v in list(o.items())[:14]) + '}'
    if isinstance(o, list):
        return '[' + ', '.join(_skel(v, d + 1) for v in o[:3]) + ']'
    return repr(o)[:70]


def _probe_rows(rows):
    for r in rows[:4]:
        log('  [PROBE] role=%s type=%s' % (r.get('message_role'), r.get('message_type')))
        for col in ('general_content', 'task_content'):
            raw = r.get(col) or ''
            if not raw:
                log('    %s: <empty>' % col)
                continue
            try:
                log('    %s(%d): %s' % (col, len(raw), _skel(json.loads(raw))))
            except Exception as exc:
                log('    %s(%d): 解析失败 %s %r' % (col, len(raw), exc, raw[:100]))


IMG_DATA_RE = re.compile(r'data:image/(png|jpeg|jpg|gif|webp);base64,([A-Za-z0-9+/=]{200,})')
IMG_MAX_BYTES = 8 * 1024 * 1024


def extract_images(text, img_dir):
    """把正文里的 data:image base64 落成 img/ 下的独立文件，正文只留 [[img:名字]]。

    图片属于附加信息：单张坏掉/过大只跳过它本身，绝不影响文本索引。
    """
    if 'data:image' not in text:
        return text, 0, 0
    count = byte_sum = 0

    def repl(match):
        nonlocal count, byte_sum
        ext = 'jpg' if match.group(1) == 'jpeg' else match.group(1)
        try:
            raw = base64.b64decode(match.group(2))
        except Exception:
            return match.group(0)
        if not raw or len(raw) > IMG_MAX_BYTES:
            return match.group(0)
        name = hashlib.sha1(raw).hexdigest()[:20] + '.' + ext
        path = os.path.join(img_dir, name)
        if not os.path.isfile(path):
            try:
                with open(path, 'wb') as fh:
                    fh.write(raw)
            except OSError:
                return match.group(0)
            count += 1
            byte_sum += len(raw)
        return '[[img:%s]]' % name

    return IMG_DATA_RE.sub(repl, text), count, byte_sum


def build_text_index(plain_path, dest, cap=TEXT_CAP, summary=None):
    """只导出「人可读文本」索引 + 一个离线 HTML 查看器（无服务端、可直接双击打开）。"""
    con = sqlite3.connect('file:%s?mode=ro&immutable=1' % plain_path.replace('\\', '/'),
                          uri=True)
    con.row_factory = sqlite3.Row
    cur = con.cursor()
    projects = {r['project_id']: dict(r) for r in cur.execute('select * from project')}
    sessions = [dict(r) for r in
                cur.execute('select * from chat_session order by created_at desc')]

    view = os.path.join(dest, 'viewer')
    img_dir = os.path.join(view, 'img')
    os.makedirs(img_dir, exist_ok=True)
    meta_sessions, records = [], []
    chars_all = chars_kept = truncated = skipped = empty = images = img_bytes = 0
    probed = False
    t0 = time.time()
    for s in sessions:
        rows = [dict(r) for r in cur.execute(MSG_SQL, (s['session_id'],))]
        if not rows:
            skipped += 1
            continue
        if DEBUG_TEXT and not probed and len(rows) > 3:
            probed = True
            _probe_rows(rows)
        if not meta_sessions:
            log('  时间样例: session=%r message=%r (类型 %s/%s)'
                % (s.get('created_at'), rows[0].get('created_at'),
                   type(s.get('created_at')).__name__, type(rows[0].get('created_at')).__name__))
        proj = projects.get(s.get('project_id') or '', {})
        idx = len(meta_sessions)
        meta_sessions.append({
            'id': s['session_id'],
            'title': s.get('session_title') or '',
            'proj': proj.get('name') or os.path.basename(
                (proj.get('absolute_path') or '').rstrip('\\')) or '',
            'path': proj.get('absolute_path') or '',
            'ts': s.get('created_at') or 0,
            'n': len(rows),
        })
        for r in rows:
            text, cut = message_text(r, cap)
            text, n_img, n_bytes = extract_images(text, img_dir)
            images += n_img
            img_bytes += n_bytes
            chars_all += len(text)
            chars_kept += len(text)
            truncated += 1 if cut else 0
            if not text.strip():
                empty += 1
                continue
            records.append({'s': idx, 't': r.get('created_at') or 0,
                            'r': r.get('message_role') or '', 'x': text})
    con.close()

    # 按字符量切分片，避免单个 js 过大导致浏览器卡死
    chunks, buf, size = [], [], 0
    for rec in records:
        buf.append(rec)
        size += len(rec['x'])
        if size >= CHUNK_CHARS:
            chunks.append(buf)
            buf, size = [], 0
    if buf:
        chunks.append(buf)
    for i, part in enumerate(chunks):
        with open(os.path.join(view, 'chunk_%03d.js' % i), 'w', encoding='utf-8') as fh:
            fh.write('window.TRAE_CHUNK=(window.TRAE_CHUNK||[]);'
                     'window.TRAE_CHUNK[%d]=%s;\n'
                     % (i, json.dumps(part, ensure_ascii=False, separators=(',', ':'))))
    manifest = {'generated_at': time.strftime('%Y-%m-%d %H:%M:%S'),
                'sessions': meta_sessions, 'chunks': len(chunks),
                'records': len(records), 'chars': chars_kept,
                'truncated': truncated, 'cap': cap}
    with open(os.path.join(view, 'manifest.js'), 'w', encoding='utf-8') as fh:
        fh.write('window.TRAE_META=%s;\n'
                 % json.dumps(manifest, ensure_ascii=False, separators=(',', ':')))
    stamps = [s['ts'] for s in meta_sessions if s.get('ts')]
    info = {
        'generated_at': manifest['generated_at'],
        'machine': (summary or {}).get('machine'),
        'platform': (summary or {}).get('platform'),
        'account': (summary or {}).get('account') or {},
        'db': {'path': (summary or {}).get('db'),
               'bytes': (summary or {}).get('db_bytes'),
               'pages': (summary or {}).get('pages'),
               'bad_pages': (summary or {}).get('bad_pages')},
        'key_pid': (summary or {}).get('key_pid'),
        'key_masked': (summary or {}).get('key_masked'),
        'key_hex': (summary or {}).get('key_hex'),
        'crypto': {'cipher': 'AES-256-CBC (SQLCipher 4)',
                   'page_size': PAGE_SIZE, 'reserve': RESERVE,
                   'iv': '页尾 %d..%d（16 字节）' % (IV_OFF, IV_OFF + 16),
                   'hmac': '页尾 %d..%d（SHA512，64 字节）' % (IV_OFF + 16, PAGE_SIZE),
                   'salt': '第 1 页前 16 字节', 'kdf': 'raw 32 字节（进程内存直取，无 PBKDF2）'},
        'files': {'db': (summary or {}).get('db'),
                  'wal': ((summary or {}).get('db') or '') + '-wal',
                  'storage': ((summary or {}).get('account') or {}).get('storage'),
                  'dest': (summary or {}).get('dest'),
                  'plain': '(解密完成即删)',
                  'index': view, 'index_html': os.path.join(view, 'index.html')},
        'wal_frames': (summary or {}).get('wal_frames'),
        'wal_skipped': (summary or {}).get('wal_skipped'),
        'viewer': {'dir': view, 'sessions': len(meta_sessions),
                   'skipped_sessions': skipped, 'records': len(records),
                   'chunks': len(chunks), 'chars': chars_kept, 'cap': cap,
                   'truncated': truncated, 'empty': empty,
                   'images': images, 'image_bytes': img_bytes,
                   'projects': len({s['proj'] for s in meta_sessions if s.get('proj')}),
                   'first_ts': min(stamps) if stamps else 0,
                   'last_ts': max(stamps) if stamps else 0},
    }
    with open(os.path.join(view, 'meta.json'), 'w', encoding='utf-8') as fh:
        json.dump(info, fh, ensure_ascii=False, indent=1)
    with open(os.path.join(view, 'index.html'), 'w', encoding='utf-8') as fh:
        fh.write(VIEWER_HTML)
    total = sum(os.path.getsize(os.path.join(view, f)) for f in os.listdir(view))
    log('  文本索引：%d 会话（跳过无消息 %d）、%d 条记录、%d 分片、%.1f MB、%.0fs'
        % (len(meta_sessions), skipped, len(records), len(chunks), total / 1048576.0,
           time.time() - t0))
    log('  空文本消息 %d 条，截断 %d 条（单条上限 %d 字符）' % (empty, truncated, cap))
    if images:
        log('  图片 %d 张（%.1f MB）已落盘到 %s' % (images, img_bytes / 1048576.0, img_dir))
    return {'viewer_sessions': len(meta_sessions), 'viewer_records': len(records),
            'viewer_chunks': len(chunks), 'viewer_bytes': total,
            'viewer_truncated': truncated, 'viewer_images': images,
            'viewer_image_bytes': img_bytes}


# ══════════════════ 主流程 ══════════════════
def run_export(dest_root=DEFAULT_DEST, name=None, appdata=None, db_path=None,
               plain_dir='', keep_plain=False, dry_run=False, text_only=False):
    """取 key → 解密 → 导出，全部在本机完成；返回摘要 dict（远端模式也跑它）。"""
    stamp = time.strftime('%Y-%m-%d %H:%M:%S')
    acc = current_account(appdata)
    folder = safe_name(name) if name else safe_name(
        acc.get('phone') or acc.get('username') or acc.get('uid'))
    dest = os.path.join(dest_root, folder, 'ai_chat_db')
    db, mod_dir = (db_path, os.path.dirname(db_path)) if db_path else find_db_paths(appdata)
    summary = {'generated_at': stamp, 'machine': platform.node(),
               'platform': platform.platform(), 'account': acc,
               'db': db, 'dest': dest, 'dry_run': bool(dry_run)}
    log('[DIR] 账号: %s (uid=%s)  手机号: %s'
        % (acc.get('username') or '-', acc.get('uid') or '-', acc.get('phone') or '-'))
    if not db:
        log('[!] 没找到 ai-agent/database.db，跳过（不影响其它备份）')
        summary['error'] = 'db not found'
        return summary
    log('[DIR] 加密库: %s (%.2f GB)' % (db, os.path.getsize(db) / 1073741824.0))
    log('[DIR] 导出到: %s' % dest)
    summary['db_bytes'] = os.path.getsize(db)

    pids, how = ai_pids()
    log('[KEY] ai 宿主进程: %s (%s)' % (pids, how))
    key, pid, cands = find_key(db, pids)
    summary['key_pid'] = pid
    summary['key_candidates'] = cands
    if not key:
        log('[!] 没抓到能解库的 key（候选 %d 个）' % cands)
        summary['error'] = 'key not found'
        return summary
    log('[KEY] PID %s 命中 raw key: %s…（%d 字节）' % (pid, key.hex()[:8], len(key)))
    summary['key_masked'] = key.hex()[:8] + '…'
    summary['key_hex'] = key.hex()
    if dry_run:
        log('[DRY] 只探测，不解密')
        return summary

    try:
        import cryptography  # noqa: F401
    except ImportError:
        log('[!] 缺少 cryptography，无法解密（pip install cryptography）')
        summary['error'] = 'cryptography missing'
        return summary

    plain_root = plain_dir or tempfile.gettempdir()
    plain = os.path.join(plain_root, 'trae_db_plain.db')
    headroom = 64 * 1048576 if text_only else 256 * 1048576
    need = os.path.getsize(db) + headroom
    free = shutil.disk_usage(plain_root).free
    log('[DISK] %s 剩余 %.2f GB，需要 %.2f GB'
        % (plain_root, free / 1073741824.0, need / 1073741824.0))
    if free < need:
        log('[!] 磁盘不足，用 --plain-dir 指到空间更大的盘')
        summary['error'] = 'disk full'
        return summary

    pages, bad = decrypt_db(db, plain, key)
    frames, skipped = apply_wal(db, plain, key)
    summary.update({'pages': pages, 'bad_pages': bad,
                    'wal_frames': frames, 'wal_skipped': skipped})
    try:
        if text_only:
            stats = build_text_index(plain, dest, summary=summary)
            summary.update(stats)
            log('[OK] 文本索引完成: %s（%d 会话，%d 条记录，%.1f MB）'
                % (os.path.join(dest, 'viewer'), stats['viewer_sessions'],
                   stats['viewer_records'], stats['viewer_bytes'] / 1048576.0))
        else:
            stats = export_tables(plain, dest)
            summary.update(stats)
            log('[OK] 导出完成: %s（%d 会话，%d 文件，%.1f MB）'
                % (dest, stats['sessions'], stats['files'], stats['bytes'] / 1048576.0))
    finally:
        if keep_plain:
            log('[KEEP] 明文副本保留: %s' % plain)
        else:
            try:
                os.remove(plain)
                log('[CLEAN] 已删除明文副本')
            except OSError as e:
                log('[!] 删除明文副本失败: %s' % e)
    return summary


# ══════════════════ 远端模式（MQTT RPC，只传源码和摘要） ══════════════════
def _eval_rpc_key(expr):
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


def run_remote(host, key='', timeout=600.0, mb=6, client_dir='', dest=DEFAULT_DEST,
               name=None, plain_dir='', keep_plain=False, dry_run=False, text_only=False):
    """远端取 key、远端解密、远端导出；只把源码发过去、摘要传回来。"""
    client_dir = client_dir or os.environ.get('MULTI_MQTT_DIR') or r'C:\test\github\multi_mqtt'
    if client_dir not in sys.path:
        sys.path.insert(0, client_dir)
    from client import client_mqtt  # noqa: E402  仅远端模式导入

    with open(os.path.abspath(__file__), 'r', encoding='utf-8') as fh:
        src = fh.read()
    payload = (
        "__src__ = %r\n"
        "__g__ = {'__name__': 'trae_chat_db_export_remote'}\n"
        "exec(compile(__src__, '<trae_chat_db_export_remote>', 'exec'), __g__)\n"
        "__g__['run_export'](%r, %r, None, None, %r, %r, %r, %r)\n"
    ) % (src, dest, name or '', plain_dir or '', bool(keep_plain), bool(dry_run),
         bool(text_only))
    key_val = _eval_rpc_key(key if key else os.environ.get('TRAE_RPC_KEY', ''))
    kwargs = {'t': host, 'o': float(timeout), 'mb': int(mb)}
    if key_val is not None:
        kwargs['k'] = key_val
    log('[RPC] 发往远端 topic=%s（%.1f KiB 源码），超时 %.0fs'
        % (host, len(payload) / 1024.0, float(timeout)))
    res = client_mqtt.rpc(payload, **kwargs)
    log('[RPC] 远端返回: %s' % (res,))
    return res


def main():
    ap = argparse.ArgumentParser(
        description='解出 ai-agent 的 SQLCipher 库并导出完整对话记录（只读内存取 key）')
    ap.add_argument('--dest', default=DEFAULT_DEST, help='存储根目录，默认 %s' % DEFAULT_DEST)
    ap.add_argument('--name', default='', help='账号目录名覆盖（默认手机号/用户名/uid）')
    ap.add_argument('--appdata', default='', help='AppData/Roaming 覆盖')
    ap.add_argument('--db', default='', help='database.db 路径覆盖')
    ap.add_argument('--plain-dir', default='', help='明文副本所在目录（默认系统临时目录）')
    ap.add_argument('--text', action='store_true',
                    help='只导出人可读文本索引 + 离线 HTML 查看器（viewer/）')
    ap.add_argument('--keep-plain', action='store_true', help='导出后保留明文副本')
    ap.add_argument('--dry-run', action='store_true', help='只探测进程/key/磁盘，不解密')
    ap.add_argument('--host', default='', help='远端 MQTT topic；留空则本机')
    ap.add_argument('--key', default='', help='RPC 私钥，支持 2**222；也可用 TRAE_RPC_KEY')
    ap.add_argument('--timeout', type=float, default=600.0, help='远端 RPC 超时秒数')
    ap.add_argument('--mb', type=int, default=6, help='RPC 最少 broker 数')
    ap.add_argument('--client-dir', default='', help='multi_mqtt 目录')
    args = ap.parse_args()

    if args.host:
        run_remote(args.host, args.key, args.timeout, args.mb, args.client_dir,
                   args.dest, args.name or None, args.plain_dir, args.keep_plain,
                   args.dry_run, args.text)
        return
    run_export(args.dest, args.name or None, args.appdata or None, args.db or None,
               args.plain_dir, args.keep_plain, args.dry_run, args.text)


if __name__ == '__main__':
    main()
