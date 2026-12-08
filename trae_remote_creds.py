#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Trae 远端凭据抓取 · trae_remote_creds.py
────────────────────────────────────────────────────────────
用途：当某台已登录 Trae 的机器不在本机（例如 MQTT 远端主机），
本脚本通过 MQTT RPC 读取那台机器的 storage.json，在本地解密出
accessToken / refreshToken / 设备私钥，并合并写回同目录 !trae.json。

为什么需要设备私钥：
  Trae 新版 ExchangeToken 会校验 DeviceProof。只拿 refreshToken、没有
  签发它的那台机器的私钥时，服务端会返回
      http=400 code=10101 refresh token is not matched to the client
  即使 refreshToken 本身仍然有效。补上 deviceKeyPem / devicePubPem /
  DeviceID 后再续期就能通过；本脚本会把这三样一起取回来。

隐私约定：
  MQTT 主机名、request_topic、私钥表达式等全部保存在 !trae.json 的
  mqtt 字段里，不写进代码。私钥日志只显示前缀与 sha256 指纹。

使用：
  python trae_remote_creds.py                    # 抓取 machines 里所有配了 mqtt 的机器
  python trae_remote_creds.py --host lenovo      # 只抓指定机器（值就是 machines 的键，可重复/逗号分隔）
  python trae_remote_creds.py --local            # 只读本机 storage.json（不联网、不走 MQTT）
  python trae_remote_creds.py --dry-run          # 只解析、不写文件
  python trae_remote_creds.py --verify           # 写完立即查一次积分接口
  python trae_remote_creds.py --refresh          # 强制用设备证明续期一次（会轮换 RT）
  python trae_remote_creds.py --list             # 查看 machines 与账号对应关系
  python trae_remote_creds.py --userinfo         # 只补全 remark（掩码手机号/注册时间等）

配置结构（v3，machines 键=机器名，mqtt=通道列表）：
  {
    "version": 3,
    "machines": {
      "lenovo": {                         # 键是稳定机器名，accounts[].machine 引用它
        "DeviceName": "<机器名>",          # 运行时身份判定用（MachineID 优先）
        "mac": "00:11:22:33:44:55",       # 只写 MAC 即可，MachineID 运行时代码自动算（= sha256(MAC)）
        "MachineID": "<可选：不写则由 mac 自动计算>",
        "storagePath": "<可选：storage.json 绝对路径>",
        "repoPath": "<可选：multi_mqtt 仓库路径>",   # 也可用环境变量 TRAE_MQTT_REPO
        "mqtt": [                         # 只有需要远程抓取时才写；顺序即优先级
          {"request_topic": "<真实 MQTT topic>", "k": "<私钥或整数表达式>",
           "mb": 6, "timeout": 20},
          {"request_topic": "<备用 topic>", "k": "<同上>", "mb": 6, "timeout": 20}
        ]
      }
    },
    "accounts": [
      {
        "uid": "<账号 uid>",
        "machine": "<机器名>",             # 归属机器，必须是 machines 里存在的键
        "credential": {"accessToken": "…", "refreshToken": "…"},
        "device": {
          "DeviceID": "<设备号>",
          "deviceKeyPem": "<私钥 PEM>",
          "devicePubPem": "<公钥 PEM>",
          "MachineID": "<签发机器的 MachineID>",
          "DeviceName": "<签发机器名>"       # 跨机续期必须固定，不能取 platform.node()
        },
        "remark": {
          "name": "<账号显示名>",
          "sourceStorage": "<远端 storage.json 路径>",
          "fetchedAt": "2026-10-30 11:06:55",
          "tokenExpiresAt": "2026-11-13 11:06:55",
          "phoneMasked": "175******96",
          "registerTime": "2025-07-27 23:51:40"
        }
      }
    ]
  }

字段约定：
  - machines 的键是机器名，不再强制等于 MQTT topic；accounts[].machine 只引用它。
  - mqtt 是通道列表，每一项直接作为 client_mqtt.rpc(code, **channel) 的关键字参数；
    键名必须来自 client_mqtt 的 alias_* 定义，例如
      request_topic / reply_topic / k(或 private_key) / mb(或 min_broker_count) /
      timeout / a / ts / badd
    不要另造 requestTopic / minBrokerCount / privateKey 这类新名字。
  - 通道按顺序回退：超时、异常、ok=False、输出不是 JSON 都会试下一个；
    任何一个 ok=True 就返回。远端执行代码是只读的，重试安全。
  - 空字符串等于未配置：reply_topic=""、k="" 会在调用前被丢弃；
    显式传空 reply_topic 会让 client_mqtt 订阅空 topic 而失败。
  - 通道里出现 alias 之外的键会直接报错，避免拼写错误被 rpc(**ka) 静默忽略。
  - 未写 request_topic 时回退为 machines 的键，兼容老配置。
  - rpc.json 的 request_topic_map 是服务端路由别名，不参与客户端发布，不要直接拿来当 request_topic。
  - 本机与远端同时可用时优先本机：本机直接读 storage.json，不需要走 MQTT。
  - remark 是自由注释区，所有脚本都不读取、不影响运行；可以放 name / phoneMasked / 备注 / tags。
  - remark 里的时间统一为北京时间 YYYY-MM-DD HH:MM:SS（ISO8601 会自动转换）。
  - 旧版数组（账号自带 host/mqtt）在读取时会自动迁移成当前结构，无需手工转换。

实测结论（补充说明）：
  - code=10101 不等于 refreshToken 过期。补上签发机器的 DeviceProof 后，
    旧 refreshToken 仍能续期，并返回当前链头的新 refreshToken；服务端会按
    “设备 + 祖先 token”映射到最新链。
  - 真正的失败原因是：没有设备私钥时走了无证明的 cloudide 客户端路径，
    与 IDE 客户端签发的 refreshToken 不匹配，于是报 10101。
  - trae_checkin.py 只会用 exchange 接口轮换 token，不会重新登录；设备密钥
    缺失/用错机器时它同样救不回来。把设备私钥写进 !trae.json 后即可正常续期。
"""

import argparse, base64, hashlib, json, os, platform, re, sys, time
from datetime import datetime, timezone, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(HERE, '!trae.json')
LOG_FILE = os.path.join(HERE, '.trae_remote_fetch.log')
UG_HOST = 'https://api.trae.cn'
EP_ENTITLE = UG_HOST + '/trae/api/v2/pay/user_current_entitlement_list'
EP_USERINFO = UG_HOST + '/cloudide/api/v3/trae/GetUserInfo'
AUTH_FAIL_CODES = (1001, 1002)

# ══════════════════ 日志 ══════════════════
_LOG_PATH = ''


def bj_now():
    return datetime.now(timezone.utc) + timedelta(hours=8)


def log(msg, quiet=False):
    line = '%s %s' % (bj_now().strftime('%H:%M:%S'), msg)
    if not quiet:
        print(line, flush=True)
    if _LOG_PATH:
        try:
            with open(_LOG_PATH, 'a', encoding='utf-8') as fh:
                fh.write('%s %s\n' % (bj_now().strftime('%Y-%m-%d %H:%M:%S'), msg))
        except Exception:
            pass


def fp(s):
    """敏感串的短指纹：只用于日志里核对是不是同一条，不泄露原文。"""
    return hashlib.sha256((s or '').encode('utf-8')).hexdigest()[:10] if s else '-'


def mask_key(v):
    s = str(v or '')
    if not s:
        return '(空)'
    return '%s…(len=%d, sha256=%s)' % (s[:4], len(s), fp(s))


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


# ══════════════════ JWT ══════════════════
def jwt_payload(token):
    try:
        p = token.split('.')[1]
        return json.loads(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)))
    except Exception:
        return {}


def jwt_uid(token):
    return str(jwt_payload(token).get('data', {}).get('id', ''))


def jwt_exp(token):
    return int(jwt_payload(token).get('exp', 0) or 0)


def fmt_ts(sec):
    if not sec:
        return '-'
    return (datetime.fromtimestamp(int(sec), timezone.utc) + timedelta(hours=8)).strftime('%Y-%m-%d %H:%M:%S')


def fmt_iso(v):
    """ISO8601（如 2025-07-27T23:51:40.348+08:00）→ 北京时间 YYYY-MM-DD HH:MM:SS。"""
    s = str(v or '').strip()
    if not s:
        return ''
    try:
        dt = datetime.fromisoformat(s.replace('Z', '+00:00').replace('z', '+00:00'))
    except Exception:
        return s
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return (dt.astimezone(timezone.utc) + timedelta(hours=8)).strftime('%Y-%m-%d %H:%M:%S')


def fmt_when(v):
    """时间值统一成可读北京时间：秒级时间戳 / 数字字符串 / ISO8601 / 已是可读格式。"""
    if isinstance(v, (int, float)) and v > 0:
        return fmt_ts(v)
    s = str(v or '').strip()
    if not s:
        return ''
    if s.isdigit():
        return fmt_ts(int(s))
    if re.match(r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$', s):
        return s
    return fmt_iso(s)


def rem_of(a):
    """取账号的 remark 注释区，保证是 dict。"""
    rem = a.get('remark')
    if not isinstance(rem, dict):
        rem = {}
        a['remark'] = rem
    return rem


def rem_time(a, key):
    """remark 优先、兼容旧的顶层字段，供日志/--list 展示。"""
    return (a.get('remark') or {}).get(key) or a.get(key) or '-'


def canon_host(v):
    """规范化 host：local 原样保留；其余一律写成 mqtt:<topic>（裸 topic 自动补前缀）。"""
    s = str(v or '').strip()
    if not s:
        return ''
    if s == 'local' or s.startswith('mqtt:'):
        return s
    return 'mqtt:%s' % s


# ══════════════════ storage.json 解密（纯标准库 AES-128-CBC） ══════════════════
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


def dec_type(header):
    if header[0:6] == ENC_AES:
        return 'AES'
    if header[0:6] == ENC_AES_PRIVATE:
        return 'AES_PRIVATE'
    return 'UNKNOWN'


def dec_storage(b64):
    """解密 storage.json 里 iCubeAuthInfo://... 的 Base64 值，带 SHA-512 校验。"""
    buf = base64.b64decode(b64)
    if len(buf) < 38:
        raise ValueError('密文长度不足')
    et = dec_type(buf[0:6])
    if et == 'UNKNOWN':
        raise ValueError('未知加密头: %s' % buf[0:6].hex())
    salt = SALT_AES_PRIVATE if et == 'AES_PRIVATE' else SALT_AES
    fh = hashlib.sha512(hashlib.sha512(buf[6:38]).digest() + salt).digest()
    pt = aes128_cbc_decrypt(fh[:16], fh[16:32], buf[38:])
    stored_hash, plain = pt[:64], pt[64:]
    pad = plain[-1] if plain else 0
    plain = plain[:-pad] if 1 <= pad <= 16 else plain.rstrip(b'\x00').rstrip()
    if stored_hash != hashlib.sha512(plain).digest():
        raise ValueError('SHA-512 校验失败，解密密钥不对')
    return plain.decode('utf-8'), et


# ── 加密（dec_storage 的逆向，用于把账号写回远端 storage.json） ──
def _sub_bytes(s):
    return [SBOX[b] for b in s]


def _shift_rows(s):
    return [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]


def _mix_columns(s):
    out = []
    for c in range(4):
        a = s[c * 4:c * 4 + 4]
        out += [_gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3],
                a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3),
                _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)]
    return out


def aes128_cbc_encrypt(key, iv, data):
    w = _expand(key)
    out = b''
    prev = list(iv)
    for off in range(0, len(data), 16):
        blk = [a ^ b for a, b in zip(data[off:off + 16], prev)]
        s = _addrk(blk, _rk(w, 0))
        for rnd in range(1, 10):
            s = _mix_columns(_shift_rows(_sub_bytes(s)))
            s = _addrk(s, _rk(w, rnd))
        s = _addrk(_shift_rows(_sub_bytes(s)), _rk(w, 10))
        out += bytes(s)
        prev = s
    return out


def enc_storage(text):
    """把明文加密成 storage.json 里 iCubeAuthInfo://... 的 Base64 值。

    头部与盐和 dec_storage 完全对称：任意一台机器生成的密文，
    复制到另一台机器后都能被同一个静态密钥解开。
    """
    plain = text.encode('utf-8')
    pad = 16 - len(plain) % 16
    body = hashlib.sha512(plain).digest() + plain + bytes([pad]) * pad
    rnd = os.urandom(32)
    fh = hashlib.sha512(hashlib.sha512(rnd).digest() + SALT_AES).digest()
    return base64.b64encode(ENC_AES + rnd + aes128_cbc_encrypt(fh[:16], fh[16:32], body)).decode()


# ══════════════════ 远端读取代码 ══════════════════
def remote_code(storage_path=''):
    """在远端 Python 服务进程里执行：找到 Trae storage.json，回传两个加密块。"""
    override = json.dumps(storage_path or '', ensure_ascii=False)
    return r'''
import os, json, platform
OVERRIDE = %s
home = os.path.expanduser("~")
names = ("Trae CN", "TRAE SOLO CN", "TRAE SOLO", "Trae", ".trae-cn", ".trae")
cands = []
if OVERRIDE:
    cands.append(OVERRIDE)
ad = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
for n in names:
    cands.append(os.path.join(ad, n, "User", "globalStorage", "storage.json"))
    cands.append(os.path.join(home, ".config", n, "User", "globalStorage", "storage.json"))
    cands.append(os.path.join(home, "Library", "Application Support", n, "User", "globalStorage", "storage.json"))
found = None
for p in cands:
    if p and os.path.isfile(p):
        found = p
        break
if not found:
    print(json.dumps({"ok": False, "error": "远端找不到 storage.json", "tried": cands}, ensure_ascii=False))
else:
    s = json.load(open(found, encoding="utf-8"))
    did = ""
    for k in s:
        if k.startswith("iCubeAuthInfo://icube-dc:"):
            d = k.split(":")[-1].strip()
            if d.isdigit():
                did = d
                break
    out = {"ok": True, "storage": found, "DeviceID": did,
           "MachineID": (s.get("telemetry.machineId") or "").strip(),
           "cloudide": s.get("iCubeAuthInfo://icube.cloudide") or "",
           "device": s.get("iCubeAuthInfo://icube-dc:" + did) if did else "",
           "host": platform.node(), "os": platform.system(), "osver": platform.release(),
           "mtime": int(os.stat(found).st_mtime)}
    print(json.dumps(out, ensure_ascii=False))
''' % override


# ══════════════════ MQTT 通道 ══════════════════
_RPC_ALIAS_ATTRS = ('alias_code', 'alias_request_topic', 'alias_reply_topic', 'alias_private_key',
                    'alias_allow_no_pub', 'alias_timeout', 'alias_timestamp_ms',
                    'alias_min_broker_count', 'alias_broker_add')


def mqtt_channels(machine_cfg):
    """machines.<键>.mqtt → 通道字典列表；空值丢弃，dict 旧形态按单通道处理。"""
    raw = (machine_cfg or {}).get('mqtt') or []
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    out = []
    for ch in raw:
        if not isinstance(ch, dict):
            continue
        ch = {k: v for k, v in ch.items() if v not in (None, '', [], {})}
        if ch:
            out.append(ch)
    return out


def find_machine(machines, want):
    """按 machines 键或任一通道的 request_topic 定位机器键。"""
    want = str(want or '').strip()
    if not want:
        return ''
    if want in (machines or {}):
        return want
    for key, m in (machines or {}).items():
        for ch in mqtt_channels(m):
            if want in (ch.get('request_topic'), ch.get('topic'), ch.get('t'), ch.get('q')):
                return key
    return ''


def _rpc_aliases(cm):
    """client_mqtt 的 alias_* 并集：通道里只允许这些键名。"""
    return {a for attr in _RPC_ALIAS_ATTRS for a in (getattr(cm, attr, ()) or ())}


def _alias_value(kw, aliases, default=None):
    for name in aliases:
        if kw.get(name) not in (None, ''):
            return kw[name]
    return default


def _channel_kwargs(cm, channel, idx):
    allowed = _rpc_aliases(cm)
    bad = [k for k in channel if k not in allowed]
    if bad:
        raise RuntimeError('mqtt 通道 #%d 含未知键 %s；只允许 client_mqtt 别名'
                           '（request_topic / reply_topic / k / mb / timeout 等）'
                           % (idx, ', '.join(bad)))
    kw = {k: v for k, v in channel.items() if v not in (None, '', [], {})}
    if not any(k in kw for k in cm.alias_request_topic):
        raise RuntimeError('mqtt 通道 #%d 缺少 request_topic' % idx)
    if not any(k in kw for k in cm.alias_private_key):
        raise RuntimeError('mqtt 通道 #%d 缺少私钥（k / private_key）' % idx)
    kw.setdefault('min_broker_count', 6)
    return kw


def rpc_call(machine_cfg, code):
    """按 machines.<键>.mqtt 的通道顺序执行 code，返回首个成功响应里的 JSON。"""
    repo = (machine_cfg.get('repoPath') or os.environ.get('TRAE_MQTT_REPO') or '').strip()
    if repo and os.path.isdir(repo) and repo not in sys.path:
        sys.path.insert(0, repo)
    try:
        from client import client_mqtt
    except Exception as e:
        raise RuntimeError('导入 client_mqtt 失败（检查 machines.<键>.repoPath）: %s' % e)
    channels = mqtt_channels(machine_cfg)
    if not channels:
        raise RuntimeError('machines.<键>.mqtt 没有可用通道')
    errors = []
    for idx, channel in enumerate(channels, 1):
        kw = _channel_kwargs(client_mqtt, channel, idx)
        log('  → MQTT RPC #%d: topic=%s key=%s mb=%s timeout=%s'
            % (idx, _alias_value(kw, ('request_topic', 'topic', 't', 'q'), '-'),
               mask_key(_alias_value(kw, client_mqtt.alias_private_key, '')),
               _alias_value(kw, client_mqtt.alias_min_broker_count, 6),
               _alias_value(kw, client_mqtt.alias_timeout, 20)))
        t0 = time.time()
        try:
            res = client_mqtt.rpc(code, **kw)
        except Exception as e:
            errors.append('#%d %s' % (idx, e))
            log('  ✗ 通道 #%d 异常: %s' % (idx, e))
            continue
        cost = (time.time() - t0) * 1000
        log('  ← RPC #%d 返回: ok=%s latency_ms=%s wall_ms=%.0f broker=%s server_time=%s'
            % (idx, res.get('ok'), res.get('latency_ms'), cost,
               res.get('server_from'), res.get('server_time')))
        if not res.get('ok'):
            errors.append('#%d %s' % (idx, (res.get('stdout') or res)))
            continue
        raw = (res.get('stdout') or '').strip()
        lines = [x for x in raw.splitlines() if x.strip()]
        if not lines:
            errors.append('#%d 远端没有输出' % idx)
            continue
        try:
            data = json.loads(lines[-1])
        except Exception:
            errors.append('#%d 远端输出不是 JSON: %s' % (idx, raw[:200]))
            continue
        if not data.get('ok'):
            errors.append('#%d 远端读取失败: %s' % (idx, data.get('error')))
            continue
        data['_rpc'] = {'req_id': res.get('req_id'), 'latency_ms': res.get('latency_ms'),
                        'broker': res.get('client_from'), 'reply_from': res.get('server_from'),
                        'channel': idx,
                        'request_topic': _alias_value(kw, ('request_topic', 'topic', 't', 'q'), '-')}
        return data
    raise RuntimeError('所有 mqtt 通道均失败（共 %d 个）: %s'
                       % (len(channels), ' | '.join(errors)))


def rpc_fetch(machine_cfg, storage_path=''):
    return rpc_call(machine_cfg, remote_code(storage_path))


# ══════════════════ 本机读取（不联网） ══════════════════
def local_storage_path(override=''):
    home = os.path.expanduser('~')
    names = ('Trae CN', 'TRAE SOLO CN', 'TRAE SOLO', 'Trae', '.trae-cn', '.trae')
    ad = os.environ.get('APPDATA') or os.path.join(home, 'AppData', 'Roaming')
    cands = [override] if override else []
    for n in names:
        cands.append(os.path.join(ad, n, 'User', 'globalStorage', 'storage.json'))
        cands.append(os.path.join(home, '.config', n, 'User', 'globalStorage', 'storage.json'))
        cands.append(os.path.join(home, 'Library', 'Application Support', n, 'User', 'globalStorage', 'storage.json'))
    for p in cands:
        if p and os.path.isfile(p):
            return p
    return ''


def local_blob(override=''):
    """读取本机 storage.json，返回与远端 RPC 相同结构的字典。"""
    p = local_storage_path(override)
    if not p:
        raise RuntimeError('本机找不到 Trae storage.json（Trae 未安装或未登录）')
    s = json.load(open(p, encoding='utf-8'))
    did = ''
    for k in s:
        if k.startswith('iCubeAuthInfo://icube-dc:'):
            d = k.split(':')[-1].strip()
            if d.isdigit():
                did = d
                break
    if not did:
        raise RuntimeError('%s 里没有设备号（iCubeAuthInfo://icube-dc:<数字>）' % p)
    return {'ok': True, 'storage': p, 'DeviceID': did,
            'MachineID': (s.get('telemetry.machineId') or '').strip(),
            'cloudide': s.get('iCubeAuthInfo://icube.cloudide') or '',
            'device': s.get('iCubeAuthInfo://icube-dc:%s' % did) or '',
            'host': platform.node(), 'os': platform.system(), 'osver': platform.release(),
            'mtime': int(os.stat(p).st_mtime)}


# ══════════════════ 配置 ══════════════════
def migrate_account(a):
    """兼容旧格式并归一化账号字段：
      - name / screenName / sourceStorage / hostName / fetchedAt / tokenExpiresAt → remark
      - 旧 hostName 统一迁移为 DeviceName
      - realDeviceId → DeviceID
      - 丢弃冗余的 credentialSource（local / mqtt 已由 host 表达）
      - remark 内时间统一成可读的北京时间 YYYY-MM-DD HH:MM:SS
    """
    rem = rem_of(a)
    if rem.get('screenName') and not rem.get('name'):
        rem['name'] = rem.pop('screenName')
    rem.pop('screenName', None)
    if a.get('name') and not rem.get('name'):
        rem['name'] = a.pop('name')
    a.pop('name', None)
    if a.get('realDeviceId'):
        if not a.get('DeviceID'):
            a['DeviceID'] = a['realDeviceId']
        a.pop('realDeviceId')
    legacy_did = a.pop('deviceId', None)  # 旧版小驼峰
    if legacy_did and not a.get('DeviceID'):
        a['DeviceID'] = legacy_did
    a.pop('credentialSource', None)
    if a.get('host'):
        a['host'] = canon_host(a['host'])
    for k in ('sourceStorage', 'hostName'):
        v = a.pop(k, None)
        if v:
            rem.setdefault('DeviceName' if k == 'hostName' else k, v)
    for k in ('fetchedAt', 'tokenExpiresAt'):
        v = a.pop(k, None)
        if v:
            rem[k] = fmt_when(v)
    for k in ('userInfoFetchedAt', 'registerTime', 'lastLoginTime'):
        if rem.get(k):
            rem[k] = fmt_when(rem[k])
    return a


CONFIG_VERSION = 3
CRED_KEYS = ('accessToken', 'refreshToken')
DEV_KEYS = ('DeviceID', 'deviceKeyPem', 'devicePubPem', 'MachineID', 'DeviceName')


def _to_flat(a):
    """v2 账号 → 脚本内部使用的扁平字典（保留 machine，供 phone/日志）。"""
    flat = dict(a)
    cred, dev = a.get('credential'), a.get('device')
    flat.pop('credential', None)
    flat.pop('device', None)
    if isinstance(cred, dict):
        flat.update({k: v for k, v in cred.items() if v})
    if isinstance(dev, dict):
        flat.update({k: v for k, v in dev.items() if v})
    flat['machine'] = str(a.get('machine') or flat.get('machine') or '').strip()
    return flat


def _to_v2(a):
    out = {'uid': str(a.get('uid') or '').strip(),
           'machine': str(a.get('machine') or '').strip()}
    cred = {k: a[k] for k in CRED_KEYS if a.get(k)}
    dev = {k: a[k] for k in DEV_KEYS if a.get(k)}
    if cred:
        out['credential'] = cred
    if dev:
        out['device'] = dev
    rem = a.get('remark')
    if isinstance(rem, dict) and rem:
        out['remark'] = rem
    return out


def _migrate_v1(data):
    """旧数组 → 当前结构：host=mqtt:<topic> 归到该 topic；host=local 按 DeviceName 归组。"""
    items = data if isinstance(data, list) else [data]
    machines, accounts = {}, []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        a = migrate_account(dict(raw))
        host = canon_host(a.get('host') or '')
        rem = rem_of(a)
        hn = str(rem.pop('DeviceName', '') or '').strip()
        key = host[5:] if host.startswith('mqtt:') else (hn or 'unknown')
        m = machines.setdefault(key, {'DeviceName': hn,
                                      'MachineID': a.get('MachineID') or a.pop('machineId', '') or ''})
        cfg = a.get('mqtt') or {}
        if cfg and not m.get('mqtt'):
            ch = {k: v for k, v in cfg.items() if k != 'requestTopic'}
            ch.setdefault('request_topic', key)
            m['mqtt'] = [ch]
        flat = {k: v for k, v in a.items() if k not in ('host', 'mqtt')}
        flat['machine'] = key
        # 旧配置没有 DeviceName：用抓取时的机器名固定下来，避免跨机续期取到本机名
        legacy_dn = str(flat.pop('deviceName', '') or '').strip()
        if not flat.get('DeviceName'):
            flat['DeviceName'] = legacy_dn or hn
        accounts.append(flat)
    return {'version': CONFIG_VERSION, 'machines': machines, 'accounts': accounts}


def _attach_machines(cfg):
    """把 machines[..].mqtt 通道列表挂到扁平账号上，兼容旧调用方。"""
    for a in cfg['accounts']:
        key = str(a.get('machine') or '').strip()
        m = cfg['machines'].get(key) or {}
        channels = mqtt_channels(m) if isinstance(m, dict) else []
        if channels:
            a['mqtt'] = channels
        a['machine'] = key
    return cfg


def load_config(path):
    """读 v3（或旧数组并迁移）→ {version, machines, accounts(扁平)}。"""
    with open(path, 'r', encoding='utf-8') as fh:
        data = json.load(fh)
    if isinstance(data, dict) and isinstance(data.get('accounts'), list):
        cfg = {'version': int(data.get('version') or CONFIG_VERSION),
               'machines': dict(data.get('machines') or {}),
               'accounts': [_to_flat(a) for a in data['accounts'] if isinstance(a, dict)]}
    else:
        cfg = _migrate_v1(data)
    return _attach_machines(cfg)


def load_items(path):
    return load_config(path)['accounts']


def save_items(path, items):
    """按 v3 写回：machines 原样保留，accounts 由扁平条目重建。"""
    try:
        machines = load_config(path).get('machines') or {}
    except Exception:
        machines = {}
    data = {'version': CONFIG_VERSION, 'machines': machines,
            'accounts': [_to_v2(a) for a in items if isinstance(a, dict)]}
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def mqtt_topics(machines):
    """可远程抓取的机器键：该机器至少配了一个 mqtt 通道。"""
    return [t for t, m in (machines or {}).items()
            if isinstance(m, dict) and mqtt_channels(m)]


def find_account(items, uid, machine=''):
    """按 uid 精确匹配；只有该机器下的空 uid 占位账号才允许接管。

    同机器可以登录多个账号，按 machine 兜底会把别的账号覆盖掉，所以不再退化匹配。
    """
    for a in items:
        if uid and str(a.get('uid') or '').strip() == uid:
            return a
    for a in items:
        if machine and str(a.get('machine') or '').strip() == machine and not str(a.get('uid') or '').strip():
            return a
    return None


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


def machine_of(identity, machines, fallback=''):
    """按 MachineID / DeviceName 定位 machines 的机器键（键=机器名，不再是 MQTT topic）。"""
    identity = identity or {}
    mid = str(identity.get('MachineID') or '').strip()
    hn = str(identity.get('host') or identity.get('hostname') or '').strip()
    for key, m in (machines or {}).items():
        if not isinstance(m, dict):
            continue
        mmid = machine_mid(m)
        if mid and mmid == mid:
            return key
        if hn and str(m.get('DeviceName') or '').strip() == hn:
            return key
    return fallback if fallback in (machines or {}) else ''


# ══════════════════ 合并 ══════════════════
def merge_account(item, remote, account_json, device_json, machine_cfg, local=False, machine=''):
    """把读取结果合并进配置项，返回变更字段列表。"""
    changes = []
    now = int(time.time())
    at = account_json.get('token') or account_json.get('accessToken') or ''
    rt = account_json.get('refreshToken') or ''
    uid = str(account_json.get('userId') or jwt_uid(at) or '').strip()
    rem = item.get('remark') if isinstance(item.get('remark'), dict) else {}
    name = ((account_json.get('account') or {}).get('username') or account_json.get('username')
            or rem.get('name') or '').strip()
    did = remote.get('DeviceID') or ''
    priv = (device_json.get('privateKeyPEM') or '').strip()
    pub = (device_json.get('publicKeyPEM') or '').strip()
    local_at = str(item.get('accessToken') or '').strip()
    local_exp, remote_exp = jwt_exp(local_at), jwt_exp(at)
    keep_local = bool(local_at) and local_exp >= remote_exp
    note = ('本地 token 不旧于远端（本地 exp %s ≥ 远端 %s），保留本地 token'
            % (fmt_ts(local_exp), fmt_ts(remote_exp))) if keep_local else ''
    at_use, rt_use = (local_at, str(item.get('refreshToken') or '').strip()) if keep_local else (at, rt)

    def put(k, v):
        if v and item.get(k) != v:
            item[k] = v
            changes.append(k)

    def put_rem(k, v):
        if v and rem.get(k) != v:
            rem[k] = v
            changes.append('remark.' + k)

    put('uid', uid)
    put_rem('name', name)
    if not keep_local:
        put('accessToken', at)
        put('refreshToken', rt)
    put('DeviceID', did)
    put('deviceKeyPem', priv)
    put('devicePubPem', pub)
    put('MachineID', (remote.get('MachineID') or '').strip())
    put('DeviceName', (remote.get('host') or '').strip())
    put('machine', machine)
    put_rem('sourceStorage', remote.get('storage'))
    item['remark'] = rem
    put_rem('fetchedAt', fmt_ts(now))
    put_rem('tokenExpiresAt', fmt_ts(jwt_exp(at_use)))
    return changes, uid, at_use, rt_use, did, note


# ══════════════════ 验证 ══════════════════
def credits_check(token, device_id):
    import urllib.request
    body = json.dumps({'require_usage': True, 'full_data': True}).encode('utf-8')
    req = urllib.request.Request(EP_ENTITLE, data=body, method='POST', headers={
        'Authorization': 'Cloud-IDE-JWT ' + token, 'X-User-Region': 'cn',
        'x-device-id': device_id, 'Content-Type': 'application/json',
        'User-Agent': 'TraeRemoteCreds/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            text = resp.read().decode('utf-8', 'replace')
            status = resp.status
    except Exception as e:
        return {'status': -1, 'error': str(e)}
    try:
        b = json.loads(text)
    except Exception:
        return {'status': status, 'error': text[:200]}
    s = b.get('usage_summary') or {}
    total, used = s.get('total_amount'), s.get('consumed_amount')
    return {'status': status, 'code': b.get('code', -1), 'total': total, 'used': used,
            'remain': round(total - used, 2) if (total is not None and used is not None) else None,
            'auth_fail': b.get('code') in AUTH_FAIL_CODES}


def fetch_userinfo(token):
    """调用 Trae 官方 GetUserInfo，拿掩码手机号/注册时间/最近登录方式。"""
    import urllib.request
    if not token:
        return None
    body = json.dumps({'ReqSource': 'IDE', 'IDEVersion': '3.4.2'}).encode('utf-8')
    req = urllib.request.Request(EP_USERINFO, data=body, method='POST', headers={
        'Content-Type': 'application/json', 'x-cloudide-token': token,
        'User-Agent': 'TraeRemoteCreds/1.0'})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode('utf-8', 'replace'))
        return data.get('Result') or None
    except Exception:
        return None


def enrich_userinfo(item):
    """把账号资料写进自由注释区 remark；不覆盖用户自己写的 note。"""
    info = fetch_userinfo(str(item.get('accessToken') or '').strip())
    if not info:
        return False, 'GetUserInfo 无结果（token 过期或无权限）'
    remark = item.get('remark') if isinstance(item.get('remark'), dict) else {}
    fields = {
        'name': info.get('ScreenName') or '',
        'phoneMasked': info.get('NonPlainTextMobile') or '',
        'emailMasked': info.get('NonPlainTextEmail') or '',
        'lastLoginType': info.get('LastLoginType') or '',
        'registerTime': fmt_when(info.get('RegisterTime') or ''),
        'lastLoginTime': fmt_when(info.get('LastLoginTime') or ''),
        'region': info.get('Region') or '',
        'userInfoFetchedAt': fmt_ts(int(time.time())),
    }
    for k, v in fields.items():
        if v:
            remark[k] = v
    item['remark'] = remark
    return True, remark


def enrich_all(items, args):
    log('══ Trae 账号资料补全（GetUserInfo）══')
    ok = fail = 0
    for a in items:
        if not a.get('accessToken'):
            continue
        good, res = enrich_userinfo(a)
        if good:
            ok += 1
            log('  ✅ %s uid=%s 手机掩码=%s 注册=%s'
                % (acct_name(a), a.get('uid') or '-',
                   res.get('phoneMasked') or '-', res.get('registerTime') or '-'))
        else:
            fail += 1
            log('  ❌ %s uid=%s: %s' % (acct_name(a), a.get('uid') or '-', res))
    if not args.dry_run:
        save_items(args.config, items)
        log('已写回 %s' % args.config)
    else:
        log('--dry-run：未写文件')
    log('完成: 成功 %d，失败 %d' % (ok, fail))
    return 0 if fail == 0 else 1


def force_refresh(item):
    """用远端设备私钥做一次 DeviceProof 续期；成功则更新 access/refresh token。"""
    try:
        if HERE not in sys.path:
            sys.path.insert(0, HERE)
        import trae_credit_monitor as mon
    except Exception as e:
        return None, '导入 trae_credit_monitor 失败: %s' % e
    keys = {'DeviceID': str(item.get('DeviceID') or ''),
            'privateKeyPem': item.get('deviceKeyPem') or '',
            'publicKeyPem': item.get('devicePubPem') or '',
            'MachineID': item.get('MachineID') or '',
            'DeviceName': item.get('DeviceName') or ''}
    if not (keys['DeviceID'] and keys['privateKeyPem'] and keys['publicKeyPem']):
        return None, '缺少设备私钥，无法做 DeviceProof 续期'
    new_at, new_rt, msg = mon.refresh(item.get('refreshToken') or '', keys)
    if not new_at:
        return None, msg
    item['accessToken'] = new_at
    if new_rt:
        item['refreshToken'] = new_rt
    rem_of(item)['tokenExpiresAt'] = fmt_ts(jwt_exp(new_at))
    return (new_at, new_rt), 'ok'


# ══════════════════ 主流程 ══════════════════
def run_one(topic, machines, items, args):
    log('─' * 58)
    log('▶ 目标机器: %s' % topic)
    machine_cfg = machines.get(topic) or {}
    storage_path = str(machine_cfg.get('storagePath') or '').strip()
    log('① 远端定位 storage.json%s' % ('（使用配置路径）' if storage_path else '（自动探测 Trae CN / SOLO）'))
    remote = rpc_fetch(machine_cfg, storage_path)
    log('② 远端环境: host=%s os=%s %s storage=%s mtime=%s'
        % (remote.get('host'), remote.get('os'), remote.get('osver'),
           remote.get('storage'), fmt_ts(remote.get('mtime'))))
    log('   设备号 did=%s MachineID=%s' % (remote.get('DeviceID') or '-', (remote.get('MachineID') or '-')[:16] + '…'))
    if not remote.get('cloudide') or not remote.get('device'):
        raise RuntimeError('远端 storage.json 缺少登录凭据（Trae 未登录？）')

    log('③ 本地解密凭据块（AES-128-CBC + SHA-512 校验）')
    acc_text, acc_type = dec_storage(remote['cloudide'])
    dev_text, dev_type = dec_storage(remote['device'])
    account_json, device_json = json.loads(acc_text), json.loads(dev_text)
    log('   cloudide=%s 元数据校验通过；device-key=%s 元数据校验通过' % (acc_type, dev_type))

    at = account_json.get('token') or account_json.get('accessToken') or ''
    rt = account_json.get('refreshToken') or ''
    uid = str(account_json.get('userId') or jwt_uid(at) or '')
    log('④ 解析 token: uid=%s accessToken=%s exp=%s(%s) refreshToken=%s'
        % (uid, fp(at), jwt_exp(at), fmt_ts(jwt_exp(at)), fp(rt)))
    log('   refreshExpiredAt=%s account=%s'
        % (account_json.get('refreshExpiredAt') or '-',
           (account_json.get('account') or {}).get('username') or '-'))
    if not at or not rt:
        raise RuntimeError('解密后 accessToken / refreshToken 为空')

    item = find_account(items, uid, topic)
    if item is None:
        if not args.add:
            raise RuntimeError('配置里没有 uid=%s；如确需接入请加 --add' % (uid or '(空)'))
        log('⑤ 配置中没有该账号，新增一条（--add）')
        item = {}
        items.append(item)
    else:
        log('⑤ 配置中命中账号: %s' % acct_name(item, '(空)'))
    changes, uid, at, rt, did, note = merge_account(
        item, remote, account_json, device_json, machine_cfg, local=False,
        machine=machine_of(remote, machines, topic) or topic)
    log('⑥ 合并字段: %s' % (', '.join(changes) if changes else '无变化（已是最新）'))
    if note:
        log('   ℹ️  %s' % note)
    if args.userinfo:
        good, res = enrich_userinfo(item)
        if good:
            log('   📇 remark 已补全: 手机掩码=%s 注册=%s 最近登录=%s(%s)'
                % (res.get('phoneMasked') or '-', res.get('registerTime') or '-',
                   res.get('lastLoginTime') or '-', res.get('lastLoginType') or '-'))
        else:
            log('   ⚠️  remark 补全失败: %s' % res)

    if args.refresh:
        log('⑦ 用设备私钥强制续期（ExchangeToken + DeviceProof）…')
        got, msg = force_refresh(item)
        if got:
            log('   ✅ 续期成功 accessToken=%s exp=%s(%s)'
                % (fp(item['accessToken']), jwt_exp(item['accessToken']), fmt_ts(jwt_exp(item['accessToken']))))
        else:
            log('   ❌ 续期失败: %s' % msg)
            if '10101' in msg or '20403' in msg or '20405' in msg:
                raise RuntimeError(msg)

    if not args.dry_run:
        save_items(args.config, items)
        log('⑧ 已写回 %s' % args.config)
    else:
        log('⑧ --dry-run：未写文件')

    if args.verify or args.refresh:
        c = credits_check(item.get('accessToken') or '', item.get('DeviceID') or did)
        log('⑨ 积分接口验证: http=%s code=%s 已用=%s 剩余=%s'
            % (c.get('status'), c.get('code'), c.get('used'), c.get('remain')))
        if c.get('auth_fail') or c.get('status', 0) >= 400:
            raise RuntimeError('token 验证失败: %s' % c)
    return item


def run_local(items, machines, args):
    """本机 Trae 已登录时，直接读 storage.json（零网络、零 MQTT）。

    本机归属哪台机器：按 MachineID 优先、DeviceName 其次去 machines 里找机器键。
    """
    log('─' * 58)
    log('▶ 本机 storage.json（不联网）')
    blob = local_blob(str(args.storage_path or ''))
    log('① 路径: %s（mtime=%s）' % (blob.get('storage'), fmt_ts(blob.get('mtime'))))
    log('② 本机环境: host=%s os=%s %s did=%s'
        % (blob.get('host'), blob.get('os'), blob.get('osver'), blob.get('DeviceID') or '-'))
    key = machine_of(blob, machines)
    if not key:
        raise RuntimeError('!trae.json 的 machines 里没有本机（MachineID=%s DeviceName=%s 都不匹配）；'
                           '请加一条 machines 项，键是机器名，MQTT topic 写在 mqtt 通道里'
                           % ((blob.get('MachineID') or '-')[:16] + '…', blob.get('host') or '-'))
    log('   本机归属 machines 键: %s' % key)
    if not blob.get('cloudide') or not blob.get('device'):
        raise RuntimeError('本机 storage.json 缺少登录凭据（Trae 未登录？）')
    log('③ 本地解密凭据块（AES-128-CBC + SHA-512 校验）')
    acc_text, acc_type = dec_storage(blob['cloudide'])
    dev_text, dev_type = dec_storage(blob['device'])
    account_json, device_json = json.loads(acc_text), json.loads(dev_text)
    log('   cloudide=%s 元数据校验通过；device-key=%s 元数据校验通过' % (acc_type, dev_type))
    at = account_json.get('token') or account_json.get('accessToken') or ''
    rt = account_json.get('refreshToken') or ''
    uid = str(account_json.get('userId') or jwt_uid(at) or '')
    log('④ 解析 token: uid=%s accessToken=%s exp=%s(%s) refreshToken=%s'
        % (uid, fp(at), jwt_exp(at), fmt_ts(jwt_exp(at)), fp(rt)))
    item = find_account(items, uid, key)
    if item is None:
        if not args.add:
            raise RuntimeError('配置里没有 uid=%s（machines 键 %s 下也没有占位账号）；如确需接入请加 --add'
                               % (uid or '(空)', key))
        log('⑤ 配置中没有该账号，新增一条（--add）')
        item = {}
        items.append(item)
    else:
        log('⑤ 配置中命中账号: %s' % acct_name(item, '(空)'))
    changes, uid, at, rt, did, note = merge_account(
        item, blob, account_json, device_json, None, local=True, machine=key)
    log('⑥ 合并字段: %s' % (', '.join(changes) if changes else '无变化（已是最新）'))
    if note:
        log('   ℹ️  %s' % note)
    if args.userinfo:
        good, res = enrich_userinfo(item)
        if good:
            log('   📇 remark 已补全: 手机掩码=%s 注册=%s 最近登录=%s(%s)'
                % (res.get('phoneMasked') or '-', res.get('registerTime') or '-',
                   res.get('lastLoginTime') or '-', res.get('lastLoginType') or '-'))
        else:
            log('   ⚠️  remark 补全失败: %s' % res)
    if args.refresh:
        log('⑦ 用本机设备私钥强制续期（ExchangeToken + DeviceProof）…')
        got, msg = force_refresh(item)
        if not got:
            log('   ❌ 续期失败: %s' % msg)
            raise RuntimeError(msg)
        log('   ✅ 续期成功 accessToken=%s exp=%s(%s)'
            % (fp(item['accessToken']), jwt_exp(item['accessToken']), fmt_ts(jwt_exp(item['accessToken']))))
    if not args.dry_run:
        save_items(args.config, items)
        log('⑧ 已写回 %s' % args.config)
    else:
        log('⑧ --dry-run：未写文件')
    if args.verify or args.refresh:
        c = credits_check(item.get('accessToken') or '', item.get('DeviceID') or did)
        log('⑨ 积分接口验证: http=%s code=%s 已用=%s 剩余=%s'
            % (c.get('status'), c.get('code'), c.get('used'), c.get('remain')))
        if c.get('auth_fail') or c.get('status', 0) >= 400:
            raise RuntimeError('token 验证失败: %s' % c)
    return item


def main():
    global _LOG_PATH
    ap = argparse.ArgumentParser(description='通过 MQTT RPC 抓取远端 Trae 登录凭据并合并到 !trae.json')
    ap.add_argument('--config', default=CONFIG_FILE, help='配置文件（默认同目录 !trae.json）')
    ap.add_argument('--host', action='append', default=[],
                    help='只处理指定机器：机器名 / 通道 request_topic / local'
                         '（可重复或逗号分隔；可加 mqtt: 前缀）')
    ap.add_argument('--dry-run', action='store_true', help='只解析，不写回配置')
    ap.add_argument('--verify', action='store_true', help='写回后查一次积分接口验证 token')
    ap.add_argument('--refresh', action='store_true', help='抓完后用设备证明强制续期一次')
    ap.add_argument('--local', action='store_true', help='只读本机 storage.json（不联网、不走 MQTT）')
    ap.add_argument('--add', action='store_true', help='遇到 !trae.json 里没有的账号时允许新增（默认只更新已有账号）')
    ap.add_argument('--userinfo', action='store_true', help='调用 GetUserInfo 补全 remark（单独使用=只补全所有账号）')
    ap.add_argument('--storage-path', default='', help='指定 storage.json 路径（--local 时使用）')
    ap.add_argument('--list', action='store_true', help='列出配置里的主机与账号对应关系')
    ap.add_argument('--no-log', action='store_true', help='不写 .trae_remote_fetch.log')
    args = ap.parse_args()
    if not args.no_log:
        _LOG_PATH = LOG_FILE

    try:
        cfg = load_config(args.config)
    except Exception as e:
        print('❌ 读取配置失败: %s' % e)
        return 2
    machines, items = cfg['machines'], cfg['accounts']
    topics = mqtt_topics(machines)
    if args.list:
        print('配置文件: %s（version=%s）' % (args.config, cfg.get('version')))
        print('machines（键=机器名，mqtt=通道列表）:')
        for k, m in machines.items():
            if not isinstance(m, dict):
                continue
            chs = mqtt_channels(m)
            if not chs:
                print('  - %s: DeviceName=%s MachineID=%s mqtt=off'
                      % (k, m.get('DeviceName') or '-', machine_mid(m) or '-'))
                continue
            desc = []
            for i, ch in enumerate(chs, 1):
                desc.append('#%d topic=%s key=%s mb=%s timeout=%s'
                            % (i,
                               ch.get('request_topic') or ch.get('topic') or ch.get('t')
                               or ch.get('q') or k,
                               mask_key(ch.get('k') or ch.get('private_key')
                                        or ch.get('privateKey') or ch.get('key') or ''),
                               ch.get('mb') or ch.get('min_broker_count') or ch.get('min') or 6,
                               ch.get('timeout') or ch.get('to') or ch.get('time') or 20))
            print('  - %s: DeviceName=%s MachineID=%s mqtt=on(%d 通道) %s'
                  % (k, m.get('DeviceName') or '-', machine_mid(m) or '-',
                     len(chs), '；'.join(desc)))
        if not machines:
            print('  (无)')
        print('accounts:')
        for a in items:
            rem = a.get('remark') if isinstance(a.get('remark'), dict) else {}
            print('  - uid=%s name=%s machine=%s DeviceName=%s did=%s fetched=%s exp=%s'
                  % (a.get('uid') or '-', acct_name(a), a.get('machine') or '-',
                     a.get('DeviceName') or '-', a.get('DeviceID') or '-',
                     rem_time(a, 'fetchedAt'), rem_time(a, 'tokenExpiresAt')))
        if not items:
            print('  (无)')
        return 0
    want = []
    for h in args.host:
        for x in str(h).replace('，', ',').split(','):
            x = x.strip()
            if not x:
                continue
            want.append('local' if x == 'local' else (x[5:] if x.startswith('mqtt:') else x))
    if args.local or 'local' in want:
        log('══ Trae 本机凭据读取 ══')
        log('配置: %s（%d 个账号 / %d 个 machine）' % (args.config, len(items), len(machines)))
        try:
            run_local(items, machines, args)
        except Exception as e:
            log('❌ 本机读取失败: %s' % e)
            return 1
        want = [x for x in want if x != 'local']
        if args.local or not want:
            log('完成: 成功 1，失败 0')
            return 0
    if args.userinfo and not args.host:
        return enrich_all(items, args)
    if not topics:
        print('❌ !trae.json 的 machines 里没有配 mqtt 通道的机器。')
        print('   请在 machines.<机器名>.mqtt 里写通道列表，例如：')
        print('   "mqtt": [{"request_topic": "<真实 topic>", "k": "<私钥>", "mb": 6, "timeout": 20}]')
        print('   键名用 client_mqtt 别名（request_topic / reply_topic / k / mb / timeout），')
        print('   repoPath 放在 machine 层级；不要写 privateKey / minBrokerCount 这类旧名字。')
        return 2

    if want:
        resolved = [find_machine(machines, w) for w in want]
        missing = [w for w, k in zip(want, resolved) if not k]
        if missing:
            print('⚠️ 未匹配到: %s' % ','.join(missing))
        if not any(resolved):
            print('❌ 未匹配到机器: %s（可用: %s）' % (','.join(want), ','.join(topics)))
            return 2
        targets = [t for t in topics if t in resolved]
    else:
        targets = list(topics)

    log('══ Trae 远端凭据抓取 ══')
    log('配置: %s（%d 个账号，%d 个可远程的 machine）' % (args.config, len(items), len(targets)))
    ok, fail = 0, 0
    for topic in targets:
        try:
            run_one(topic, machines, items, args)
            ok += 1
        except Exception as e:
            fail += 1
            log('❌ [%s] 抓取失败: %s' % (topic, e))
    log('完成: 成功 %d，失败 %d' % (ok, fail))
    if not args.no_log:
        log('日志: %s' % LOG_FILE, quiet=True)
    return 0 if fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
