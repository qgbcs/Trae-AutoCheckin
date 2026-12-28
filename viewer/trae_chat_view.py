"""Trae 对话文本索引的网页查看器（走 server_http 的「URL 即代码」风格）。

本模块放在 Trae-AutoCheckin/viewer/ 下，由 1122 端口的 HTTP RPC 进程直接引用
（该进程与 x230 的 MQTT RPC 是同一个进程，所以本机路径与导出文件天然可见）。

页面地址（把 %20 视作空格，路径就是 Python 代码）::

    http://<host>:1122/import%20trae_chat_view;trae_chat_view.html(p)

上面这条能用的前提是本目录在 sys.path 上。装一次即可（永久生效，重启进程后依然有效）：
把本目录写进运行时 site-packages 的 ``.pth``，例如
``C:\\QGB\\miniforge3\\Lib\\site-packages\\trae_chat_view.pth``，内容一行::

    C:\\test\\github\\Trae-AutoCheckin\\viewer

没装 .pth 时退化成「自带路径」的长 URL（每次访问都会往 sys.path 插一条，重复条目）::

    http://<host>:1122/from sys import path;path.insert(0,r'<本文件所在目录>');import trae_chat_view;trae_chat_view.html(p)

改完本文件或 index.html 想立即生效（不重启服务）::

    http://<host>:1122/import%20trae_chat_view,importlib;trae_chat_view=importlib.reload(trae_chat_view);trae_chat_view.html(p)

RPC 入口（只有 html / asset / img / paste 需要 server_http 注入的请求级响应对象 p）：
    html(p)                 返回查看器页面（页面自己去 asset 取数据）
    html(p,s='会话id',r=3,q='MQTT',y=800)
                            同上，直接定位到该会话第 3 条 / 搜索结果 / 滚动位置
    asset(p)                返回 manifest.js（会话清单 + 分片数）
    asset(p, 3)             返回第 3 个数据分片 chunk_003.js
    img(p, 'abc123.png')    返回聊天记录里抽出来的图片（viewer/img/ 下）
    paste(p, 'xxx_image.png') 返回聊天里引用的本地粘贴图（workspaceStorage/*/paste-files）

数据来源：trae_chat_db_export.py --text 生成的
``C:\\test\\github\\.trae\\<手机号>\\ai_chat_db\\viewer``，自动取 mtime 最新的那份；
需要指定时设环境变量 ``TRAE_CHAT_VIEW_DIR``。
"""

import glob
import json
import os
import re

TRAE_ROOT = r'C:\test\github\.trae'
SELF_DIR = os.path.dirname(os.path.abspath(__file__))
# 页面里拼 API 地址用的代码前缀：本目录已由 .pth 挂在 sys.path 上，直接 import 即可，
# 不再每次请求都 path.insert（那样会让 sys.path 堆满重复条目）。
MOD_CODE = 'import trae_chat_view;trae_chat_view'


def viewer_dir():
    """定位文本索引目录：环境变量优先，否则取 .trae 下 manifest.js 最新的那份。"""
    override = os.environ.get('TRAE_CHAT_VIEW_DIR')
    if override and os.path.isdir(override):
        return override
    best = ''
    pattern = os.path.join(TRAE_ROOT, '*', 'ai_chat_db', 'viewer', 'manifest.js')
    for manifest in glob.glob(pattern):
        if not best or os.path.getmtime(manifest) > os.path.getmtime(best):
            best = manifest
    return os.path.dirname(best) if best else ''


def _text(p, status, body, content_type='text/plain; charset=utf-8'):
    """统一兜底输出：任何异常都只降级成可读文本，不给 server_http 抛 500。"""
    p.set_status(status)
    p.set_header('Content-Type', content_type)
    p.set_header('Cache-Control', 'no-store')
    p.set_data(body)


def _info_json(base):
    """读取导出时写下的 meta.json（账号/机器/库/索引统计），页面直接内联展示。"""
    path = os.path.join(base, 'meta.json') if base else ''
    if not path or not os.path.isfile(path):
        return '{}'
    try:
        with open(path, encoding='utf-8') as fh:
            return fh.read().strip() or '{}'
    except OSError:
        return '{}'


def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def html(p, s=None, r=None, q=None, y=None):
    """查看器页面：模板来自本目录 index.html，注入取数前缀、详情 INFO 与初始定位 STATE。

    s = 会话 id，r = 该会话内第几条（0 起），q = 搜索关键词，y = 正文滚动位置(px)。
    页面里点击/滚动/搜索会用 history.replaceState 把这些参数写回 URL，刷新即可复原。
    """
    try:
        with open(os.path.join(SELF_DIR, 'index.html'), encoding='utf-8') as fh:
            page = fh.read()
    except OSError as error:
        _text(p, 500, '读不到 index.html：%s' % error)
        return
    state = {'s': s if isinstance(s, str) else '', 'r': _int(r),
             'q': q if isinstance(q, str) else '', 'y': max(0, _int(y))}
    page = page.replace('__STATE__', json.dumps(state, ensure_ascii=False))
    page = page.replace('__INFO__', _info_json(viewer_dir()))
    _text(p, 200, page.replace('__MOD__', json.dumps(MOD_CODE)),
          'text/html; charset=utf-8')


def asset(p, i=-1):
    """数据文件：i < 0 返回 manifest.js，否则返回第 i 个 chunk_XXX.js。"""
    base = viewer_dir()
    if not base:
        _text(p, 404, '未找到文本索引，请先运行：'
                      'python trae_chat_db_export.py --text')
        return
    try:
        index = int(i)
    except (TypeError, ValueError):
        index = -1
    name = 'manifest.js' if index < 0 else 'chunk_%03d.js' % index
    path = os.path.join(base, name)
    if not os.path.isfile(path):
        _text(p, 404, '缺少数据文件：%s' % path)
        return
    try:
        with open(path, encoding='utf-8') as fh:
            body = fh.read()
    except OSError as error:
        _text(p, 500, '读取失败：%s' % error)
        return
    _text(p, 200, body, 'application/javascript; charset=utf-8')


IMG_TYPES = {'png': 'image/png', 'jpg': 'image/jpeg', 'jpeg': 'image/jpeg',
             'gif': 'image/gif', 'webp': 'image/webp'}
IMG_NAME_RE = re.compile(r'^[0-9a-f]{8,40}\.(?:png|jpg|jpeg|gif|webp)$')
PASTE_NAME_RE = re.compile(r'^[0-9A-Za-z._\-]{4,140}\.(?:png|jpg|jpeg|gif|webp)$')
_paste_cache = {}


def _send_file(p, path, cache='no-store'):
    """把本地图片按二进制回传（server_http 的 set_data 支持 bytes）。"""
    ext = path.rsplit('.', 1)[-1].lower()
    try:
        with open(path, 'rb') as fh:
            raw = fh.read()
    except OSError as error:
        _text(p, 500, '读取失败：%s' % error)
        return
    p.set_status(200)
    p.set_header('Content-Type', IMG_TYPES.get(ext, 'application/octet-stream'))
    p.set_header('Cache-Control', cache)
    p.set_data(raw)


def img(p, name=''):
    """聊天记录里的图片：导出时从正文 data:image 解出并落盘在 viewer/img/，这里原样回传。"""
    base = viewer_dir()
    name = os.path.basename(str(name or '').strip())
    if not base or not IMG_NAME_RE.match(name):
        _text(p, 404, '图片名不合法：%r' % name)
        return
    path = os.path.join(base, 'img', name)
    if not os.path.isfile(path):
        _text(p, 404, '缺少图片：%s' % path)
        return
    _send_file(p, path, 'max-age=86400')      # 名字是内容哈希，可长期缓存


def _find_paste(name):
    """在 Trae 的 workspaceStorage/*/paste-files 下找粘贴图片（不去解密，直接读明文文件）。"""
    if name in _paste_cache:
        return _paste_cache[name]
    found = ''
    appdata = os.environ.get('APPDATA') or ''
    roots = [os.path.join(appdata, 'Trae CN', 'User', 'workspaceStorage')] if appdata else []
    roots.append(os.path.join(TRAE_ROOT, '..', 'Trae CN', 'User', 'workspaceStorage'))
    for root in roots:
        for hit in glob.glob(os.path.join(root, '*', 'paste-files', name)):
            found = hit
            break
        if found:
            break
    _paste_cache[name] = found                # 找不到也缓存，避免每次请求都扫盘
    return found


def paste(p, name=''):
    """聊天记录里引用的本地粘贴图片（paste-files/<uuid>_image.png），实时读盘回传。"""
    name = os.path.basename(str(name or '').strip())
    if not PASTE_NAME_RE.match(name):
        _text(p, 404, '图片名不合法：%r' % name)
        return
    path = _find_paste(name)
    if not path:
        _text(p, 404, '本地找不到这张图片：%s' % name)
        return
    _send_file(p, path, 'max-age=600')
