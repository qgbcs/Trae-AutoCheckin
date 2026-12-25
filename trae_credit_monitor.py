# -*- coding: utf-8 -*-
"""
Trae CreditMonitor · Trae 积分余额监控
────────────────────────────────────────────────────────────
只读脚本：查询每个账号的积分「已用 / 剩余 / 最近过期」，推送到企业微信机器人。
账号来源优先读脚本同目录 !trae.json，存在即忽略环境变量账号配置。

[ENV] 环境变量
QYWX_TOKEN               企业微信机器人 key（可选，也兼容 WECHAT_WEBHOOK）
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

import os
import sys
import time

import trae_api as api
from trae_accounts import bj, get_token, load_accounts, load_cache, save_cache, persist_token
from trae_api import _fmt_amount
from trae_view import account_line, name_phone, name_width, pad

AUTH_FAIL_CODES = api.AUTH_FAIL_CODES


# ══════════════════ 推送 ══════════════════
def notify(url, text):
    if not url:
        return None
    return api.send_webhook(url, text)


def main():
    # 只读监控：skip 标记只用于跳过签到，监控仍然展示全部账号
    accts = load_accounts(respect_skip=False)
    if not accts:
        print('[X] 未找到账号配置（!trae.json / TRAE_ACCOUNTS / TRAE_REFRESH_TOKEN）')
        sys.exit(1)
    webhook = os.environ.get('QYWX_TOKEN') or os.environ.get('WECHAT_WEBHOOK') or ''
    if webhook and 'key=' in webhook:
        webhook = webhook.split('key=')[-1].strip()
    if webhook:
        webhook = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=' + webhook
    cache = load_cache()
    ok, fail = [], []
    out = ['[*] Trae 积分监控', '[T] ' + bj()]
    name_w = name_width(accts)
    for i, acc in enumerate(accts):
        name = acc.get('_name') or acc.get('uid') or '账号%d' % (i + 1)
        token, did, new_rt, err = get_token(acc, cache)
        if not token:
            print('[X] [%s] 凭证续期失败: %s' % (name, err))
            fail.append(name + ' 凭证续期失败')
            out.append('[X] %s：凭证续期失败' % name)
            continue
        uid = str(acc.get('uid') or '').strip()
        if uid:
            # 实际使用的 token 若比 !trae.json 里的新（来自缓存），顺手把文件同步成同一条链
            persist_token(uid, token, new_rt or '')
        detail = {}
        cs = api.credits_summary(token, did, detail=detail, full=True)
        if cs and cs.get('code') in AUTH_FAIL_CODES:
            print('[KEY] [刷新] %s 查询返回 code=%s，尝试续期 ...' % (name, cs.get('code')))
            token, did, new_rt, err = get_token(acc, cache, force_refresh=True)
            detail = {}
            cs = api.credits_summary(token, did, detail=detail, full=True) if token else None
            if not token:
                reason = 'token 已失效，续期失败：%s' % err
            else:
                reason = '续期后仍查询失败'
        else:
            reason = '查询失败'
        if not cs or cs.get('total') is None:
            if cs is not None:
                if cs.get('code') in AUTH_FAIL_CODES:
                    reason = '鉴权失败 code=%s：%s' % (cs.get('code'),
                                                  cs.get('message') or 'token 被服务端拒绝，需重新登录')
                else:
                    reason = '接口返回异常 code=%s：%s' % (cs.get('code'),
                                                     cs.get('message') or '无 usage_summary')
            elif detail.get('status') is not None and detail.get('status') < 0:
                reason = '网络错误：%s' % str(detail.get('text') or '')[:160]
            elif detail.get('parse'):
                reason = '响应解析失败：%s，原文 %s' % (detail.get('parse'), str(detail.get('text') or '')[:160])
            print('[X] [%s] 查询失败: %s' % (name, reason))
            fail.append('%s 查询失败' % name)
            out.append('[X] %s：查询失败（%s）' % (name, reason))
            continue
        dname, phone = name_phone(acc)
        # 已用金额固定 9 列右对齐，否则「已用 1775.54」长短不一，后面的「最近过期」列会错位
        note = '已用 ' + pad(_fmt_amount(cs.get('used')), 9, right=True)
        line = account_line('[$]', dname, phone, name_w, note,
                            cs.get('expire'), cs.get('remain'), acc.get('machine'))
        print(line)
        out.append(line)
        ok.append(name)
        if i < len(accts) - 1:
            time.sleep(3)
    save_cache(cache)
    if webhook and (ok or fail):
        st = notify(webhook, '\n'.join(out))
        print('[SEND] 推送状态:', st)
    hard = [n for n in fail if '凭证续期失败' in n]
    if hard:
        sys.exit(1)
    print('[DONE] 全部完成')


if __name__ == '__main__':
    main()
