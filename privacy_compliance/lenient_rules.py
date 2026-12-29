"""Common text criteria keyed by title (item numbers differ across catalogs).

Keep the old pass path for detailed disclosures; also accept equivalent descriptions.
These alternatives do not change manual checks or simulate functional testing.
"""


def _rx(pattern, missing):
    # Limit affirmative evidence to one clause; e.g. “不会采用加密” is not a safeguard.
    boundary = (
        r'(?:(?!不(?:会|予|再|另|作|做|能|可|得|提供|发布|加密|脱敏|采取|采用|使用|进行|告知|通知|提醒|删除|销毁)'
        r'|未(?:能|采取|采用|使用|实施|进行|通知)|无法|恕不|无需|拒绝)[^。；;！？\n])'
    )
    for wildcard in ('.{0,', r'[^。；\n]{0,'):
        pattern = pattern.replace(wildcard, boundary + '{0,')
    return {'type': 'regex', 'regex': pattern, 'hint': missing}


# Require an actual statement of practice, not just a heading or topic word.
EXTRA = {
    '未声明个人信息存储和超期处理方式': [
        _rx(r'(?:保存|保留|存储).{0,18}(?:必要期[限间]|所需期[限间]|法定期[限间]|[一二三四五六七八九十\d]+[年月天日])|(?:必要|所需|最短|法定)期限.{0,10}(?:保存|保留|存储)', '未识别到保存期限或确定期限的依据'),
        _rx(r'(?:届满|到期|期满|超期|超过.{0,8}期限|不再必要|目的.{0,4}实现)[^。；\n]{0,46}(?<!不)(?<!不予)(?<!不会)(?:删除|匿名化|销毁|清除)', '未识别到超过期限后的处置措施'),
    ],
    '未声明个人信息安全保护措施和能力': [
        _rx(r'(?:我们|本公司|本平台|本行|本机构|系统|平台|个人信息|您的信息|您的数据)[^。；\n]{0,32}(?:采取|采用|通过|使用|实行|实施|进行)[^。；\n]{0,18}(?<!不)(?:加密|访问控制|权限分级|权限控制|分级授权|去标识化|脱敏)', '未识别到保护个人信息的具体措施'),
    ],
    '收集使用个人信息的规则发生变化时未及时提醒': [
        _rx(r'(?:政策|规则|声明)[^。；\n]{0,20}(?:变更|更新|修改|修订|调整)[^。；\n]{0,64}(?<!不)(?:通知您|告知您|提醒您|发布公告|站内信|弹窗提示)', '未识别到政策变化时提示用户的方式'),
    ],
}


def alternatives(title):
    return EXTRA.get(title, ())
