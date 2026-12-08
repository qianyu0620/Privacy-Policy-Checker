"""Regression checks for pasted evidence and equivalent text criteria."""
import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from privacy_compliance.engine import load_rules, eval_rule
from privacy_compliance.model import CONFORM, NONCONFORM
from privacy_compliance.policy import Policy


class TextRules(unittest.TestCase):
    def test_pasted_verbatim_evidence(self):
        text = '目录\n' * 500 + '本页使用Ｃｏｏ\u200bＫｉｅ，实行权\n限管理。'
        p = Policy(full_text=text)
        for keyword, original in [('cookie', 'Ｃｏｏ\u200bＫｉｅ'), ('权限管理', '权\n限管理')]:
            self.assertEqual(p.count(keyword), 1)
            self.assertIn(original, p.find([keyword])[0])

    def test_equivalents(self):
        cases = {
            '未声明个人信息安全保护措施和能力': ('本平台采用分级授权保护您的资料。', '我们不会采用加密措施。'),
            '未声明个人信息存储和超期处理方式': ('我们在所需期限内保留资料，到期后将销毁。', '我们在所需期限内保留资料，到期后不会删除。'),
            '收集使用个人信息的规则发生变化时未及时提醒': ('本政策发生调整时，我们会通过站内信通知您。', '本政策发生调整时，我们不会通知您。'),
        }
        for platform in ['weixin','gzghao','zhifubao','miniapp','harmony','app']:
            rules = {r.title:r for r in load_rules(platform)}
            for title, (yes, no) in cases.items():
                with self.subTest(platform=platform, title=title):
                    rule = rules[title]
                    success = eval_rule(rule, Policy(full_text=yes), 'lenient')
                    self.assertEqual(success.conclusion, CONFORM)
                    self.assertTrue(success.evidence)
                    for neg in (no, '联系客服。'):
                        self.assertEqual(eval_rule(rule, Policy(full_text=neg), 'lenient').conclusion, NONCONFORM)


if __name__ == '__main__':
    unittest.main()
