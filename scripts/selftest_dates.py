"""Offline synthetic regression tests for the policy date item across all platforms."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from privacy_compliance import ai, engine
from privacy_compliance.dates import is_date_rule
from privacy_compliance.model import CONFORM, NONCONFORM, PENDING
from privacy_compliance.policy import Policy

PLATFORMS = ('weixin', 'gzghao', 'zhifubao', 'miniapp', 'harmony', 'app')
CASES = (
    ('更新日期：2024年2月29日；生效日期：2024年3月1日', CONFORM, CONFORM),
    ('本版本发布/更新日期：２０２４－０２－２９\n生 效 时 间：\n2024.03.01', CONFORM, CONFORM),
    ('本政策于2024/02/29修订，本隐私政策自2024年3月1日起生效。', CONFORM, CONFORM),
    ('更新时间：2024年2月29日', NONCONFORM, CONFORM),
    ('生效日期：2024-03-01', NONCONFORM, CONFORM),
    ('2024-03-01', PENDING, PENDING),
    ('隐私政策\n2024年3月1日', PENDING, PENDING),
    ('2024年2月29日修订；2024年3月1日起实施', CONFORM, CONFORM),
    ('更新时间：2024年02月；生效日期：待定', PENDING, PENDING),
    ('更新日期：2023年2月29日；生效日期：2023-03-01', PENDING, PENDING),
    ('生效日期：2024-03-01；生效日期：2024-04-01', PENDING, PENDING),
    ('订单更新时间：2024-02-29。合同生效日期：2024年3月1日。', NONCONFORM, NONCONFORM),
    ('新闻发布时间：2024年2月29日。文章更新时间：2024-02-29。', NONCONFORM, NONCONFORM),
    ('发布时间：2024-02-29', PENDING, PENDING),
    ('本政策发布时间：2024-02-29；生效时间：2024/03/01', CONFORM, CONFORM),
    ('政策变更后另行通知。', NONCONFORM, NONCONFORM),
)


class Dates(unittest.TestCase):
    def test_matrix(self):
        for platform in PLATFORMS:
            rule, = (r for r in engine.load_rules(platform) if is_date_rule(r))
            for text, strict, loose in CASES:
                for standard, expected in [('strict', strict), ('lenient', loose)]:
                    with self.subTest(platform=platform, text=text, standard=standard):
                        row = engine.eval_rule(rule, Policy(full_text=text), standard)
                        self.assertEqual(expected, row.conclusion, row.process)
                        self.assertTrue(all(e in text for e in row.evidence))
                        if strict != loose:
                            self.assertIn('已载明', row.process)
                            self.assertIn('未检出明确的', row.process)
                            self.assertEqual(1, len(row.evidence))
                        if expected == NONCONFORM:
                            self.assertNotEqual('无', row.advice)

    def test_cached_ai_cannot_replace_date_evidence(self):
        rule, = (r for r in engine.load_rules('app') if is_date_rule(r))
        policy = Policy(full_text='更新时间：2024年2月29日')
        base = engine.eval_rule(rule, policy, 'strict')
        with patch.object(ai, '_cache_key', side_effect=AssertionError('date item consulted AI cache')), \
             patch.object(ai, '_judge_batch') as judge:
            rows = ai.adjudicate(policy, [rule], api_key='synthetic', base_findings=[base])
            self.assertEqual([base], rows)
            judge.assert_not_called()


if __name__ == '__main__':
    unittest.main()
