"""Final review of the edited rows, independent of the current UI filter."""
import os
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from privacy_compliance.engine import load_rules
from privacy_compliance.final_review import review

class FinalReview(unittest.TestCase):
    def test_review(self):
        catalog = {r.no:r for r in load_rules('weixin')}
        rows = [dict(no='5.1.1.2', conclusion='不符合', process='菜单入口返回空白页。点击重试仍为空白页。', advice=' 暂无。 '), dict(no='5.1.2.2', conclusion='不符合', advice='请补充生效日期。'),dict(no='5.1.2.3', conclusion='符合', advice='无')]
        patches,count = review(rows, catalog)
        self.assertEqual(count, 2)
        self.assertEqual(list(patches), ['5.1.1.2'])
        advice = patches['5.1.1.2']
        self.assertIn('菜单入口返回空白页', advice)
        self.assertIn('可正常访问', advice)
        self.assertEqual(advice.count('。'), 2)
        rows[0]['advice'] = advice
        self.assertEqual(review(rows,catalog), ({},2))

if __name__ == '__main__':
    unittest.main()
