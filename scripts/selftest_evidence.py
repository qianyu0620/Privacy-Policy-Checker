import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from privacy_compliance.policy import Policy, Section
p=Policy(full_text='一、收集使用\n我们会收集您的姓名、手机号。\n用于身份核验和服务提供。\n二、联系我们\n客服电话：123。', paragraphs=['一、收集使用','我们会收集您的姓名、手机号。','用于身份核验和服务提供。','二、联系我们','客服电话：123。'])
p.headings=["一、收集使用","二、联系我们"]
p.sections=[Section('一、收集使用','我们会收集您的姓名、手机号。\n用于身份核验和服务提供。'),Section('二、联系我们','客服电话：123。')]
# A full section is preferred when it fits the soft budget.
assert '用于身份核验和服务提供。' in p.evidence(['手机号'], max_chars=200)[0]
e=p.evidence(['手机号'], max_chars=10)
assert e and e[0].startswith('我们会收集') and '手机号。' in e[0] and '…' not in e[0], e
print('evidence selftest ok')
