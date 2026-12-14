"""Render an offline report from this run only. No remote page or API."""
from datetime import datetime
from html import escape
from pathlib import Path
import sys
import time
import unittest
import webbrowser

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(ROOT/"tests"), str(ROOT)]
from test_transparent import TransparentTests


class Results(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.rows = []

    def startTest(self, test):
        self.started = time.monotonic()
        super().startTest(test)

    def stopTest(self, test):
        label = test.shortDescription() or test.id()
        category, _, detail = label.partition(" · ")
        state = "通过"
        if any(t is test for t, _ in self.errors + self.failures):
            state = "失败"
        elif any(t is test for t, _ in self.skipped):
            state = "跳过"
        ms = round(1000*(time.monotonic()-self.started))
        self.rows.append((category, detail, state, ms))
        super().stopTest(test)


def render(result, target):
    rows = []
    for i, (group, detail, state, ms) in enumerate(result.rows, 1):
        badge = "ok" if state == "通过" else "warn"
        rows.append(f'<tr data-state="{state}"><td>{i:02}</td><td>{escape(group)}</td>'
                    f'<td>{escape(detail)}</td><td>{ms} ms</td>'
                    f'<td><span class="{badge}">{state}</span></td></tr>')
    count = len(rows)
    passed = sum(item[2] == "通过" for item in result.rows)
    expected = unittest.defaultTestLoader.loadTestsFromTestCase(TransparentTests).countTestCases()
    complete = result.wasSuccessful() and passed == expected and count == expected and count > 0
    html = (HERE/"report.html").read_text("utf-8")
    for key, value in {"TIME":datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z"),
                       "COUNT":expected, "PASS":passed, "ROWS":"".join(rows),
                       "CLASS":"ok" if complete else "warn",
                       "STATUS":"回环实验通过" if complete else "需要复查"}.items():
        html = html.replace("{{"+key+"}}", str(value))
    temp = target.with_suffix(".tmp")
    temp.write_text(html, "utf-8")
    temp.replace(target)
    return complete


if __name__ == "__main__":
    target = Path(sys.argv[1]).resolve()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TransparentTests)
    result = unittest.TextTestRunner(resultclass=Results, verbosity=2).run(suite)
    passed = render(result, target)
    if "--view" in sys.argv:
        webbrowser.open(target.as_uri())
    raise SystemExit(0 if passed else 1)
