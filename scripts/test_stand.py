# SPDX-License-Identifier: Apache-2.0
"""Unit tests of the stand runner's judge and of ui.py's resource lookup (TASK-821)."""
import contextlib
import io
import json
import os
import pathlib
import re
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "stand"))
import ui  # noqa: E402
import verdict  # noqa: E402

# A trimmed `uiautomator dump` of Settings -> Network (emulator, 2026-12-20).
NETWORK = """<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation="0">
<node text="" checkable="false" checked="false" clickable="false" bounds="[0,0][1080,2400]">
 <node text="Network" checkable="false" checked="false" clickable="false" bounds="[179,186][345,238]" />
 <node text="" checkable="true" checked="true" clickable="true" bounds="[32,428][1048,600]">
  <node text="Wi-Fi" checkable="false" checked="false" clickable="false" bounds="[179,468][247,515]" />
  <node text="" content-desc="More about: Wi-Fi" checkable="false" checked="false" clickable="true" bounds="[247,429][373,528]" />
  <node text="People on the same Wi-Fi network" checkable="false" checked="false" clickable="false" bounds="[179,528][689,568]" />
 </node>
 <node text="Build" checkable="false" checked="false" clickable="false" bounds="[74,700][300,740]" />
 <node text="fa1b2c3d4" checkable="false" checked="false" clickable="false" bounds="[700,700][1006,740]" />
 <node text="" checkable="false" checked="false" clickable="true" bounds="[32,2086][370,2221]">
  <node text="Chats" checkable="false" checked="false" clickable="false" bounds="[165,2182][237,2216]" />
 </node>
</node></hierarchy>"""


class Report(unittest.TestCase):
    """`verdict.py report`: one report of a run of many scenes."""

    def run_of(self, steps):
        """steps: name -> (exit code, rows of its verdict or None)"""
        run = tempfile.TemporaryDirectory()
        self.addCleanup(run.cleanup)
        with open(os.path.join(run.name, "steps.tsv"), "w", encoding="utf-8") as f:
            f.writelines(f"{name}\t{code}\t7\n" for name, (code, _) in steps.items())
        for name, (_, rows) in steps.items():
            if rows is None:
                continue
            os.mkdir(os.path.join(run.name, name))
            with open(os.path.join(run.name, name, "verdict.tsv"), "w", encoding="utf-8") as f:
                f.write("frame\tPASS\t-\t-\t-\n")
                f.writelines(f"{item}\t{status}\tv\tt\ts\n" for item, status in rows)
        with contextlib.redirect_stdout(io.StringIO()):
            code = verdict.report(run.name, "125")
        with open(os.path.join(run.name, "report.md"), encoding="utf-8") as f:
            return code, f.read()

    def test_green_run_names_what_was_not_checked(self):
        code, text = self.run_of({"a": (0, [("x", "PASS"), ("y", "SKIP")]), "b": (0, [("z", "PASS")])})
        self.assertEqual(code, 0)
        self.assertIn("2 шагов, 3 пунктов: 2 pass, 0 fail, 1 skip, 0 person; 2 мин 5 с", text)
        self.assertIn("a / y", text)

    def test_a_failed_check_is_named(self):
        code, text = self.run_of({"a": (1, [("x", "PASS"), ("y", "FAIL")])})
        self.assertEqual(code, 1)
        self.assertIn("**a** / y", text)

    def test_a_scene_that_died_is_a_failure(self):
        code, text = self.run_of({"a": (0, [("x", "PASS")]), "dead": (3, None)})
        self.assertEqual(code, 1)
        self.assertIn("**dead**: вердикта нет, выход 3", text)

    def test_a_scene_that_died_halfway_is_a_failure(self):
        code, _ = self.run_of({"a": (126, [("x", "PASS")])})
        self.assertEqual(code, 1)

    def test_a_run_of_skips_only_is_not_green(self):
        code, _ = self.run_of({"a": (1, [("x", "SKIP")])})
        self.assertEqual(code, 1)


class Judge(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.tsv = os.path.join(self.dir.name, "verdict.tsv")
        self.journal = os.path.join(self.dir.name, "diag.log")

    def tearDown(self):
        self.dir.cleanup()

    def quiet(self, fn, *a, **kw):
        with redirect_stdout(io.StringIO()):
            return fn(*a, **kw)

    def rows(self):
        with open(self.tsv, encoding="utf-8") as f:
            return [l.rstrip("\n").split("\t") for l in f if "\t" in l]

    def test_threshold_met_and_missed(self):
        self.assertEqual(self.quiet(verdict.judge, self.tsv, "x", "3.5", "le", "5", "s"), "PASS")
        self.assertEqual(self.quiet(verdict.judge, self.tsv, "y", "6", "le", "5", "s"), "FAIL")

    def test_empty_value_is_an_empty_instrument(self):
        self.assertEqual(self.quiet(verdict.judge, self.tsv, "x", "", "eq", "0", "s"), "FAIL")
        self.assertEqual(self.rows()[0][2], verdict.EMPTY)

    def test_a_decimal_comma_is_not_read_as_a_number(self):
        # The runner exports LC_NUMERIC=C because of this: "3,4" from a ru_RU printf.
        self.assertEqual(self.quiet(verdict.judge, self.tsv, "x", "3,4", "le", "5", "s"), "FAIL")
        self.assertEqual(self.rows()[0][2], verdict.EMPTY)

    def test_zero_matches_in_an_empty_journal_fail(self):
        # "No FGS timeout line" must not pass on a journal that was never read.
        st = self.quiet(verdict.jcount, self.tsv, "fgs", self.journal, "FGS time limit", "eq", "0")
        self.assertEqual(st, "FAIL")
        self.assertEqual(self.rows()[0][2], verdict.EMPTY)

    def test_journal_window_after_a_mark(self):
        with open(self.journal, "w", encoding="utf-8") as f:
            f.write("100 I app: FGS time limit ran out type=1\n200 I app: state wifi=true\n")
        self.assertEqual(verdict.last_ms(self.journal), 200)
        st = self.quiet(verdict.jcount, self.tsv, "fgs", self.journal, "FGS time limit", "eq", "0", after_ms=150)
        self.assertEqual(st, "PASS")
        st = self.quiet(verdict.jcount, self.tsv, "fgs2", self.journal, "FGS time limit", "eq", "0")
        self.assertEqual(st, "FAIL")
        st = self.quiet(verdict.jcount, self.tsv, "none", self.journal, "x", "eq", "0", after_ms=200)
        self.assertEqual(self.rows()[-1][2], verdict.EMPTY, st)

    def test_finish_exit_codes(self):
        def run(*statuses, frame="PASS"):
            if os.path.exists(self.tsv):
                os.remove(self.tsv)
            if frame:
                self.quiet(verdict.row, self.tsv, "frame", frame, "A=x", "-", "-")
            for i, s in enumerate(statuses):
                self.quiet(verdict.row, self.tsv, f"i{i}", s, "1", "-", "-")
            return self.quiet(verdict.finish, self.tsv)
        self.assertEqual(run("PASS", "PERSON"), 0)
        self.assertEqual(run("PASS", "FAIL"), 1)
        self.assertEqual(run("SKIP", "PERSON"), 1, "nothing ran")
        self.assertEqual(run(), 1, "a frame alone is not a run")
        self.assertEqual(run("PASS", frame="FAIL"), 1)
        self.assertEqual(run("PASS", frame=None), 1)

    def test_status_is_one_of_four(self):
        with self.assertRaises(ValueError):
            self.quiet(verdict.row, self.tsv, "x", "OK", "1", "-", "-")


class Lookup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.locales = ui.load_locales()

    def test_net_wifi_title_in_english_and_russian(self):
        per = ui.candidates("@string/net_wifi_title", self.locales)
        self.assertIn("default", per)
        self.assertIn("ru", per)
        m = ui.Matcher("@string/tab_settings", locales=self.locales)
        self.assertTrue(m("Settings"))
        self.assertTrue(m("Настройки"))
        self.assertFalse(m("Settings…"))

    def test_untranslated_string_falls_back_to_default(self):
        per = ui.candidates("@string/nearby_link_ble", self.locales)
        self.assertEqual(per["ru"], per["default"])

    def test_format_arguments_match_any_value(self):
        m = ui.Matcher("@plurals/svc_people_nearby", locales=self.locales)
        self.assertTrue(m("2 people nearby"))
        self.assertTrue(m("Рядом 5 человек"))
        self.assertFalse(m("people nearby"))
        sub = ui.Matcher("@string/nearby_link_ble", whole=False, locales=self.locales)
        self.assertTrue(sub("nearby · Bluetooth"))

    def test_alternation_of_references(self):
        m = ui.Matcher("@string/nearby_presence_near|@string/nearby_presence_near_via", locales=self.locales)
        self.assertTrue(m("nearby"))
        self.assertTrue(m("nearby · Wi-Fi"))
        self.assertFalse(m("not visible"))

    def test_unknown_reference_is_an_error(self):
        with self.assertRaises(KeyError):
            ui.Matcher("@string/no_such_string_821", locales=self.locales)

    def test_android_escapes(self):
        self.assertEqual(ui.unescape(r"Don\'t lose"), "Don't lose")
        self.assertEqual(ui.unescape('" · "'), " · ")
        self.assertEqual(ui.unescape(r"a\nb"), "a\nb")


class Screen(unittest.TestCase):
    def setUp(self):
        self.nodes = ui.parse(NETWORK)

    def index(self, text):
        return next(i for i, (a, _) in enumerate(self.nodes) if a.get("text") == text)

    def test_switch_state_comes_from_the_checkable_ancestor(self):
        sw = ui.switch_of(self.nodes, self.index("Wi-Fi"))
        self.assertEqual(self.nodes[sw][0]["checked"], "true")
        self.assertIsNone(ui.switch_of(self.nodes, self.index("Network")))

    def test_row_of_a_tappable_row_and_of_an_info_line(self):
        self.assertIn("People on the same Wi-Fi network", ui.same_row(self.nodes, self.index("Wi-Fi")))
        self.assertEqual(ui.same_row(self.nodes, self.index("Build")), ["Build", "fa1b2c3d4"])

    def test_rows_skip_tabs_and_whole_screen_containers(self):
        self.assertEqual(ui.tappable_rows(self.nodes), ["Wi-Fi | People on the same Wi-Fi network"])

    def test_any_foreground_is_refused_on_a_phone(self):
        with redirect_stdout(io.StringIO()) as out:
            rc = ui.main(["192.168.1.5:5555", "dump", "--any-foreground"])
        self.assertEqual(rc, 2)
        self.assertIn("REFUSED", out.getvalue())

    def test_android_11_names_the_top_activity_another_way(self):
        min_, other = "u0 org.min.android/.MainActivity t1}", "u0 org.example.other/.Main t2}"
        self.assertTrue(ui.min_is_top(f"  topResumedActivity=ActivityRecord{{1 {min_}\n"))
        self.assertTrue(ui.min_is_top(f"    mResumedActivity: ActivityRecord{{1 {min_}\n  ResumedActivity: ActivityRecord{{1 {min_}\n"))
        # Split screen: Min is resumed, but the top one is another app.
        self.assertFalse(ui.min_is_top(f"  topResumedActivity=ActivityRecord{{2 {other}\n  ResumedActivity: ActivityRecord{{1 {min_}\n"))
        self.assertFalse(ui.min_is_top(f"    mResumedActivity: ActivityRecord{{1 {min_}\n  ResumedActivity: ActivityRecord{{2 {other}\n"))
        self.assertFalse(ui.min_is_top(""))

    def test_on_a_phone_only_nodes_of_min_are_kept(self):
        xml = (
            '<hierarchy><node package="com.android.systemui" text="private"/>'
            '<node package="org.min.android" text="a"><node package="org.min.android" text="b"/>'
            '<node package="org.example.other" text="private"/></node></hierarchy>'
        )
        self.assertEqual([n[0]["text"] for n in ui.parse(xml, only=ui.PKG)], ["a", "b"])
        self.assertEqual(len(ui.parse(xml)), 4)

    def test_phone_serials_are_always_guarded(self):
        self.assertTrue(ui.guarded("1A2B3C", any_fg=False))
        self.assertTrue(ui.guarded("192.168.1.5:5555", any_fg=False))
        os.environ.pop("STAND_STRICT_FG", None)
        self.assertFalse(ui.guarded("emulator-5554", any_fg=False))


SOCKET = "org.min.android.stand." + "0f" * 16


class FakeAdb:
    """An adb server with one phone; `answers` are the finger's, `None` when Min has no socket."""

    def __init__(self, answers):
        self.answers, self.asked = answers, []
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            with c, c.makefile("rb") as f:
                for want in ("host:transport:PHONE", f"localabstract:{SOCKET}"):
                    got = f.read(int(f.read(4), 16)).decode()
                    if got != want or (self.answers is None and want.startswith("local")):
                        c.sendall(b"FAIL0000")
                        break
                    c.sendall(b"OKAY")
                else:
                    q = json.loads(f.readline())
                    self.asked.append(q)
                    c.sendall((json.dumps(self.answers.get(q["cmd"], {"ok": True})) + "\n").encode())


class Finger(unittest.TestCase):
    """ui.py through the finger inside Min (TASK-821)."""

    NODES = {"ok": True, "nodes": [
        {"parent": None, "text": "", "content-desc": "", "clickable": False, "checkable": False, "checked": False, "bounds": "[0,0][1000,2000]"},
        {"parent": 0, "text": "", "content-desc": "", "clickable": True, "checkable": True, "checked": True, "bounds": "[0,100][1000,200]"},
        {"parent": 1, "text": "Wi-Fi", "content-desc": "", "clickable": False, "checkable": False, "checked": False, "bounds": "[20,120][200,180]"},
    ]}

    def call(self, answers, *argv, way="", name=SOCKET):
        fake = FakeAdb(answers)
        self.addCleanup(fake.srv.close)
        ui._VIA.clear()
        ui._SOCKET.clear()
        shell = mock.Mock(return_value=mock.Mock(stdout=""))

        def adb(serial, *args, **kw):
            if args == ("shell", f"run-as {ui.PKG} cat {ui.SOCKET_FILE}"):
                return mock.Mock(stdout=name)
            return shell(serial, *args, **kw)

        out = io.StringIO()
        env = {"ANDROID_ADB_SERVER_PORT": str(fake.port), "STAND_UI": way}
        with mock.patch.dict(os.environ, env), mock.patch.object(ui, "adb", adb), redirect_stdout(out):
            try:
                rc = ui.main(["PHONE", *argv])
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), fake.asked, shell

    def test_a_tap_goes_to_min_and_not_to_the_shell(self):
        rc, _, asked, shell = self.call({"dump": self.NODES}, "tap", "Wi-Fi")
        self.assertEqual(rc, 0)
        self.assertEqual(asked[-1], {"cmd": "tap", "x": 110, "y": 150})
        shell.assert_not_called()

    def test_the_switch_state_reads_the_same_as_from_uiautomator(self):
        rc, out, _, _ = self.call({"dump": self.NODES}, "state", "Wi-Fi")
        self.assertEqual((rc, out), (0, "on\n"))

    def test_a_refused_touch_is_a_failure(self):
        no = {"ok": False, "error": "1,2 is under the keyboard"}
        rc, out, _, _ = self.call({"dump": self.NODES, "tap": no}, "tap", "Wi-Fi")
        self.assertEqual(rc, 1)
        self.assertIn("under the keyboard", out)

    def test_min_not_in_front_on_a_phone_stops_the_scene(self):
        rc, _, _, shell = self.call({"dump": {"ok": False, "error": ui.NOT_FOREGROUND}}, "has", "Wi-Fi")
        self.assertEqual(rc, 3)
        shell.assert_not_called()

    def test_cyrillic_is_typed_by_min_and_refused_by_adb(self):
        rc, _, asked, _ = self.call({}, "type", "Привет, мир")
        self.assertEqual((rc, asked[-1]["text"]), (0, "Привет, мир"))
        rc, out, _, shell = self.call({}, "type", "Привет", way="adb")
        self.assertEqual(rc, 1)
        shell.assert_not_called()

    def test_only_the_socket_min_named_in_its_own_files_is_spoken_to(self):
        """Any app may bind a name it can guess; what it would get is the text typed."""
        for name in ("", "org.min.android.stand", "run-as: unknown package", "org.other.stand." + "0f" * 16):
            rc, out, asked, _ = self.call({"dump": self.NODES}, "type", "secret", way="app", name=name)
            self.assertEqual((rc, asked), (1, []), name)

    def test_without_the_finger_it_is_adb_unless_the_finger_was_demanded(self):
        rc, out, _, _ = self.call(None, "via")
        self.assertEqual((rc, out), (0, "adb\n"))
        rc, out, _, shell = self.call(None, "tap", "Wi-Fi", way="app")
        self.assertEqual(rc, 1)
        shell.assert_not_called()


class JournalTexts(unittest.TestCase):
    """What a script looks for in a journal is what the program writes there: a
    message that was reworded reads as "it did not happen"."""

    # A quoted pattern a scene waits for or counts, or keeps in a name; the
    # argument of a plain `grep -c` is a text, not an expression.
    PATTERN = re.compile(r"(wait_jline \S+|jcount \S+ \S+|grep -c|^[A-Z]+=)[ ]?'([^'$]+)'", re.M)

    def sought(self, text):
        """The messages a script reads a journal with, each as the forms it may
        have in the source: whole, and without the target and the fields."""
        out, target = [], r"^(?:[EWI] )?(?:[a-z_]+(?:::[a-z_]+)*: )?"
        for how, pattern in self.PATTERN.findall(text):
            if how == "grep -c":
                out.append((pattern, re.sub(target, "", pattern)))
                continue
            # `a|b`, but not `a (b|c)`: the group is cut off with what follows.
            for part in pattern.split("|") if "(" not in pattern else [pattern]:
                whole = re.split(r"\.\*|\\|[\[(]", part)[0].strip()
                bare = re.sub(target + r"|\b\w+=.*$", "", whole).strip()
                if whole:
                    out.append((whole, bare) if len(bare) > 3 else (whole,))
        return out

    def written(self):
        """The code of the node and the app without the lines that are comments."""
        tree = pathlib.Path(__file__).resolve().parent.parent
        files = [f for f in [*tree.glob("crates/*/src/**/*.rs"), *tree.glob("android/app/src/main/**/*.kt"),
                             *tree.glob("android/app/src/debug/**/*.kt")] if not f.stem.endswith("tests")]
        lines = [line for f in files for line in f.read_text(encoding="utf-8").split("\n")]
        return "\n".join(s for s in lines if not s.lstrip().startswith(("//", "*", "/*")))

    def test_every_message_a_script_reads_is_written_by_the_program(self):
        folder, written, seen, gone = pathlib.Path(__file__).resolve().parent, self.written(), 0, []
        for script in [*sorted((folder / "stand/scenes").glob("*.sh")), folder / "e2e_auto_iface.sh"]:
            for forms in self.sought(script.read_text(encoding="utf-8")):
                seen += 1
                if not any(form in written for form in forms):
                    gone.append((script.name, forms))
        print(f"\njournal messages read by scripts: {seen}")
        self.assertGreater(seen, 30, "the patterns are not read any more")
        self.assertEqual(gone, [])

    def test_a_message_that_is_gone_is_noticed(self):
        old = """
  jcount soak-crash $f 'TASK-303: lines that|a newer Min sealed were' eq 0
  wait_jline A 'MSGR-NOTIFY: missed=|app_recv: received' "$m" 60
A=$(grep -c 'peer connected (auto)' "$LOG_A" || true)
CONNECTED='min_node::node: peer connected addr=Ble'
"""
        written = self.written()
        self.assertEqual([any(form in written for form in forms) for forms in self.sought(old)],
                         [False, True, False, True, False, True])


if __name__ == "__main__":
    unittest.main()
