#!/usr/bin/env python3
"""Nyx — Lua executor front-end for Sober/Roblox on Linux (GTK3)."""
from __future__ import annotations

import os
import sys
import time

import gi

gi.require_version("Gtk", "3.0")
gi.require_version("Gdk", "3.0")
gi.require_version("Pango", "1.0")
from gi.repository import Gdk, GLib, Gtk, Pango  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from nyx.core import Server, SOCK_PATH, scan_procs  # noqa: E402

CSS = b"""
* { outline: none; }
window { background: #16161a; }
notebook { background: #16161a; }
notebook > header { background: #101014; border-bottom: 1px solid #26262c; }
notebook > header > tabs > tab {
    background: #101014; color: #8b8b96; padding: 6px 14px;
    border-right: 1px solid #26262c; font: 11px "Inter", sans-serif;
}
notebook > header > tabs > tab:checked { background: #1c1c22; color: #e6e6ea; }
textview, textview text { background: #1c1c22; color: #d8d8de;
    font: 12px "JetBrains Mono", "Fira Code", monospace; }
.gutter { background: #1c1c22; color: #4a4a55; }
.gutter text { background: #1c1c22; color: #4a4a55; }
.statusbar { background: #101014; border-top: 1px solid #26262c; }
.bottom { background: #101014; border-top: 1px solid #26262c; padding: 2px; }
button {
    background: transparent; border: none; box-shadow: none;
    color: #c9c9d1; padding: 5px 10px; border-radius: 4px;
    font: 11px "Inter", sans-serif;
}
button:hover { background: #24242c; color: #ffffff; }
button:disabled { color: #45454f; }
button.attach { color: #b9b9c6; }
.label-dim { color: #6b6b78; font: 11px "Inter", sans-serif; }
.log text { background: #101014; color: #8d8d99; font: 11px monospace; }
"""


class EditorTab(Gtk.HBox):
    def __init__(self, title: str = "Untitled Tab"):
        super().__init__(spacing=0)
        self.title = title
        self.path: str | None = None

        self.buf = Gtk.TextBuffer()

        self.gutter_buf = Gtk.TextBuffer()
        self.gutter = Gtk.TextView(buffer=self.gutter_buf)
        self.gutter.set_editable(False)
        self.gutter.set_can_focus(False)
        self.gutter.get_style_context().add_class("gutter")
        self.gutter.set_top_margin(6)
        self.gutter.set_left_margin(6)

        self.gutter_scroll = Gtk.ScrolledWindow()
        self.gutter_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.EXTERNAL)
        self.gutter_scroll.set_size_request(46, -1)
        self.gutter_scroll.add(self.gutter)

        self.view = Gtk.TextView(buffer=self.buf)
        self.view.set_left_margin(8)
        self.view.set_top_margin(6)
        self.view.set_monospace(True)
        self.view.set_wrap_mode(Gtk.WrapMode.NONE)
        self.view.set_accepts_tab(False)

        scrolled = Gtk.ScrolledWindow()
        scrolled.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scrolled.add(self.view)
        self.editor_scroll = scrolled

        self.pack_start(self.gutter_scroll, False, False, 0)
        self.pack_start(Gtk.Separator.new(Gtk.Orientation.VERTICAL), False, False, 0)
        self.pack_start(scrolled, True, True, 1)

        self.buf.connect("changed", self._refresh_gutter)
        scrolled.get_vadjustment().connect("value-changed", self._sync_gutter)
        self._refresh_gutter()

    def _line_count(self) -> int:
        return self.buf.get_line_count()

    def _refresh_gutter(self, *_):
        n = self._line_count()
        self.gutter_buf.set_text("\n".join(str(i) for i in range(1, n + 1)))
        self._sync_gutter()

    def _sync_gutter(self, *_):
        adj = self.editor_scroll.get_vadjustment()
        self.gutter_scroll.get_vadjustment().set_value(adj.get_value())

    def text(self) -> str:
        return self.buf.get_text(self.buf.get_start_iter(), self.buf.get_end_iter(), True)

    def set_text(self, s: str):
        self.buf.set_text(s)

    def set_title(self, t: str):
        self.title = t
        self.get_parent().set_tab_label_text(self, t)


def make_button(label: str, cls: str | None = None) -> Gtk.Button:
    b = Gtk.Button(label=label)
    b.set_relief(Gtk.ReliefStyle.NONE)
    if cls:
        b.get_style_context().add_class(cls)
    return b


class NyxWindow(Gtk.Window):
    def __init__(self):
        super().__init__(title="Nyx")
        self.set_default_size(960, 640)
        self.set_icon_name("applications-development")

        self.server = Server(self._on_agent_event)
        self.attached = False
        self.attach_pid = 0

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.add(root)

        self.notebook = Gtk.Notebook()
        self.notebook.set_scrollable(True)
        self.notebook.connect("switch-page", lambda *_: self._refresh_status())
        root.pack_start(self.notebook, True, True, 0)
        self._add_tab()

        add_btn = make_button("+")
        add_btn.connect("clicked", lambda *_: self._add_tab())
        self.notebook.set_action_widget(add_btn, Gtk.PackType.END)
        add_btn.show()

        # --- console -------------------------------------------------
        self.expander = Gtk.Expander(label="console")
        self.expander.set_expanded(False)
        self.log_buf = Gtk.TextBuffer()
        self.log_view = Gtk.TextView(buffer=self.log_buf)
        self.log_view.set_editable(False)
        self.log_view.set_monospace(True)
        self.log_view.get_style_context().add_class("log")
        log_scroll = Gtk.ScrolledWindow()
        log_scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        log_scroll.set_min_content_height(150)
        log_scroll.add(self.log_view)
        self.expander.add(log_scroll)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        box.get_style_context().add_class("bottom")
        box.pack_start(self.expander, False, False, 0)
        root.pack_start(box, False, False, 0)

        # --- bottom bar ----------------------------------------------
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=2)
        bar.get_style_context().add_class("bottom")

        self.btn_exec = make_button("▶  Execute")
        self.btn_exec.connect("clicked", lambda *_: self.execute())
        self.btn_clear = make_button("🗑  Clear")
        self.btn_clear.connect("clicked", lambda *_: self.current().set_text(""))
        self.btn_open = make_button("📂  Open")
        self.btn_open.connect("clicked", lambda *_: self.open_file())
        self.btn_save = make_button("💾  Save")
        self.btn_save.connect("clicked", lambda *_: self.save_file())

        for b in (self.btn_exec, self.btn_clear, self.btn_open, self.btn_save):
            bar.pack_start(b, False, False, 0)

        self.status = Gtk.Label(label="not attached")
        self.status.get_style_context().add_class("label-dim")
        bar.pack_start(self.status, True, True, 12)

        self.btn_launch = make_button("⏻  Launch")
        self.btn_launch.connect("clicked", lambda *_: self.launch_roblox())
        bar.pack_end(self.btn_launch, False, False, 2)

        self.btn_attach = make_button("◉  Attach", "attach")
        self.btn_attach.connect("clicked", lambda *_: self.attach())
        bar.pack_end(self.btn_attach, False, False, 6)

        root.pack_start(bar, False, False, 0)

        # --- keys -----------------------------------------------------
        self.connect("key-press-event", self.on_key)
        self.connect("destroy", lambda *_: self.server.stop())

        self._log("nyx ui ready. socket: %s" % SOCK_PATH)
        self.btn_exec.set_sensitive(False)

    # ------------------------------------------------------------------
    def current(self) -> EditorTab:
        page = self.notebook.get_nth_page(self.notebook.get_current_page())
        if page is None:
            self._add_tab()
            page = self.notebook.get_nth_page(self.notebook.get_current_page())
        return page

    def _add_tab(self):
        tab = EditorTab()
        self.notebook.append_page(tab, Gtk.Label(label=tab.title))
        self.notebook.set_current_page(-1)
        tab.show_all()
        tab.view.grab_focus()

    def _log(self, msg: str):
        end = self.log_buf.get_end_iter()
        self.log_buf.insert(end, time.strftime("%H:%M:%S ") + msg + "\n")
        mark = self.log_buf.create_mark(None, self.log_buf.get_end_iter(), False)
        self.log_view.scroll_mark_onscreen(mark)

    def _log_ui(self, msg: str):
        GLib.idle_add(self._log, msg)

    # ------------------------------------------------------------------
    def attach(self):
        if not self.attached:
            ok, info = self.server.start()
            if not ok:
                self._log("attach failed: " + info)
                return
            self.attached = True
            self.btn_attach.set_label("◉  Detach")
            self._log("listening for agents on " + info)
            self._refresh_status()
            return

        self.server.stop()
        self.attached = False
        self.btn_attach.set_label("◉  Attach")
        self.btn_exec.set_sensitive(False)
        self._log("detached")
        self.status.set_text("not attached")

    def launch_roblox(self):
        """Start Sober through the preload wrapper (place joins inherit the env)."""
        runner = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "run.sh")
        import subprocess

        try:
            subprocess.Popen([runner, "launch"], start_new_session=True,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as e:
            self._log(f"launch failed: {e}")
            return
        self._log("roblox starting through the nyx wrapper — join a place, agent will dial in")
        if not self.attached:
            self.attach()

    def _on_agent_event(self, agent, msg):
        kind = msg.get("type")
        if kind == "connected":
            GLib.idle_add(self._log, "agent connected")
        elif kind == "hello":
            h = msg.get("hello") or agent.hello
            h = h if h else {}
            GLib.idle_add(
                self._log,
                "agent hello pid=%s in_place=%s libroblox=%s"
                % (h.get("pid") or agent.hello.get("pid"),
                   h.get("in_place") or agent.hello.get("in_place"),
                   h.get("libroblox") or agent.hello.get("libroblox")),
            )
            GLib.idle_add(self._refresh_status)
        elif kind == "result":
            GLib.idle_add(self._log, "‹ " + str(msg.get("msg", "")))
        elif kind == "closed":
            GLib.idle_add(self._log, "agent disconnected")
            GLib.idle_add(self._refresh_status)

    def _refresh_status(self):
        if not hasattr(self, "btn_exec"):
            return
        agent = self.server.best_agent()
        if not agent:
            self.btn_exec.set_sensitive(False)
            self.status.set_text("attached · waiting for a place" if self.attached else "not attached")
            return
        h = agent.hello or {}
        in_place = bool(h.get("in_place"))
        place = h.get("place_id") or "?"
        self.btn_exec.set_sensitive(bool(in_place))
        self.status.set_text(
            "pid %s · %s · place %s"
            % (h.get("pid"), "in game" if in_place else "menu (exec disabled)", place)
        )

    # ------------------------------------------------------------------
    def execute(self):
        agent = self.server.best_agent()
        if not agent:
            self._log("no agent — hit Attach, then join a place")
            self.expander.set_expanded(True)
            return
        if not (agent.hello or {}).get("in_place"):
            self._log("refusing: agent is in the menu, not in a place")
            return
        code = self.current().text()
        if not code.strip():
            return
        agent.exec(code)
        self._log("› injected %d bytes" % len(code))

    def open_file(self):
        dlg = Gtk.FileChooserDialog(title="Open script", transient_for=self, action=Gtk.FileChooserAction.OPEN)
        dlg.add_buttons(Gtk.STOCK_CANCEL, Gtk.ResponseType.CANCEL, Gtk.STOCK_OPEN, Gtk.ResponseType.OK)
        f = Gtk.FileFilter()
        f.set_name("Lua / Luau")
        f.add_pattern("*.lua")
        f.add_pattern("*.luau")
        f.add_pattern("*.txt")
        dlg.add_filter(f)
        if dlg.run() == Gtk.ResponseType.OK:
            path = dlg.get_filename()
            tab = self.current()
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                tab.set_text(fh.read())
            tab.path = path
            tab.set_title(os.path.basename(path))
            self._log("opened " + path)
        dlg.destroy()

    def save_file(self):
        tab = self.current()
        path = tab.path
        if not path:
            dlg = Gtk.FileChooserDialog(title="Save script", transient_for=self, action=Gtk.FileChooserAction.SAVE)
            dlg.add_buttons(Gtk.STOCK_CANCEL, Gtk.ResponseType.CANCEL, Gtk.STOCK_SAVE, Gtk.ResponseType.OK)
            dlg.set_current_name("script.lua")
            dlg.set_do_overwrite_confirmation(True)
            if dlg.run() != Gtk.ResponseType.OK:
                dlg.destroy()
                return
            path = dlg.get_filename()
            dlg.destroy()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(tab.text())
        tab.path = path
        tab.set_title(os.path.basename(path))
        self._log("saved " + path)

    def on_key(self, _w, ev):
        ctrl = ev.state & Gdk.ModifierType.CONTROL_MASK
        if not ctrl:
            return False
        if ev.keyval in (Gdk.KEY_Return, Gdk.KEY_KP_Enter):
            self.execute()
            return True
        if ev.keyval in (Gdk.KEY_s, Gdk.KEY_S):
            self.save_file()
            return True
        if ev.keyval in (Gdk.KEY_o, Gdk.KEY_O):
            self.open_file()
            return True
        return False


def main():
    css = Gtk.CssProvider()
    css.load_from_data(CSS)
    Gtk.StyleContext.add_provider_for_screen(
        Gdk.Screen.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )
    try:
        Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", True)
    except Exception:
        pass

    win = NyxWindow()
    win.show_all()
    # print what we can see right now, useful before Attach
    procs = scan_procs()
    if procs:
        p = procs[0]
        win._log(
            "roblox pid %d · place %s · tracer %s · rss %d MB"
            % (p["pid"], p["place_id"] or "—", p["tracer"], p["rss_mb"])
        )
    Gtk.main()


if __name__ == "__main__":
    main()
