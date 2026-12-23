"""Embedded Ayatana StatusNotifierItem. The window owns all proxy operations."""
import json
import os
import stat
import sys
import threading
from pathlib import Path

import gi

gi.require_version('Gtk', '3.0')
gi.require_version('AyatanaAppIndicator3', '0.1')
gi.require_version('Gdk', '3.0')
from gi.repository import AyatanaAppIndicator3 as Indicator, Gdk, GLib, Gtk

icon_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
icon_name = str(icon_path) if icon_path and icon_path.is_file() else 'network-transmit-receive'
indicator = Indicator.Indicator.new('clashnext', icon_name, Indicator.IndicatorCategory.APPLICATION_STATUS)
menu = Gtk.Menu()


def item(parent, label, action=None):
    entry = Gtk.MenuItem(label=label)
    parent.append(entry)
    if action:
        entry.connect('activate', lambda _: print(action, flush=True))
    return entry


panel = Gtk.Window(title='ClashNext / 快捷控制')
panel.set_name('quick')
panel.set_default_size(352, -1)
panel.set_resizable(False)
panel.set_keep_above(True)
panel.set_skip_taskbar_hint(True)
panel.set_position(Gtk.WindowPosition.MOUSE)
panel.connect('delete-event', lambda window, event: window.hide_on_delete())
panel.connect('key-press-event', lambda window, event: event.keyval == Gdk.KEY_Escape and window.hide_on_delete())
style = Gtk.CssProvider()
style.load_from_data(b'''
#quick { background: #f6f5f0; color: #1e2027; }
#quick.dark { background: #15161c; color: #ecedef; }
#quick label { color: inherit; }
#quick button label { color: inherit; }
#quick #command { background: #33353d; color: #ecedef; padding: 12px 16px; font-weight: bold; }
#quick.dark #command { background: #2c2f3b; }
#quick #flow { font-weight: bold; font-size: 16px; }
#quick button { background: #eceae2; color: #1e2027; border: 1px solid #898783;
  padding: 3px 9px; min-height: 36px; border-radius: 0; box-shadow: none; text-shadow: none; }
#quick.dark button { background: #262935; color: #ecedef; border-color: #a9adb8; }
#quick button.current, #quick button:hover { background: #e5df19; color: #161616;
  border-color: #161616; box-shadow: inset 0 0 0 2px #e5df19, inset 0 0 0 3px #464524; }
#quick.dark button.current, #quick.dark button:hover { background: #d6d119; color: #161616;
  border-color: #161616; box-shadow: inset 0 0 0 2px #d6d119, inset 0 0 0 3px #464524; }
#quick button:focus { outline: 2px solid currentColor; outline-offset: -5px; }
#quick button:disabled { opacity: 0.5; }
''')
Gtk.StyleContext.add_provider_for_screen(panel.get_screen(), style, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
panel.add(body)
header = Gtk.Label(label='// CLASHNEXT', xalign=0)
header.set_name('command')
body.pack_start(header, False, False, 0)
controls = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=9)
controls.set_border_width(14)
body.pack_start(controls, True, True, 0)


def reading(value):
    label = Gtk.Label(label=value, xalign=0)
    label.set_line_wrap(True)
    label.set_max_width_chars(36)
    controls.pack_start(label, False, False, 0)
    return label


connection = reading('等待运行状态')
flow = reading('')
flow.set_name('flow')
keys = {}
tun_session = False
core_action = None


def send(button, command):
    # Preserve the displayed action even if TUN disconnects before the next UI tick.
    if not tun_session and command in ('rule', 'global', 'direct'):
        command = 'save-' + command
    if command == 'core':
        command = core_action
    print(command, flush=True)
    if command in ('system-proxy', 'tun', 'show'):
        panel.hide()


def buttons(entries):
    row = Gtk.Box(spacing=6, homogeneous=True)
    for label, key in entries:
        button = Gtk.Button(label=label)
        button.connect('clicked', send, key)
        row.pack_start(button, True, True, 0)
        keys[key] = button
    controls.pack_start(row, False, False, 0)
    return row


modes = [('规则', 'rule'), ('全局', 'global'), ('直连', 'direct')]
choices = [('仅本地端口', 'local-port'), ('系统代理', 'system-proxy')]
tun_socket = Path('/run/clashnext-tun.sock')
try:
    info = tun_socket.lstat()
    if (stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o660
            and info.st_uid == 0 and os.geteuid() != 0 and os.access(tun_socket, os.W_OK)):
        choices.append(('增强模式', 'tun'))
except OSError:
    pass
routing = reading('// ROUTING   路由模式')
buttons(modes)
save_modes = [('保存' + label, 'save-' + key) for label, key in modes]
mode_actions = [('跟随订阅', 'save-inherit'), ('重新读取', 'reload-mode'), ('撤销', 'undo-mode')]
save_row = buttons(save_modes)
save_row.set_no_show_all(True)
for child in save_row.get_children():
    child.show_all()
buttons(mode_actions)
mode_status = reading('')
takeover_label = reading('// TAKEOVER   接管方式')
buttons(choices)
takeover_note = reading('')
takeover_note.set_no_show_all(True)
controls.pack_start(Gtk.Separator(), False, False, 1)
buttons([('连接', 'core'), ('打开主窗口', 'show')])
keys['core'].set_sensitive(False)


def show_panel(_):
    panel.show_all()
    panel.present()
    keys['show'].grab_focus()


status = item(menu, 'ClashNext')
status.set_sensitive(False)
item(menu, '快捷控制').connect('activate', show_panel)
menu.append(Gtk.SeparatorMenuItem())
mode_items = {}
for label, key in modes:
    mode_items[key] = item(menu, label + '模式')
    mode_items[key].connect('activate', send, key)
saved_menu = Gtk.Menu()
item(menu, '路由模式偏好').set_submenu(saved_menu)
for label, key in save_modes + mode_actions:
    mode_items[key] = item(saved_menu, label, key)
for key, entry in mode_items.items():
    keys[key].set_sensitive(False)
    entry.set_sensitive(False)
saved_status = item(saved_menu, '等待运行状态')
saved_status.set_sensitive(False)
takeover = Gtk.Menu()
item(menu, '接管方式').set_submenu(takeover)
takeover_items = {}
for label, key in choices:
    keys[key].set_sensitive(False)
    entry = item(takeover, label if key == 'local-port' else label + '…', key)
    entry.set_sensitive(False)
    takeover_items[key] = entry
takeover_status = item(takeover, '等待运行状态')
takeover_status.set_sensitive(False)
pages = Gtk.Menu()
item(menu, '打开页面').set_submenu(pages)
for index, label in enumerate(('首页', '策略', '连接', '配置', '高级功能', '设置')):
    item(pages, label, str(index))
item(menu, '显示主窗口', 'show')
service_status = item(menu, 'systemd / …')
service_status.set_sensitive(False)
item(menu, '启动用户服务', 'start')
core_item = item(menu, '启停窗口本地核心')
core_item.connect('activate', send, 'core')
core_item.set_sensitive(False)
item(menu, '停止用户服务', 'stop')
item(menu, '退出 ClashNext', 'quit')
menu.show_all()
indicator.set_menu(menu)
indicator.set_status(Indicator.IndicatorStatus.ACTIVE)


def rate(n):
    for unit in ('B/s', 'KiB/s', 'MiB/s'):
        if n < 1024:
            return f'{n:.0f} {unit}' if unit == 'B/s' else f'{n:.1f} {unit}'
        n /= 1024
    return f'{n:.1f} GiB/s'


def mark(widget, name, enabled):
    context = widget.get_style_context()
    (context.add_class if enabled else context.remove_class)(name)


def update(data):
    global tun_session, core_action
    tun_session = data['tun_session']
    core_action = 'disconnect' if data['running'] else 'connect'
    mark(panel, 'dark', data['dark'])
    header.set_text('// CLASHNEXT   /   ' + data['state'])
    connection.set_text(data['scope'] + '   │   ' + data['listener'])
    takeover_label.set_text('// TAKEOVER   偏好：' + data['preference'] + '（不自动启用）')
    takeover_note.set_text(data['takeover_note'])
    takeover_note.set_visible(bool(data['takeover_note']))
    takeover_status.set_label(data['takeover_note'] or data['scope'])
    flow.set_text('↑ ' + rate(data['up']) + '    ↓ ' + rate(data['down']))
    status.set_label('ClashNext / ' + data['state'] + ' / ' + data['scope'] + ' / ' + data['mode'])
    service_status.set_label('systemd / ' + data['service'])
    action = '临时切换' if tun_session else '保存并应用'
    routing.set_text('// ROUTING   路由模式 / ' + action)
    save_row.set_visible(tun_session)
    info = '已保存 / ' + data['saved_mode']
    if data['mode_note']:
        info += '   ' + data['mode_note']
    mode_status.set_text(info)
    saved_status.set_label(info)
    for label, key in modes:
        mode_items[key].set_label(action + ' / ' + label + '模式')
    for key, entry in mode_items.items():
        enabled = data['can_save_mode'] and (key != 'undo-mode' or data['can_undo_mode'])
        keys[key].set_sensitive(enabled)
        entry.set_sensitive(enabled)
    for label, key in modes + choices:
        selected = key == data['mode'] or label == data['scope']
        mark(keys[key], 'current', selected)
        keys[key].set_label(('✓ ' if selected else '') + label)
    for label, key in choices:
        entry = takeover_items[key]
        entry.set_label(('✓ ' if label == data['scope'] else '') + label + ('' if key == 'local-port' else '…'))
        entry.set_sensitive(data[key])
        keys[key].set_sensitive(data[key])
    verb = '断开' if data['running'] else '重试' if data['state'] == '连接失败' else '连接'
    core_item.set_label('启停窗口本地核心 / ' + verb)
    core_item.set_sensitive(data['can_toggle'])
    keys['core'].set_label(verb)
    keys['core'].set_sensitive(data['can_toggle'])
    mark(keys['core'], 'current', not data['running'] and data['can_toggle'])
    return False


def receive():
    for line in sys.stdin:
        try:
            data = json.loads(line)
        except ValueError:
            continue
        GLib.idle_add(update, data)
    GLib.idle_add(Gtk.main_quit)


threading.Thread(target=receive, daemon=True).start()
Gtk.main()
