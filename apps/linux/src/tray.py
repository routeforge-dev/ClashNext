"""Ayatana exports native menu labels/actions; only the quick window is drawn by GTK.
The iced window owns all runtime writes, confirmations and status readback.
"""
import ctypes
import json
import os
import sys
import tempfile
import threading

import gi

# Both bundled faces stay private to this process. Keep their file descriptors
# alive for Pango without installing either font in the user's collection.
icon_name, display_size, ui_size, icon_size = sys.argv[1:]
fontconfig = ctypes.CDLL('libfontconfig.so.1')
fontconfig.FcConfigAppFontAddFile.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
fonts = []
for length in (display_size, ui_size):
    font = tempfile.TemporaryFile()
    remaining = int(length)
    while remaining:
        chunk = sys.stdin.buffer.read(min(remaining, 65536))
        if not chunk:
            sys.exit('Incomplete tray font')
        remaining -= font.write(chunk)
    font.flush()
    if not fontconfig.FcConfigAppFontAddFile(None, os.fsencode(f'/proc/self/fd/{font.fileno()}')):
        sys.exit('Could not load tray font')
    fonts.append(font)
if not icon_name:
    icon = tempfile.NamedTemporaryFile(prefix='clashnext-', suffix='.png')
    icon.write(sys.stdin.buffer.read(int(icon_size)))
    icon.flush()
    icon_name = icon.name

gi.require_version('Gtk', '3.0')
gi.require_version('AyatanaAppIndicator3', '0.1')
gi.require_version('Gdk', '3.0')
from gi.repository import Atk, AyatanaAppIndicator3 as Indicator, Gdk, GdkPixbuf, GLib, Gtk, Pango

indicator = Indicator.Indicator.new('clashnext', icon_name, Indicator.IndicatorCategory.APPLICATION_STATUS)
menu = Gtk.Menu()
panel = Gtk.Window(title='ClashNext / 快捷控制')
panel.set_name('quick')
panel.set_default_size(412, -1)
panel.set_keep_above(True)
panel.set_skip_taskbar_hint(True)
panel.set_position(Gtk.WindowPosition.MOUSE)
panel.connect('delete-event', lambda window, event: window.hide_on_delete())
panel.connect('key-press-event', lambda window, event: event.keyval == Gdk.KEY_Escape and window.hide_on_delete())

# endfield.css §15 data slots, in the same order as dashboard_ui::Palette.
colors = (('#1a9a9f', '#d2367a', '#d9701a', '#3e7bfa', '#2e9e68', '#8457f0', '#a88540', '#6e7a88'),
          ('#2ec4c9', '#e64a8c', '#ff8a2a', '#5a8cff', '#5bd69a', '#9b6bff', '#c9a86a', '#7d8a99'))
style = Gtk.CssProvider()
style.load_from_data(b'''
#quick { background: #f6f5f0; color: #1e2027; font-family: HYTangMeiRen, "HYTangMeiRen 55W", "Noto Sans CJK SC", sans-serif; }
#quick.dark { background: #15161c; color: #ecedef; }
#quick viewport, #quick scrolledwindow { background: transparent; color: inherit; }
#quick label { color: inherit; }
#quick #command, #quick .rate { background: #33353d; color: #ecedef; }
#quick.dark #command, #quick.dark .rate { background-color: #2c2f3b; }
#quick #command { padding: 10px 14px; }
#quick .heading { color: #006c71; }
#quick.dark .heading { color: #56d5d8; }
#quick #command .heading { color: #ecedef; }
#quick .heading.policy { color: #2256ae; }
#quick.dark .heading.policy { color: #90b5ff; }
#quick .upload { color: #954409; }
#quick .download { color: #006c71; }
#quick.dark .upload, #quick .rate.upload { color: #ffaa65; }
#quick.dark .download, #quick .rate.download { color: #56d5d8; }
#quick .note { color: #5e5a60; font-size: 0.93em; }
#quick.dark .note { color: #a9adb8; }
#quick .rate { border: 1px solid #cfd0d4; border-radius: 30px; padding: 6px 10px;
  background-image: repeating-linear-gradient(135deg, transparent 0px, transparent 5px, rgba(236,237,239,0.1) 5px, rgba(236,237,239,0.1) 6px);
  background-position: right; background-size: 28% 100%; background-repeat: no-repeat; }
#quick .figure { font-size: 1.22em; }
#quick .figure.measured { font-family: Saira, sans-serif; font-weight: 800; }
#quick separator { background: #cfccc0; min-height: 1px; }
#quick.dark separator { background: #3a3e4c; }
#quick button { background: #fafafa; color: #191b21; border: 1px solid #cfccc0; font-weight: normal;
  padding: 2px 7px; min-height: 36px; border-radius: 24px; box-shadow: none; text-shadow: none; transition: none; }
#quick.dark button { border-color: #3a3e4c; }
#quick button.segment { border-radius: 0; background: #f6f5f0; color: #1e2027; border-color: #1e2027; }
#quick.dark button.segment { background: #15161c; color: #ecedef; border-color: #ecedef; }
#quick button.segment.current { color: #f6f5f0; background: #1e2027; }
#quick.dark button.segment.current { color: #15161c; background: #ecedef; }
#quick button.primary, #quick button:hover, #quick .alert { background: #e5df19; color: #161616;
  border-color: #121212; box-shadow: inset 0 0 0 1px #121212; }
#quick.dark button.primary, #quick.dark button:hover, #quick.dark .alert { background-color: #d6d119; color: #161616; border-color: #121212; }
#quick button.primary { min-height: 44px; font-size: 1.1em;
  background-image: repeating-linear-gradient(135deg, transparent 0px, transparent 5px, rgba(18,18,18,0.13) 5px, rgba(18,18,18,0.13) 6px);
  background-position: right; background-size: 28% 100%; background-repeat: no-repeat; }
#quick .lead { background: currentColor; opacity: 0.32; min-height: 1px; min-width: 8px; }
#quick .target { border: 2px solid currentColor; padding: 2px; border-radius: 12px; }
#quick .dot { background: currentColor; min-width: 7px; min-height: 7px; border-radius: 6px; }
#quick button:active { box-shadow: inset 0 0 0 3px currentColor; }
#quick button:focus { outline: 2px solid currentColor; outline-offset: -5px; }
#quick button:disabled:not(.current) { opacity: 0.55; }
#quick .alert { padding: 4px 8px; }
#quick progressbar trough, #quick progressbar progress { min-height: 6px; min-width: 0; border: none; border-radius: 0; box-shadow: none; }
#quick progressbar trough { background: #1a9a9f; }
#quick progressbar progress { background: #3e7bfa; }
#quick.dark progressbar trough { background: #2ec4c9; }
#quick.dark progressbar progress { background: #5a8cff; }
''')
Gtk.StyleContext.add_provider_for_screen(panel.get_screen(), style, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)


def mark(widget, name, enabled=True):
    context = widget.get_style_context()
    (context.add_class if enabled else context.remove_class)(name)


def add(parent, widget, expand=False):
    parent.pack_start(widget, expand, True, 0)
    return widget


def reading(parent, value='', kind='', expand=False):
    label = add(parent, Gtk.Label(label=value, xalign=0), expand)
    label.set_line_wrap(True)
    label.set_line_wrap_mode(Pango.WrapMode.WORD_CHAR)
    label.set_max_width_chars(40)
    if kind:
        mark(label, kind)
    return label


def set_text(label, text):
    if label.get_text() != text:
        label.set_text(text)


def set_markup(label, markup):
    if label.get_label() != markup:
        label.set_markup(markup)
        label.get_accessible().set_name(label.get_text())


def heading(parent, english, title='', expand=False):
    label = reading(parent, kind='heading', expand=expand)
    # Reserve the whole English caption. GTK otherwise allocates its width
    # before applying Saira's tracking and leaves the slashes on a line alone.
    label.set_line_wrap(False)
    set_markup(label, f'<span font_family="Saira" weight="800" letter_spacing="1024">// {english}</span>'
               + ('   ' + title if title else ''))
    return label


def quantity(value):
    return f'<span font_family="Saira" weight="800">{GLib.markup_escape_text(value)}</span>'


def set_label(widget, text):
    if widget.get_label() != text:
        widget.set_label(text)


modes = [('规则', 'rule'), ('全局', 'global'), ('直连', 'direct')]
mode_names = {key: label for label, key in modes}
choices = [('仅本地端口', 'local-port'), ('系统代理', 'system-proxy'), ('增强模式', 'tun')]
save_modes = [('保存' + label, 'save-' + key) for label, key in modes]
mode_actions = [('跟随订阅', 'save-inherit'), ('重新读取', 'reload-mode'), ('撤销', 'undo-mode')]
keys = {}
pill_labels = {}
tun_session = False
core_action = None


def send(widget, command):
    if not widget.get_sensitive():
        return
    # Resolve intent against the displayed sample, not the next dashboard tick.
    if not tun_session and command in ('rule', 'global', 'direct'):
        command = 'save-' + command
    if command == 'core':
        command = core_action
    print(command, flush=True)
    if command in ('disconnect', 'system-proxy', 'tun', 'show') or command.isupper():
        panel.hide()


def buttons(parent, entries, segmented=False):
    row = add(parent, Gtk.Box(spacing=0 if segmented else 6, homogeneous=True))
    for label, key in entries:
        button = add(row, Gtk.Button(), True)
        if segmented:
            button.set_label(label)
            mark(button, 'segment')
        else:
            # v4 .ef-pill: flexible rule, action, circular target. The button,
            # not its decorative children, owns the name and keyboard focus.
            face = Gtk.Box(spacing=6)
            button.add(face)
            mark(add(face, Gtk.Box(valign=Gtk.Align.CENTER), True), 'lead')
            pill_labels[key] = reading(face, label)
            target = add(face, Gtk.Box(valign=Gtk.Align.CENTER))
            mark(target, 'target')
            mark(add(target, Gtk.Box()), 'dot')
            button.get_accessible().set_name(label)
        button.set_sensitive(key in ('show', 'POLICIES'))
        button.connect('clicked', send, key)
        keys[key] = button
    return row


body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
panel.add(body)
header = add(body, Gtk.Box(spacing=8))
header.set_name('command')
panel.set_icon_from_file(icon_name)
add(header, Gtk.Image.new_from_pixbuf(GdkPixbuf.Pixbuf.new_from_file_at_scale(icon_name, 32, 32, True)))
heading(header, 'CLASHNEXT', expand=True)
state = reading(header, '等待运行状态')
state.get_accessible().set_role(Atk.Role.STATUSBAR)
scroll = add(body, Gtk.ScrolledWindow(), True)
scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
scroll.set_propagate_natural_height(True)
scroll.set_can_focus(False)
controls = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=7)
controls.set_border_width(14)
scroll.add(controls)
connection = reading(controls, kind='note')
flow = add(controls, Gtk.Box(spacing=8, homogeneous=True))
flow.set_name('flow')
rates = []
for title, direction in (('↑ 上传', 'upload'), ('↓ 下载', 'download')):
    capsule = add(flow, Gtk.Box(spacing=6), True)
    mark(capsule, 'rate')
    mark(capsule, direction)
    reading(capsule, title)
    value = reading(capsule, '未采样', 'figure', True)
    value.set_xalign(1)
    rates.append(value)
day_label = reading(controls, kind='note')
share = add(controls, Gtk.ProgressBar())
share.get_accessible().set_name('上传占今日流量的比例')
day_row = add(controls, Gtk.Box(spacing=8, homogeneous=True))
day_values = [reading(day_row, expand=True) for _ in rates]
mark(day_values[0], 'upload')
mark(day_values[1], 'download')
add(controls, Gtk.Separator())
routing_head = add(controls, Gtk.Box(spacing=6))
mark(heading(routing_head, 'ROUTING'), 'policy')
routing = reading(routing_head, '路由模式', 'heading', True)
mark(routing, 'policy')
buttons(controls, modes, True).get_accessible().set_name('路由模式')
save_row = buttons(controls, save_modes)
buttons(controls, mode_actions)
mode_status = reading(controls, kind='note')
mode_status.get_accessible().set_role(Atk.Role.STATUSBAR)
add(controls, Gtk.Separator())
policy_head = add(controls, Gtk.Box(spacing=6))
mark(heading(policy_head, 'POLICY', '当前选择', True), 'policy')
buttons(policy_head, [('查看策略', 'POLICIES')])
policies = [reading(controls) for _ in range(3)]
for label in policies:
    label.set_ellipsize(Pango.EllipsizeMode.END)
    label.set_lines(1)
add(controls, Gtk.Separator())
heading(controls, 'TAKEOVER', '接管方式')
buttons(controls, choices, True).get_accessible().set_name('接管方式')
scope_note = reading(controls, kind='note')
takeover_note = reading(controls)
takeover_note.get_accessible().set_role(Atk.Role.STATUSBAR)
add(body, Gtk.Separator())
footer = buttons(body, [('连接', 'core'), ('打开主窗口', 'show')])
footer.set_border_width(12)
mark(keys['core'], 'primary')
body.show_all()
for widget in (share, day_row, save_row, takeover_note, *policies, keys['system-proxy'], keys['tun']):
    widget.hide()


def show_panel(_):
    display = panel.get_display()
    _, x, y = display.get_default_seat().get_pointer().get_position()
    area = display.get_monitor_at_point(x, y).get_workarea()
    scroll.set_max_content_height(max(160, area.height - 196))
    panel.show()
    panel.present()
    keys['show'].grab_focus()


# The desktop host draws the menu. Do not export profile names, policy choices,
# endpoint details or raw listener failures to the session bus.
def item(parent, label, action=None):
    entry = Gtk.MenuItem(label=label)
    parent.append(entry)
    if action:
        entry.connect('activate', send, action)
    return entry


def info(parent, label):
    entry = item(parent, label)
    entry.set_sensitive(False)
    return entry


status = info(menu, 'ClashNext')
item(menu, '快捷控制').connect('activate', show_panel)
flow_status = info(menu, '等待运行状态')
core_item = item(menu, '启停窗口本地核心', 'core')
core_item.set_sensitive(False)
menu.append(Gtk.SeparatorMenuItem())
mode_items = {key: item(menu, label + '模式', key) for label, key in modes}
saved_menu = Gtk.Menu()
item(menu, '路由模式偏好').set_submenu(saved_menu)
for label, key in save_modes + mode_actions:
    mode_items[key] = item(saved_menu, label, key)
for entry in mode_items.values():
    entry.set_sensitive(False)
saved_status = info(saved_menu, '等待运行状态')
takeover = Gtk.Menu()
item(menu, '接管方式').set_submenu(takeover)
takeover_items = {key: item(takeover, label, key) for label, key in choices}
for entry in takeover_items.values():
    entry.set_sensitive(False)
takeover_status = info(takeover, '等待运行状态')
pages = Gtk.Menu()
item(menu, '打开页面').set_submenu(pages)
page_list = []
item(menu, '显示主窗口', 'show')
menu.append(Gtk.SeparatorMenuItem())
service_status = info(menu, 'systemd / …')
start = item(menu, '启动用户服务', 'start')
stop = item(menu, '停止用户服务', 'stop')
start.set_sensitive(False)
stop.set_sensitive(False)
item(menu, '退出 ClashNext', 'quit')
menu.show_all()
takeover_items['system-proxy'].hide()
takeover_items['tun'].hide()
indicator.set_menu(menu)
indicator.set_status(Indicator.IndicatorStatus.ACTIVE)


def update_pages(routes):
    global page_list
    if routes == page_list:
        return
    page_list = routes
    for entry in pages.get_children():
        entry.destroy()
    previous = None
    for section, label, command in routes:
        if previous is not None and section != previous:
            pages.append(Gtk.SeparatorMenuItem())
        item(pages, label, command)
        previous = section
    pages.show_all()


def series(label, color, text, value=None):
    markup = f'<span foreground="{color}">■</span>  ' + GLib.markup_escape_text(text)
    if value is not None:
        markup += ' ' + quantity(value)
    if label.get_label() != markup:
        label.set_markup(markup)
        label.get_accessible().set_name(text if value is None else f'{text} {value}')


def update_readings(data, palette):
    for label, key in zip(rates, ('up', 'down')):
        mark(label, 'measured', data[key] is not None)
        set_text(label, data[key] + '/s' if data[key] is not None else '未采样')
    set_label(flow_status, f'↑ {rates[0].get_text()}   ↓ {rates[1].get_text()}')
    day = data['daily']
    day_row.set_visible(day is not None)
    share.set_visible(day is not None and day['share'] is not None)
    if day:
        # Keep the total and its unit together when the local range wraps.
        total = quantity(day['total'].replace(' ', '\u00a0'))
        set_markup(day_label, GLib.markup_escape_text(day['window']) + ' │\u00a0' + total)
        if day['share'] is not None:
            share.set_fraction(day['share'])
        series(day_values[0], palette[3], '上传', day['up'])
        series(day_values[1], palette[0], '下载', day['down'])
    else:
        set_markup(day_label, '今日流量未采样')
    for i, label in enumerate(policies):
        if i < len(data['choices']):
            slot, group, selected = data['choices'][i]
            text = group + '  ›  ' + (selected or '未选择')
            series(label, palette[slot], text)
            label.set_tooltip_text(text)
            label.show()
        elif i == 0:
            set_text(label, '没有可显示的策略组选择。')
            label.get_accessible().set_name(label.get_text())
            label.set_tooltip_text(None)
            label.show()
        else:
            label.hide()


verbs = {'未连接': '连接', '已连接': '断开连接', '连接失败': '重试连接', '正在连接': '正在连接…', '正在断开': '正在断开…'}
scopes = {
    '仅本地端口': '仅手动填写监听地址的应用经过 ClashNext。',
    '系统代理': '仅接管遵守系统代理设置的应用。断开时恢复原设置。',
    '增强模式': '增强模式（TUN）接管当前用户的 IPv4、IPv6 和直发 DNS；不含系统服务代查。',
    '系统代理未确认': '请检查桌面设置，选择仅本地端口重试恢复。',
    '等待增强模式回读': '尚未确认接管。选择仅本地端口可取消。',
    '正在退出增强模式': '等待服务确认已回收路由和 DNS。',
    '增强模式退出未确认': '请检查增强模式服务，选择仅本地端口重新核对。',
    '未接管': '本地端口未在监听，当前未接管。',
}


# The parent normally publishes each second. A stalled readback is not a
# disconnect, and must not authorize writes based on the previous sample.
expiry = None


def expired():
    global expiry
    expiry = None
    set_text(state, '状态未确认')
    mark(state, 'alert')
    set_markup(connection, '正在等待主窗口回读。下方为上次读数。')
    set_text(scope_note, '正在等待接管与阻断状态回读。')
    controls.set_sensitive(False)
    set_label(status, 'ClashNext / 等待主窗口回读')
    for entry in (flow_status, takeover_status, saved_status, service_status):
        set_label(entry, '状态未确认')
    for entry in (core_item, keys['core'], start, stop, *mode_items.values(), *takeover_items.values()):
        entry.set_sensitive(False)
    return False


def update(data):
    global tun_session, core_action, expiry
    if expiry is not None:
        GLib.source_remove(expiry)
    expiry = GLib.timeout_add_seconds(6, expired)
    controls.set_sensitive(True)
    tun_session = data['tun_session']
    core_action = 'disconnect' if data['running'] else 'connect'
    mark(panel, 'dark', data['dark'])
    name, scope = data['state'], data['scope']
    blocked = data['blocked']
    reading_name = data['guard'] if blocked else name
    set_text(state, reading_name + '  │  ' + scope)
    mark(state, 'alert', blocked or name == '连接失败' or scope in ('系统代理未确认', '增强模式退出未确认'))
    address, sep, note = data['listener'].partition(' · ')
    if sep and ':' in address:
        set_markup(connection, '<span font_family="monospace">' + GLib.markup_escape_text(address) + '</span>'
                   + sep + GLib.markup_escape_text(note))
    else:
        set_markup(connection, GLib.markup_escape_text(data['listener']))
    set_label(status, 'ClashNext / ' + reading_name + ' / ' + scope + ' / ' + mode_names[data['mode']])
    set_label(service_status, 'systemd / ' + data['service'])
    start.set_sensitive(data['can_start_service'])
    stop.set_sensitive(data['can_stop_service'])
    update_pages(data['pages'])
    update_readings(data['readings'], colors[data['dark']])
    action = '临时切换' if tun_session else '保存并应用'
    set_text(routing, '路由模式 / ' + action)
    save_row.set_visible(tun_session)
    summary = '已保存 / ' + mode_names.get(data['saved_mode'], data['saved_mode'])
    if data['mode_note']:
        summary += '   ' + data['mode_note']
    set_text(mode_status, summary)
    set_label(saved_status, summary)
    for key, entry in mode_items.items():
        enabled = data['can_save_mode'] and (key != 'undo-mode' or data['can_undo_mode'])
        keys[key].set_sensitive(enabled)
        entry.set_sensitive(enabled)
    for label, key in modes + choices:
        selected = key == data['mode'] or label == scope
        mark(keys[key], 'current', selected)
        text = ('✓ ' if selected else '') + label
        set_label(keys[key], text)
        keys[key].get_accessible().set_name(('当前' if selected else '') + label)
        if key in mode_items:
            set_label(mode_items[key], action + ' / ' + text + '模式')
        else:
            entry = takeover_items[key]
            set_label(entry, text + ('' if key == 'local-port' else '…'))
            offered = key == 'local-port' or data['offers_tun' if key == 'tun' else 'offers_proxy']
            for widget in (entry, keys[key]):
                widget.set_visible(offered)
                widget.set_sensitive(data[key])
    set_text(scope_note, '偏好：' + data['preference'] + '（不自动启用） │ ' + data['guard'] + '\n' + scopes[scope])
    set_text(takeover_note, data['takeover_note'])
    takeover_note.set_visible(bool(data['takeover_note']))
    set_label(takeover_status, (data['takeover_note'] or scope) + ' / ' + data['guard'])
    verb = verbs[name]
    set_label(core_item, '启停窗口本地核心 / ' + verb)
    core_item.set_sensitive(data['can_toggle'])
    set_text(pill_labels['core'], verb)
    keys['core'].get_accessible().set_name(verb)
    keys['core'].set_sensitive(data['can_toggle'])
    keys['core'].get_accessible().set_description(reading_name + '，' + scope)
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
