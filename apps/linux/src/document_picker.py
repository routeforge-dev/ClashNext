"""Return one local selection on the private pipe; never read or save it here."""
import sys
import gi

gi.require_version('Gtk', '3.0')
from gi.repository import Gtk

Gtk.Settings.get_default().set_property('gtk-recent-files-enabled', False)
save = sys.argv[1] == 'save'
chooser = Gtk.FileChooserDialog(
    title='选择新文件' if save else '选择本地文件',
    action=Gtk.FileChooserAction.SAVE if save else Gtk.FileChooserAction.OPEN,
    local_only=True, select_multiple=False, create_folders=False,
)
chooser.add_buttons('取消', Gtk.ResponseType.CANCEL, '选择', Gtk.ResponseType.ACCEPT)
chooser.set_default_response(Gtk.ResponseType.ACCEPT)
if chooser.run() == Gtk.ResponseType.ACCEPT:
    path = chooser.get_filename()
    if path:
        sys.stdout.buffer.write(path.encode('utf-8'))
chooser.destroy()
