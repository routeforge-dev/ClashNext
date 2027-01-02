use std::borrow::Cow;
use std::sync::LazyLock;

use iced::advanced::renderer::{self, Renderer as _};
use iced::advanced::widget::{operation, tree, Tree};
use iced::advanced::{layout, Clipboard, Layout, Shell, Widget};
use iced::keyboard::{self, key::Named, Key};
use iced::widget::{column, container, text as label, text_input, Column, Space, Text, TextInput};
use iced::{
    color, event, mouse, touch, Border, Color, Element, Event, Font, Length, Point, Rectangle,
    Renderer, Size, Theme,
};

use super::{Message, Page};

pub(super) const ON_SIGNAL: Color = color!(0x161616);
pub(super) const COMMAND_INK: Color = color!(0xECEDEF);
const CUT: u16 = 5;

pub(super) struct Palette {
    pub command: Color,
    pub signal: Color,
    pub paper: Color,
    pub panel: Color,
    pub ink: Color,
    pub quiet: Color,
    pub rule: Color,
    pub chip: Color,
    pub data: [Color; 8],
}

const LIGHT: Palette = Palette {
    command: color!(0x33353D),
    signal: color!(0xE5DF19),
    paper: color!(0xF6F5F0),
    panel: color!(0xFFFFFF),
    ink: color!(0x1E2027),
    quiet: color!(0x5E5A60),
    rule: color!(0xCFCCC0),
    chip: color!(0xECEAE2),
    data: [color!(0x1A9A9F), color!(0xD2367A), color!(0xD9701A), color!(0x3E7BFA),
        color!(0x2E9E68), color!(0x8457F0), color!(0xA88540), color!(0x6E7A88)],
};
const DARK: Palette = Palette {
    command: color!(0x2C2F3B),
    signal: color!(0xD6D119),
    paper: color!(0x15161C),
    panel: color!(0x1D1F27),
    ink: color!(0xECEDEF),
    quiet: color!(0xA9ADB8),
    rule: color!(0x3A3E4C),
    chip: color!(0x262935),
    data: [color!(0x2EC4C9), color!(0xE64A8C), color!(0xFF8A2A), color!(0x5A8CFF),
        color!(0x5BD69A), color!(0x9B6BFF), color!(0xC9A86A), color!(0x7D8A99)],
};

// fontdb selects the typographic family (name ID 16), not the legacy 55W full name.
pub(super) const CJK: Font = Font::with_name("HYTangMeiRen");
pub(super) const DISPLAY: Font = Font {
    weight: iced::font::Weight::ExtraBold,
    ..Font::with_name("Saira")
};

static LIGHT_THEME: LazyLock<Theme> = LazyLock::new(|| make_theme("Endfield Light", &LIGHT));
static DARK_THEME: LazyLock<Theme> = LazyLock::new(|| make_theme("Endfield Dark", &DARK));
// Canvas icons receive the theme but not the inherited text style. Supply the
// same high-contrast foreground to icons and captions on a highlighted plate.
static SIGNAL_THEME: LazyLock<Theme> = LazyLock::new(|| make_theme("Endfield Signal", &Palette {
    ink: ON_SIGNAL, ..LIGHT
}));

pub(super) const UPLOAD: Color = color!(0xFFAA65);
pub(super) const DOWNLOAD: Color = color!(0x56D5D8);
const ORANGE: Color = color!(0x954409);
const TEAL: Color = color!(0x006C71);

pub(super) fn upload(value: Text<'_>) -> Text<'_> {
    value.style(|theme| label::Style { color: Some(if palette(theme).paper == DARK.paper { UPLOAD } else { ORANGE }) })
}

pub(super) fn download(value: Text<'_>) -> Text<'_> {
    value.style(|theme| label::Style { color: Some(if palette(theme).paper == DARK.paper { DOWNLOAD } else { TEAL }) })
}

impl Page {
    // Label inks are distinct from the series colours used for charts and swatches.
    pub(super) fn ink(self, theme: &Theme) -> Color {
        let colors = theme.palette();
        if colors.text == ON_SIGNAL { return ON_SIGNAL; }
        let (light, dark) = match self {
            Self::Routing => (color!(0x2256AE), color!(0x90B5FF)),
            Self::Status | Self::Connections | Self::Traffic => (TEAL, DOWNLOAD),
            Self::Rules | Self::Rewrite => (ORANGE, UPLOAD),
            Self::Dns | Self::Mitm | Self::Capture => (color!(0x9E2058), color!(0xFF85B7)),
            Self::Nodes | Self::Speed | Self::Tests => (color!(0x176843), color!(0x78DEAD)),
            Self::Profile | Self::Subscriptions => (color!(0x633DA9), color!(0xBEA3FF)),
            Self::Advanced => (color!(0x795818), color!(0xE0BE82)),
            Self::Network | Self::Diagnostics | Self::Settings => (color!(0x445668), color!(0xB0C0D0)),
        };
        if colors.background == DARK.paper { dark } else { light }
    }

    pub(super) fn tint<'a>(self, value: Text<'a>) -> Text<'a> {
        value.style(move |theme| label::Style { color: Some(self.ink(theme)) })
    }

    pub(super) fn heading<'a>(self, english: &str, chinese: &'a str, size: u16) -> Column<'a, Message> {
        column![self.tint(eyebrow(english)), self.tint(title(chinese, size))].spacing(3)
    }
}

fn make_theme(name: &str, p: &Palette) -> Theme {
    Theme::custom(
        name.to_owned(),
        iced::theme::Palette {
            background: p.paper,
            text: p.ink,
            primary: p.ink,
            success: p.ink,
            danger: p.ink,
        },
    )
}

pub(super) fn theme(dark: bool) -> Theme {
    if dark {
        (*DARK_THEME).clone()
    } else {
        (*LIGHT_THEME).clone()
    }
}

pub(super) fn palette(theme: &Theme) -> &'static Palette {
    if theme.palette().background == DARK.paper {
        &DARK
    } else {
        &LIGHT
    }
}

pub(super) fn surface(theme: &Theme) -> container::Style {
    let p = palette(theme);
    container::Style {
        background: Some(p.paper.into()),
        text_color: Some(p.ink),
        ..Default::default()
    }
}

pub(super) fn command(theme: &Theme) -> container::Style {
    container::Style {
        background: Some(palette(theme).command.into()),
        text_color: Some(COMMAND_INK),
        ..Default::default()
    }
}

pub(super) fn text<'a>(value: impl label::IntoFragment<'a>) -> Text<'a> {
    // The bundled face covers common Chinese, not every profile name or symbol.
    label(value).shaping(label::Shaping::Advanced)
}

pub(super) fn title<'a>(value: impl Into<Cow<'a, str>>, size: u16) -> Text<'a> {
    // Names and controls use the same 55W face in both scripts. cosmic-text
    // requires its exact weight (400) to avoid switching to a system font.
    text(value.into()).font(CJK).size(size)
}

pub(super) fn caption<'a>(value: impl Into<Cow<'a, str>>) -> Text<'a> {
    text(value.into()).size(13).style(|theme| label::Style {
        color: Some(palette(theme).quiet),
    })
}

pub(super) fn figure<'a>(value: impl Into<Cow<'a, str>>) -> Text<'a> {
    let value = value.into();
    // A missing measurement can be a Chinese status instead of a number.
    let font = if value.is_ascii() { DISPLAY } else { CJK };
    text(value).font(font).size(15)
}

fn eyebrow(value: &str) -> Text<'static> {
    text(format!("// {value}")).font(DISPLAY).size(12)
}

pub(super) fn heading<'a>(english: &str, chinese: &'a str, size: u16) -> Column<'a, Message> {
    column![Page::Status.tint(eyebrow(english)), title(chinese, size)].spacing(3)
}

pub(super) fn rule<'a>() -> Element<'a, Message> {
    container(Space::new(Length::Fill, 1))
        .style(|theme| container::Style {
            background: Some(palette(theme).rule.into()),
            ..Default::default()
        })
        .into()
}

pub(super) fn board(theme: &Theme) -> container::Style {
    let p = palette(theme);
    container::Style {
        background: Some(p.panel.into()),
        text_color: Some(p.ink),
        border: Border::default().color(p.rule).width(1),
        ..Default::default()
    }
}

pub(super) fn tab<'a>() -> Element<'a, Message> {
    container(Space::new(88, 4)).style(|theme| container::Style {
        background: Some(palette(theme).ink.into()),
        ..Default::default()
    }).into()
}

pub(super) fn panel<'a>(content: Column<'a, Message>) -> Element<'a, Message> {
    container(column![tab(), container(content.spacing(10)).padding([12, 16]).width(Length::Fill)])
        .width(Length::Fill).style(board).into()
}

pub(super) fn record<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    column![
        rule(),
        container(content).width(Length::Fill).padding([8, 0])
    ]
    .into()
}

pub(super) fn empty<'a>(value: &'static str) -> Element<'a, Message> {
    container(caption(value))
        .padding([12, 10])
        .width(Length::Fill)
        .style(|theme| container::Style {
            background: Some(palette(theme).paper.into()),
            ..Default::default()
        })
        .into()
}

pub(super) fn input<'a>(placeholder: &str, value: &str) -> TextInput<'a, Message> {
    text_input(placeholder, value)
        .padding(10)
        .size(15)
        .style(|theme, status| {
            let p = palette(theme);
            let focused = matches!(status, text_input::Status::Focused { .. });
            text_input::Style {
                background: p.paper.into(),
                border: Border::default()
                    .width(if focused { 2.0 } else { 1.0 })
                    .color(if focused { p.ink } else { p.quiet }),
                icon: p.quiet,
                placeholder: p.quiet,
                value: p.ink,
                selection: p.chip,
            }
        })
}

pub(super) fn code_input<'a>(placeholder: &str, value: &str) -> TextInput<'a, Message> {
    input(placeholder, value).font(if value.is_empty() { CJK } else { Font::MONOSPACE })
}

pub(super) fn with_submit<'a>(
    field: TextInput<'a, Message>,
    submit: Option<Message>,
) -> TextInput<'a, Message> {
    match submit {
        Some(message) => field.on_submit(message),
        None => field,
    }
}

#[derive(Clone, Copy)]
pub(super) enum Tone {
    Primary,
    Panel,
    PanelChoice(bool),
    Range(bool),
    Period(bool),
    Destination(bool),
    ViewTab(bool),
    Bank(bool),
    Node { selected: bool, tint: Option<usize> },
    Switch,
    Dock(bool),
    Tool(bool, Option<&'static str>),
    Flat,
}

impl Tone {
    fn colors(self, theme: &Theme, enabled: bool) -> (Color, Color, Color) {
        let p = palette(theme);
        match self {
            Self::Destination(false) | Self::Bank(_) | Self::Flat | Self::Period(_) => (p.panel, p.ink, p.ink),
            Self::Node { tint, .. } => (tint.map_or(p.panel, |slot| mix(p.panel, p.data[slot], 0.24)), p.ink, p.ink),
            Self::Tool(false, _) | Self::Dock(false) => (p.command, COMMAND_INK, COMMAND_INK),
            Self::Dock(true) => (COMMAND_INK, p.command, p.command),
            Self::Destination(true) | Self::Tool(true, _) | Self::Switch | Self::Primary | Self::Range(true) |
                Self::ViewTab(true) if enabled => (p.signal, ON_SIGNAL, ON_SIGNAL),
            Self::ViewTab(false) => (p.paper, p.ink, p.ink),
            Self::PanelChoice(true) if enabled => (p.ink, p.paper, p.ink),
            _ => (p.chip, if enabled { p.ink } else { p.quiet }, p.ink),
        }
    }
}

pub(super) fn action<'a>(
    label: impl Into<Cow<'a, str>>,
    tone: Tone,
    on_press: Option<Message>,
) -> Element<'a, Message> {
    press(title(label, 14), tone, on_press, Length::Shrink, 44)
}

pub(super) fn segment(label: &'static str, selected: bool, message: Option<Message>, dock: bool) -> Element<'static, Message> {
    if dock {
        press(title(label, 13), Tone::Dock(selected), message, Length::Shrink, 36)
    } else {
        action(label, Tone::PanelChoice(selected), message)
    }
}

pub(super) fn press<'a>(label: impl Into<Element<'a, Message>>, tone: Tone, on_press: Option<Message>,
    width: Length, height: u16) -> Element<'a, Message> {
    Element::new(Pressable { label: label.into(), tone, on_press, width, height })
}

struct Pressable<'a> {
    label: Element<'a, Message>,
    tone: Tone,
    on_press: Option<Message>,
    width: Length,
    height: u16,
}

#[derive(Default)]
struct PressState {
    focused: bool,
    key_down: bool,
    mouse_down: bool,
    finger: Option<touch::Finger>,
}

impl operation::Focusable for PressState {
    fn is_focused(&self) -> bool {
        self.focused
    }
    fn focus(&mut self) {
        self.focused = true;
    }
    fn unfocus(&mut self) {
        self.focused = false;
        self.key_down = false;
    }
}

impl Widget<Message, Theme, Renderer> for Pressable<'_> {
    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<PressState>()
    }
    fn state(&self) -> tree::State {
        tree::State::new(PressState::default())
    }
    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.label)]
    }
    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.label));
        if self.on_press.is_none() {
            *tree.state.downcast_mut::<PressState>() = PressState::default();
        }
    }
    fn size(&self) -> Size<Length> {
        // A wrapped node name may need more than the nominal tile height.
        let height = if matches!(self.tone, Tone::Node { .. }) { Length::Shrink }
            else { Length::Fixed(f32::from(self.height)) };
        Size::new(self.width, height)
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        let height = self.size().height;
        let limits = limits.width(self.width).height(height);
        let inset = match self.tone {
            Tone::Bank(_) => 19.0,
            Tone::Period(_) => 2.0,
            Tone::Destination(_) | Tone::Dock(_) => 10.0,
            Tone::ViewTab(_) => 12.0,
            Tone::Tool(..) | Tone::Flat | Tone::Node { .. } => 6.0,
            Tone::Switch => 46.0,
            Tone::Panel | Tone::Primary => 23.0,
            _ => 14.0,
        };
        let padding = Size::new(inset * 2.0, 8.0);
        let child = self.label.as_widget().layout(
            &mut tree.children[0],
            renderer,
            &limits.shrink(padding).loose(),
        );
        let size = limits.resolve(
            self.width,
            height,
            Size::new(
                child.size().width + padding.width,
                (child.size().height + padding.height).max(f32::from(self.height)),
            ),
        );
        let top = (size.height - child.size().height) / 2.0;
        let left = match self.tone {
            Tone::Switch => size.width - child.size().width - inset,
            Tone::Panel | Tone::Primary => 16.0,
            _ => inset,
        };
        layout::Node::with_children(size, vec![child.move_to(Point::new(left, top))])
    }

    fn operate(
        &self,
        tree: &mut Tree,
        _: Layout<'_>,
        _: &Renderer,
        operation: &mut dyn operation::Operation,
    ) {
        if self.on_press.is_some() {
            operation.focusable(tree.state.downcast_mut::<PressState>(), None);
        }
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        _: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let state = tree.state.downcast_ref::<PressState>();
        let enabled = self.on_press.is_some();
        let (mut fill, mut text_color, mut focus) = self.tone.colors(theme, enabled);
        let highlighted = enabled && match self.tone {
            Tone::Destination(_) => state.focused,
            Tone::Bank(_) | Tone::Flat | Tone::Range(_) => state.focused || cursor.is_over(bounds),
            _ => false,
        };
        if highlighted {
            fill = palette(theme).signal;
            text_color = ON_SIGNAL;
            focus = ON_SIGNAL;
        }
        if enabled {
            let down = state.mouse_down || state.key_down || state.finger.is_some();
            let shade = if down {
                0.18
            } else if cursor.is_over(bounds) {
                0.08
            } else {
                0.0
            };
            fill = mix(fill, text_color, shade);
        }
        let focused = state.focused && enabled;
        match self.tone {
            Tone::Bank(reverse) => {
                if highlighted { paint_bank(renderer, bounds, reverse, focus); }
                let inset = if !highlighted { 0.0 } else if focused { 3.0 } else { 2.0 };
                let area = Rectangle { x: bounds.x + inset, y: bounds.y + inset,
                    width: bounds.width - 2.0 * inset, height: bounds.height - 2.0 * inset };
                paint_bank(renderer, area, reverse, fill);
            }
            Tone::Panel | Tone::Primary => {
                let edge = if focused { 3.0 } else if matches!(self.tone, Tone::Primary) { 1.5 } else { 1.0 };
                let line = if focused || matches!(self.tone, Tone::Primary) { focus } else { palette(theme).rule };
                plate(renderer, bounds, fill, 24.0, line, edge);
                let x = bounds.x + bounds.width - 15.0;
                let y = bounds.center_y();
                plate(renderer, Rectangle { x: x-7.0, y: y-7.0, width: 14.0, height: 14.0 }, fill, 7.0, text_color, 1.5);
                plate(renderer, Rectangle { x: x-3.0, y: y-3.0, width: 6.0, height: 6.0 }, text_color, 3.0, text_color, 0.0);
            }
            Tone::Switch => {
                plate(renderer, bounds, fill, 28.0, focus, if focused { 4.0 } else { 1.6 });
                let y = bounds.center_y();
                let x = bounds.x + bounds.width - 23.0;
                plate(renderer, Rectangle { x: x - 12.0, y: y - 12.0, width: 24.0, height: 24.0 },
                    fill, 12.0, text_color, 2.0);
                plate(renderer, Rectangle { x: x - 5.0, y: y - 5.0, width: 10.0, height: 10.0 },
                    text_color, 5.0, text_color, 0.0);
                let to = layout.children().next().unwrap().bounds().x;
                plate(renderer, Rectangle { x: bounds.x + 16.0, y, width: (to - bounds.x - 26.0).max(0.0), height: 1.0 },
                    mix(fill, text_color, 0.35), 0.0, text_color, 0.0);
            }
            Tone::ViewTab(selected) | Tone::Destination(selected) | Tone::Tool(selected, _) | Tone::Dock(selected) => {
                let signal = highlighted || (selected && !matches!(self.tone, Tone::Dock(_)));
                // Keep the full rail hit target. Inset only the visible plate so
                // the hard shadow does not cross the divider into the page.
                let bounds = if matches!(self.tone, Tone::Destination(_)) && signal {
                    Rectangle { x: bounds.x + 4.0, width: bounds.width - 10.0, ..bounds }
                } else { bounds };
                if signal {
                    let shadow = Rectangle { x: bounds.x + 2.0, y: bounds.y + 2.0, ..bounds };
                    plate(renderer, shadow, ON_SIGNAL, 0.0, ON_SIGNAL, 0.0);
                }
                let edge = if focused { 3.0 } else if signal { 1.5 }
                    else if matches!(self.tone, Tone::Dock(_)) { 0.8 } else { 0.0 };
                let stroke = if signal || focused { focus } else { mix(fill, text_color, 0.20) };
                plate(renderer, bounds, fill, 0.0, stroke, edge);
                if matches!(self.tone, Tone::ViewTab(_)) && (focused || cursor.is_over(bounds)) {
                    // The heading can end on a fractional pixel. Snap the
                    // underline to keep two full-contrast rows below the label.
                    plate(renderer, Rectangle { x: (bounds.x + 5.0).round(), y: (bounds.y + bounds.height - 5.0).round(),
                        width: (bounds.width - 10.0).max(0.0).round(), height: 2.0 }, focus, 0.0, focus, 0.0);
                }
                if signal {
                    for i in 0..6 {
                        for j in 0..32 {
                            let x = bounds.x + bounds.width - 3.0 - (i * 5 + j / 2) as f32;
                            if x <= bounds.x + 2.0 { break; }
                            plate(renderer, Rectangle { x, y: bounds.y + 2.0 + j as f32, width: 1.0, height: 1.0 },
                                mix(fill, ON_SIGNAL, 0.13), 0.0, focus, 0.0);
                        }
                    }
                }
            }
            Tone::Period(selected) => {
                let edge = if focused { 3.0 } else if selected { 2.0 } else { 0.0 };
                plate(renderer, bounds, fill, 0.0, focus, edge);
            }
            Tone::Node { selected, .. } => {
                let edge = if focused { 3.0 } else if cursor.is_over(bounds) { 2.0 } else { 0.0 };
                plate(renderer, bounds, fill, 0.0, focus, edge);
                if selected {
                    for (x, dx) in [(bounds.x, 0.0), (bounds.x + bounds.width - 12.0, 10.0)] {
                        for (y, dy) in [(bounds.y, 0.0), (bounds.y + bounds.height - 12.0, 10.0)] {
                            plate(renderer, Rectangle { x, y: y + dy, width: 12.0, height: 2.0 }, focus, 0.0, focus, 0.0);
                            plate(renderer, Rectangle { x: x + dx, y, width: 2.0, height: 12.0 }, focus, 0.0, focus, 0.0);
                        }
                    }
                }
            }
            Tone::Flat => plate(renderer, bounds, fill, 0.0, focus, if focused { 3.0 } else if highlighted { 1.5 } else { 0.0 }),
            _ if focused || matches!(self.tone, Tone::Range(true)) => {
                let edge = if focused { 2.0 } else { 1.5 };
                paint_cut(renderer, bounds, focus);
                paint_cut(renderer, Rectangle {
                    x: bounds.x + edge, y: bounds.y + edge,
                    width: bounds.width - 2.0 * edge, height: bounds.height - 2.0 * edge,
                }, fill);
            }
            _ => paint_cut(renderer, bounds, fill),
        }
        if enabled && bounds.width >= 36.0 && bounds.height >= 24.0
            && matches!(self.tone, Tone::PanelChoice(true) | Tone::Range(true))
        {
            let inner = Rectangle {
                x: bounds.x + 3.0, y: bounds.y + 3.0,
                width: bounds.width - 6.0, height: bounds.height - 6.0,
            };
            paint_cut(renderer, inner, mix(fill, text_color, 0.72));
            paint_cut(renderer, Rectangle {
                x: inner.x + 1.0, y: inner.y + 1.0,
                width: inner.width - 2.0, height: inner.height - 2.0,
            }, fill);
            for k in 0..3 {
                for row in 0..5 {
                    let dot = Rectangle {
                        x: bounds.x + bounds.width - 7.0 - (k * 4 + row) as f32,
                        y: bounds.y + 5.0 + row as f32, width: 1.5, height: 1.0,
                    };
                    renderer.fill_quad(renderer::Quad { bounds: dot, border: Border::default(),
                        shadow: iced::Shadow::default() }, mix(fill, text_color, 0.30));
                }
            }
        }
        if let Tone::Tool(_, Some(name)) = self.tone {
            if focused || cursor.is_over(bounds) {
                // A pointer-only tooltip would leave keyboard users guessing the abbreviation.
                let hint = Rectangle { x: bounds.center_x() - 19.0, y: bounds.y - 36.0, width: 38.0, height: 26.0 };
                // The scrollable body is a separate layer above the dock's base
                // layer. Its last row must not paint over the tool's full name.
                renderer.with_layer(hint, |renderer| {
                    plate(renderer, hint, palette(theme).command, 0.0, COMMAND_INK, 1.0);
                    iced::advanced::text::Renderer::fill_text(renderer, iced::advanced::text::Text {
                        content: name.to_owned(), bounds: hint.size(), size: 12.into(), font: CJK,
                        line_height: Default::default(), shaping: label::Shaping::Advanced, wrapping: Default::default(),
                        horizontal_alignment: iced::alignment::Horizontal::Center,
                        vertical_alignment: iced::alignment::Vertical::Center,
                    }, hint.center(), COMMAND_INK, hint);
                });
            }
        }
        self.label.as_widget().draw(
            &tree.children[0],
            renderer,
            if text_color == ON_SIGNAL { &SIGNAL_THEME } else { theme },
            &renderer::Style { text_color },
            layout.children().next().unwrap(),
            cursor,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        _: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        _: &Renderer,
    ) -> mouse::Interaction {
        if self.on_press.is_some() && cursor.is_over(layout.bounds()) && cursor.is_over(*viewport) {
            mouse::Interaction::Pointer
        } else {
            mouse::Interaction::default()
        }
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        _: &Renderer,
        _: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) -> event::Status {
        let Some(message) = &self.on_press else {
            return event::Status::Ignored;
        };
        let state = tree.state.downcast_mut::<PressState>();
        let bounds = layout.bounds();
        let hovered = cursor.is_over(bounds) && cursor.is_over(*viewport);
        let activate = match event {
            Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left)) if hovered => {
                state.mouse_down = true;
                false
            }
            Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left)) if state.mouse_down => {
                state.mouse_down = false;
                hovered
            }
            Event::Touch(touch::Event::FingerPressed { id, position })
                if bounds.contains(position) && viewport.contains(position) =>
            {
                state.finger = Some(id);
                false
            }
            Event::Touch(touch::Event::FingerLifted { id, position })
                if state.finger == Some(id) =>
            {
                state.finger = None;
                bounds.contains(position) && viewport.contains(position)
            }
            Event::Touch(touch::Event::FingerLost { id, .. }) if state.finger == Some(id) => {
                state.finger = None;
                false
            }
            Event::Keyboard(keyboard::Event::KeyPressed {
                key: Key::Named(Named::Enter | Named::Space),
                ..
            }) if state.focused => {
                state.key_down = true;
                false
            }
            Event::Keyboard(keyboard::Event::KeyReleased {
                key: Key::Named(Named::Enter | Named::Space),
                ..
            }) if state.key_down => {
                state.key_down = false;
                state.focused
            }
            _ => return event::Status::Ignored,
        };
        if activate {
            shell.publish(message.clone());
        }
        event::Status::Captured
    }
}

fn mix(a: Color, b: Color, amount: f32) -> Color {
    Color::from_rgb(
        a.r + (b.r - a.r) * amount,
        a.g + (b.g - a.g) * amount,
        a.b + (b.b - a.b) * amount,
    )
}

fn plate(renderer: &mut Renderer, bounds: Rectangle, fill: Color, radius: f32, stroke: Color, width: f32) {
    renderer.fill_quad(renderer::Quad {
        bounds, border: Border::default().rounded(radius).width(width).color(stroke),
        shadow: iced::Shadow::default(),
    }, fill);
}

fn paint_bank(renderer: &mut Renderer, bounds: Rectangle, reverse: bool, fill: Color) {
    // The preceding text can end on a fractional pixel. Overlapping two
    // antialiased half-rows leaves the paper showing through the whole plate.
    let top = bounds.y.round();
    let slant = 16.0;
    for i in 0..bounds.height as u16 {
        let offset = slant * f32::from(i) / bounds.height;
        let x = bounds.x + if reverse { offset } else { slant - offset };
        plate(renderer, Rectangle { x, y: top + f32::from(i), width: bounds.width - slant, height: 1.0 },
            fill, 0.0, fill, 0.0);
    }
}

fn paint_cut(renderer: &mut Renderer, bounds: Rectangle, fill: Color) {
    let cut = CUT.min(bounds.width as u16).min(bounds.height as u16);
    let upper = bounds.height - f32::from(cut);
    let quad = |renderer: &mut Renderer, bounds| {
        renderer.fill_quad(
            renderer::Quad {
                bounds,
                border: Border::default(),
                shadow: iced::Shadow::default(),
            },
            fill,
        )
    };
    quad(
        renderer,
        Rectangle {
            height: upper,
            ..bounds
        },
    );
    // One logical pixel per step keeps the diagonal crisp in the software renderer.
    for step in 1..=cut {
        quad(
            renderer,
            Rectangle {
                x: bounds.x,
                y: bounds.y + upper + f32::from(step - 1),
                width: bounds.width - f32::from(step),
                height: 1.0,
            },
        );
    }
}
