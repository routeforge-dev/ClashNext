//! Native equivalents of sidebarHTML's 24-unit line icons and EFdial.drawRing's
//! 200-unit exit instrument. The graduations are a scale, never sample marks.
use super::{ui, Message, Page};
use iced::{mouse, Color, Element, Length, Point, Rectangle, Renderer, Theme};
use iced::widget::canvas::{Canvas, Frame, Geometry, Path, Program, Stroke};
use std::f32::consts::TAU;

// iced_tiny_skia 0.13.0 compares group clips with screen-space damage but
// receives canvas-local clips. Off-origin icons and whole dial layers vanish
// on repaint. Let the enclosing scroll layer clip our bounded paths instead.
fn finish(frame: Frame) -> Vec<Geometry> {
    let size = frame.size();
    let mut geometry = frame.into_geometry();
    if let iced_tiny_skia::Geometry::Live { clip_bounds, text, .. } = &mut geometry {
        *clip_bounds = Rectangle::INFINITE;
        // Canvas text is cached with infinite dimensions. Centering it gives
        // -inf origins and NaN damage centers, breaking iced's sort on redraw.
        for item in text {
            if let iced::advanced::graphics::Text::Cached { bounds, .. } = item {
                bounds.width = size.width;
                bounds.height = size.height;
            }
        }
    }
    vec![geometry]
}

pub(super) fn wordmark() -> Element<'static, Message> {
    // Both weights, including the open counters of 控制台, are in the glyphs.
    let heading = ui::text("工业\n控制台")
        .font(iced::Font::with_name("ClashNext Display"))
        .size(44)
        .line_height(iced::advanced::text::LineHeight::Relative(1.0));
    iced::widget::container(heading).width(136).height(94)
        .padding(iced::Padding { left: 3.0, ..Default::default() }).into()
}

struct Seal;

pub(super) fn seal() -> Element<'static, Message> {
    Canvas::new(Seal).width(42).height(33).into()
}

impl Program<Message> for Seal {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            _: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let size = iced::Size::new(40.0, 31.0);
        frame.fill_rectangle(Point::new(2.0, 2.0), size, ui::ON_SIGNAL);
        frame.fill_rectangle(Point::ORIGIN, size, ui::ON_SIGNAL);
        frame.fill_rectangle(Point::new(1.5, 1.5), iced::Size::new(37.0, 28.0), ui::palette(theme).signal);
        frame.fill_text(iced::widget::canvas::Text {
            content: "CN".into(), position: Point::new(20.0, 15.5), font: ui::DISPLAY,
            size: 19.0.into(), color: ui::ON_SIGNAL,
            horizontal_alignment: iced::alignment::Horizontal::Center,
            vertical_alignment: iced::alignment::Vertical::Center,
            shaping: iced::widget::text::Shaping::Advanced, ..Default::default()
        });
        finish(frame)
    }
}

struct Icon(Page);

pub(super) fn icon(page: Page, size: u16) -> Element<'static, Message> {
    Canvas::new(Icon(page)).width(size).height(size).into()
}

impl Program<Message> for Icon {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            _: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let scale = bounds.width / 24.0;
        let ink = self.0.ink(theme);
        let point = |x: u8, y: u8| Point::new(x as f32 * scale, y as f32 * scale);
        let lines: &[&[(u8, u8)]] = match self.0 {
            Page::Status => &[
                &[(3,3),(10,3),(10,10),(3,10),(3,3)], &[(14,3),(21,3),(21,10),(14,10),(14,3)],
                &[(3,14),(10,14),(10,21),(3,21),(3,14)], &[(14,14),(21,14),(21,21),(14,21),(14,14)]],
            Page::Connections => &[&[(3,7),(21,7),(17,3)], &[(21,17),(3,17),(7,21)]],
            Page::Traffic => &[&[(3,20),(21,20)], &[(6,16),(6,11)], &[(12,16),(12,3)], &[(18,16),(18,7)]],
            Page::Routing => &[&[(4,21),(4,10),(11,3)], &[(4,10),(11,17)], &[(6,3),(11,3),(11,8)],
                &[(6,17),(11,17),(11,12)], &[(15,4),(21,4)], &[(15,17),(21,17)]],
            Page::Rules => &[&[(3,6),(5,8),(9,3)], &[(3,16),(5,18),(9,13)], &[(12,6),(21,6)], &[(12,16),(21,16)]],
            Page::Dns => &[&[(2,12),(22,12)], &[(12,2),(9,6),(8,12),(9,18),(12,22),(15,18),(16,12),(15,6),(12,2)]],
            Page::Profile => &[&[(4,2),(15,2),(20,7),(20,22),(4,22),(4,2)], &[(8,11),(16,11)], &[(8,16),(14,16)]],
            Page::Subscriptions => &[&[(3,4),(9,5),(15,9),(19,15),(20,21)], &[(3,10),(8,11),(12,15),(14,21)], &[(4,17),(7,17),(7,20),(4,20),(4,17)]],
            Page::Nodes => &[&[(9,2),(15,2),(15,8),(9,8),(9,2)], &[(2,16),(8,16),(8,22),(2,22),(2,16)],
                &[(16,16),(22,16),(22,22),(16,22),(16,16)], &[(12,8),(12,12)], &[(5,16),(5,12),(19,12),(19,16)]],
            Page::Advanced => &[&[(3,12),(21,12)], &[(12,3),(12,21)]],
            Page::Speed => &[&[(3,18),(2,14),(3,9),(6,6),(9,4),(15,4),(18,6),(21,9),(22,14),(21,18),(3,18)], &[(12,15),(17,8)]],
            Page::Tests => &[&[(8,3),(16,3)], &[(10,3),(10,10),(4,20),(20,20),(14,10),(14,3)], &[(8,14),(16,14)]],
            Page::Capture => &[&[(3,9),(3,3),(9,3)], &[(15,3),(21,3),(21,9)], &[(3,15),(3,21),(9,21)],
                &[(15,21),(21,21),(21,15)], &[(7,12),(17,12)], &[(12,7),(12,17)]],
            Page::Diagnostics => &[&[(2,12),(7,12),(10,4),(14,20),(17,12),(22,12)]],
            Page::Network => &[&[(3,5),(12,5),(12,19),(21,19)], &[(3,19),(7,19),(7,12),(17,12),(17,5),(21,5)]],
            Page::Settings => &[&[(2,6),(7,6)], &[(11,6),(22,6)], &[(2,18),(13,18)], &[(17,18),(22,18)],
                &[(7,3),(11,3),(11,9),(7,9),(7,3)], &[(13,15),(17,15),(17,21),(13,21),(13,15)]],
            Page::Rewrite => &[&[(3,21),(5,15),(17,3),(21,7),(9,19),(3,21)], &[(14,6),(18,10)]],
            Page::Mitm => &[&[(12,2),(21,6),(21,12),(18,18),(12,22),(6,18),(3,12),(3,6),(12,2)], &[(8,11),(11,14),(16,9)]],
        };
        let path = Path::new(|builder| {
            for &line in lines {
                builder.move_to(point(line[0].0, line[0].1));
                for &(x,y) in &line[1..] { builder.line_to(point(x,y)); }
            }
        });
        let stroke = Stroke::default().with_width(1.8 * scale).with_color(ink);
        frame.stroke(&path, stroke.clone());
        if matches!(self.0, Page::Dns | Page::Advanced) {
            let radius = if self.0 == Page::Dns { 10.0 } else { 7.0 };
            frame.stroke(&Path::circle(point(12,12), radius * scale), stroke);
        }
        finish(frame)
    }
}

pub(super) struct Segment<'a> {
    pub slot: usize,
    pub share: f32,
    pub unknown: bool,
    pub label: &'a str,
    pub amount: u64,
}

pub(super) struct Readout {
    pub label: &'static str,
    pub value: String,
    pub note: String,
}

fn centered(frame: &mut Frame, ink: Color, y: f32, size: f32, text: &str, font: iced::Font) {
    let extent: f32 = text.chars().map(|ch| if ch.is_ascii() { 0.65 } else { 1.0 }).sum();
    let size = size.min(0.61 * frame.width() / extent.max(1.0));
    let c = frame.center();
    frame.fill_text(iced::widget::canvas::Text {
        content: text.to_string(), position: Point::new(c.x, c.y + y),
        font, color: ink, size: size.into(),
        horizontal_alignment: iced::alignment::Horizontal::Center,
        vertical_alignment: iced::alignment::Vertical::Center,
        shaping: iced::widget::text::Shaping::Advanced, ..Default::default()
    });
}

fn readout(frame: &mut Frame, theme: &Theme, idle: &Readout, hover: Option<&Segment<'_>>, page: Page) {
    let scale = frame.width() / 200.0;
    let ink = ui::palette(theme).ink;
    let draw = |frame: &mut Frame, label: &str, value: &str, note: &str| {
        let offset = (18.0 * scale).max(16.0);
        let label_ink = if hover.is_some() { ink } else { page.ink(theme) };
        centered(frame, label_ink, -offset, (11.0 * scale).max(12.0), label, ui::CJK);
        let (size, font) = if value.is_ascii() { (20.0, ui::DISPLAY) } else { (13.0, ui::CJK) };
        centered(frame, ink, 0.0, (size * scale).max(13.0), value, font);
        let note_font = if hover.is_some() { ui::DISPLAY } else { ui::CJK };
        centered(frame, ink, offset, (8.0 * scale).max(12.0), note, note_font);
    };
    if let Some(s) = hover {
        let value = if page == Page::Dns { s.amount.to_string() } else { super::bytes(s.amount) };
        draw(frame, s.label, &value, &format!("{:.1}%", s.share * 100.0));
    } else {
        draw(frame, idle.label, &idle.value, &idle.note);
    }
}

struct Ring<'a> {
    segments: Vec<Segment<'a>>,
    idle: Readout,
    queries: bool,
}

pub(super) fn dial<'a>(segments: Vec<Segment<'a>>, diameter: f32, idle: Readout, queries: bool) -> Element<'a, Message> {
    Canvas::new(Ring { segments, idle, queries }).width(diameter).height(diameter).into()
}

impl Program<Message> for Ring<'_> {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            cursor: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let p = ui::palette(theme);
        let scale = bounds.width.min(bounds.height) / 200.0;
        let c = frame.center();
        let at = |turn: f32, radius: f32| {
            let (sin, cos) = (turn * TAU).sin_cos();
            Point::new(c.x + radius * scale * sin, c.y - radius * scale * cos)
        };
        let stroke = |color: Color, width: f32| Stroke::default().with_color(color).with_width(width * scale);
        for radius in [64.0, 88.0] {
            frame.stroke(&Path::circle(c, radius * scale), stroke(p.quiet, 0.5));
        }
        if !self.queries {
            let ticks = Path::new(|b| {
                for i in 0..160 {
                    let turn = i as f32 / 160.0;
                    b.move_to(at(turn, 92.0));
                    b.line_to(at(turn, 96.0));
                }
            });
            frame.stroke(&ticks, stroke(Color { a: 0.48, ..p.ink }, 0.4));
        }
        // tiny-skia computes visible bounds from the path before stroking.
        // Individual horizontal/vertical lines have zero-area bounds and
        // can be culled. One path per graduation weight keeps all four axes.
        for major in [false, true] {
            let marks = Path::new(|b| {
                for i in 0..40 {
                    if major != (i % 10 == 0) || (!major && i % 4 != 0) { continue; }
                    let turn = i as f32 / 40.0;
                    b.move_to(at(turn, 88.0));
                    b.line_to(at(turn, if major { 96.0 } else { 92.0 }));
                }
            });
            frame.stroke(&marks, if major { stroke(p.ink, 1.5) } else { stroke(p.quiet, 0.7) });
        }
        let width = if self.queries { 6.0 } else { 15.0 };
        let mut selected = None;
        if self.segments.is_empty() {
            // A 3:5 dash at R=76 is shorter than the hub's 15-unit stroke.
            // Fill the actual dash area; do not rely on the backend stroker
            // keeping hundreds of disconnected subpaths shorter than a cap.
            let track = Path::new(|b| {
                let outer = 76.0 + width / 2.0;
                let inner = 76.0 - width / 2.0;
                for i in 0..60 {
                    let start = i as f32 / 60.0;
                    let end = start + 0.00625;
                    b.move_to(at(start, inner));
                    b.line_to(at(start, outer));
                    b.line_to(at(end, outer));
                    b.line_to(at(end, inner));
                    b.close();
                }
            });
            frame.fill(&track, p.rule);
        } else {
            frame.stroke(&Path::circle(c, 76.0 * scale), stroke(p.rule, width));
            let hover = cursor.position_in(bounds).and_then(|pt| {
                let (x,y) = (pt.x - c.x, c.y - pt.y);
                (68.0..=84.0).contains(&(x.hypot(y) / scale)).then(|| (x.atan2(y) / TAU).rem_euclid(1.0))
            });
            let mut start = 0.0;
            for segment in &self.segments {
                let end = start + segment.share;
                let gap = (1.1_f32 / 360.0).min(segment.share * 0.18);
                let hot = hover.is_some_and(|t| (start..end).contains(&t));
                let mut color = p.data[segment.slot];
                if hover.is_some() && !hot { color.a = 0.25; }
                let arc = |radius| Path::new(|b| {
                    let steps = (segment.share * 360.0).ceil().max(1.0) as usize;
                    b.move_to(at(start + gap, radius));
                    for step in 1..=steps {
                        b.line_to(at(start + gap + (segment.share - 2.0 * gap) * step as f32 / steps as f32, radius));
                    }
                });
                frame.stroke(&arc(76.0), stroke(color, width));
                if hot {
                    selected = Some(segment);
                    frame.stroke(&arc(67.0), stroke(p.ink, 1.6));
                }
                if segment.unknown {
                    let hatch = Path::new(|b| {
                        let mut pos = start + gap;
                        while pos + 0.005 < end - gap {
                            b.move_to(at(pos, 68.5));
                            b.line_to(at(pos + 0.005, 83.5));
                            pos += 0.009;
                        }
                    });
                    frame.stroke(&hatch, stroke(p.paper, 0.8));
                }
                start = end;
            }
        }
        readout(&mut frame, theme, &self.idle, selected, if self.queries { Page::Dns } else { Page::Advanced });
        finish(frame)
    }
}

// EFdial.drawDial: equal, numbered outer plates act as legend keys. Only the
// inner arcs encode share, so a small policy is not rounded up to a large one.
struct PolicyWheel<'a>(Vec<Segment<'a>>, Readout);

pub(super) fn policy_wheel<'a>(segments: Vec<Segment<'a>>, idle: Readout) -> Element<'a, Message> {
    Canvas::new(PolicyWheel(segments, idle)).width(260).height(260).into()
}

impl Program<Message> for PolicyWheel<'_> {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            cursor: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let p = ui::palette(theme);
        let c = frame.center();
        let at = |turn: f32, r: f32| {
            let (sin,cos) = (turn * TAU).sin_cos();
            Point::new(c.x + sin*r, c.y - cos*r)
        };
        let arc = |start: f32, span: f32, r: f32| Path::new(|b| {
            let steps = (span * 180.0).ceil().max(1.0) as usize;
            b.move_to(at(start, r));
            for i in 1..=steps { b.line_to(at(start + span * i as f32 / steps as f32, r)); }
        });
        let stroke = |width, color| Stroke::default().with_width(width).with_color(color);
        let sector = 1.0 / self.0.len() as f32;
        let cursor = cursor.position_in(bounds).map(|pt| {
            let (x, y) = (pt.x - c.x, c.y - pt.y);
            (x.hypot(y), (x.atan2(y) / TAU).rem_euclid(1.0))
        });
        let mut selected = None;
        let mut start = 0.0;
        for (i, slice) in self.0.iter().enumerate() {
            let mid = i as f32 * sector;
            let edge = mid - sector/2.0 + 0.004;
            let color = p.data[slice.slot];
            let hot = cursor.is_some_and(|(r, turn)| {
                ((80.0..92.0).contains(&r) && (start..start + slice.share).contains(&turn)) ||
                    (self.0.len() <= 20 && (96.0..126.0).contains(&r) && (turn-edge).rem_euclid(1.0) < sector-0.008)
            });
            if hot { selected = Some(slice); }
            if self.0.len() <= 20 {
                let plate = arc(edge, sector - 0.008, 111.0);
                frame.stroke(&plate, stroke(29.0, p.quiet));
                frame.stroke(&plate, stroke(27.0, if hot { p.signal } else { p.panel }));
                frame.stroke(&arc(edge, sector - 0.008, 99.0), stroke(3.0, color));
                let pt = at(mid, 111.0);
                frame.fill_text(iced::widget::canvas::Text {
                    content: format!("{:02}", i+1), position: Point::new(pt.x-7.0, pt.y-8.0),
                    font: ui::DISPLAY, color: if hot { ui::ON_SIGNAL } else { p.ink }, size: 12.0.into(), ..Default::default()
                });
            }
            let gap = 0.004_f32.min(slice.share*0.25);
            frame.stroke(&arc(start + gap/2.0, slice.share-gap, 86.0), stroke(4.0, color));
            start += slice.share;
        }
        readout(&mut frame, theme, &self.1, selected, Page::Routing);
        finish(frame)
    }
}

struct Meter {
    share: f32,
    slot: usize,
    rest: Option<usize>,
}

impl Program<Message> for Meter {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            _: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let p = ui::palette(theme);
        let background = self.rest.map_or(p.chip, |i| p.data[i]);
        frame.fill_rectangle(Point::ORIGIN, bounds.size(), background);
        frame.fill_rectangle(Point::ORIGIN, iced::Size::new(bounds.width * self.share, bounds.height), p.data[self.slot]);
        finish(frame)
    }
}

pub(super) fn meter(value: u64, max: u64, slot: usize, rest: Option<usize>) -> Element<'static, Message> {
    let share = if max == 0 { 0.0 } else { value as f32 / max as f32 };
    Canvas::new(Meter { share, slot, rest }).width(Length::Fill).height(if rest.is_some() { 12 } else { 6 }).into()
}

#[derive(Clone, Copy)]
pub(super) enum Bucket {
    Sample(cn_client::TrafficAmount),
    Missing,
    Future,
}

pub(super) struct Bar {
    pub bucket: Bucket,
    pub peak: u64,
    pub current: bool,
}

impl Program<Message> for Bar {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            cursor: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let p = ui::palette(theme);
        if let Bucket::Sample(amount) = self.bucket {
            let total = amount.uploaded.saturating_add(amount.downloaded);
            let size = |height: f32| iced::Size::new(bounds.width, height);
            let base = bounds.height - 2.0;
            frame.fill_rectangle(Point::ORIGIN, bounds.size(), p.chip);
            if total == 0 {
                frame.fill_rectangle(Point::new(0.0, base - 3.0), size(3.0), p.quiet);
            } else {
                let height = ((base - 2.0) * total as f32 / self.peak as f32).max(2.0);
                let up = if amount.uploaded == 0 { 0.0 } else if amount.downloaded == 0 { height }
                    else { (height * (amount.uploaded as f32 / total as f32)).clamp(1.0, height - 1.0) };
                let top = base - height;
                if up > 0.0 { frame.fill_rectangle(Point::new(0.0, top), size(up), p.data[3]); }
                if up < height { frame.fill_rectangle(Point::new(0.0, top + up), size(height - up), p.data[0]); }
            }
            if self.current || cursor.is_over(bounds) {
                frame.fill_rectangle(Point::ORIGIN, size(2.0), p.ink);
            }
        } else if matches!(self.bucket, Bucket::Future) {
            frame.fill_rectangle(Point::new(0.0, bounds.height - 1.0), iced::Size::new(bounds.width, 1.0), p.quiet);
        } else {
            let edge = Path::new(|b| {
                for x in [0.5, bounds.width - 0.5] {
                    for y in (0..bounds.height as usize).step_by(6) {
                        b.move_to(Point::new(x, y as f32));
                        b.line_to(Point::new(x, y as f32 + 3.0));
                    }
                }
                for y in [0.5, bounds.height - 0.5] {
                    for x in (0..bounds.width as usize).step_by(6) {
                        b.move_to(Point::new(x as f32, y));
                        b.line_to(Point::new(x as f32 + 3.0, y));
                    }
                }
            });
            frame.stroke(&edge, Stroke::default().with_color(p.quiet).with_width(1.0));
        }
        finish(frame)
    }
}

pub(super) fn rtt_ticks() -> Element<'static, Message> {
    Canvas::new(Ticks).width(148).height(148).into()
}

struct Ticks;
impl Program<Message> for Ticks {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            _: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let c = frame.center();
        let path = Path::new(|b| {
            for i in 0..90 {
                let (y,x) = (TAU * i as f32 / 90.0).sin_cos();
                b.move_to(Point::new(c.x + 66.0*x, c.y + 66.0*y));
                b.line_to(Point::new(c.x + 73.0*x, c.y + 73.0*y));
            }
        });
        frame.stroke(&path, Stroke::default().with_width(1.0).with_color(ui::palette(theme).quiet));
        finish(frame)
    }
}

pub(super) struct Hatch;

impl Program<Message> for Hatch {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            _: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let ink = ui::palette(theme).ink;
        let stripes = Path::new(|b| {
            for x in (14..bounds.width as usize).step_by(9) {
                b.move_to(Point::new(x as f32, bounds.height));
                b.line_to(Point::new(x as f32 + bounds.height, 0.0));
            }
        });
        frame.stroke(&stripes, Stroke::default().with_width(1.3).with_color(Color { a: 0.22, ..ink }));
        frame.fill_rectangle(Point::ORIGIN, iced::Size::new(14.0, bounds.height), ink);
        finish(frame)
    }
}

pub(super) fn hatch<'a>() -> Element<'a, Message> {
    Canvas::new(Hatch).width(Length::Fill).height(14).into()
}
