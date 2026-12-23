//! Native equivalents of sidebarHTML's 24-unit line icons and EFdial.drawRing's
//! 200-unit exit instrument. The graduations are a scale, never sample marks.
use super::{ui, Message, Page};
use iced::{mouse, Color, Element, Length, Point, Rectangle, Renderer, Theme};
use iced::widget::canvas::{Canvas, Frame, Geometry, Path, Program, Stroke};
use std::f32::consts::TAU;

struct Icon(Page, bool);

pub(super) fn icon(page: Page, selected: bool, size: u16) -> Element<'static, Message> {
    Canvas::new(Icon(page, selected)).width(size).height(size).into()
}

impl Program<Message> for Icon {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            _: mouse::Cursor) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let scale = bounds.width / 24.0;
        let ink = if self.1 { ui::ON_SIGNAL } else { ui::palette(theme).ink };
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
            Page::Diagnostics => &[&[(2,12),(7,12),(10,4),(14,20),(17,12),(22,12)]],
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
        let stroke = Stroke::default().with_width(1.7 * scale).with_color(ink);
        frame.stroke(&path, stroke.clone());
        if matches!(self.0, Page::Dns | Page::Advanced) {
            let radius = if self.0 == Page::Dns { 10.0 } else { 7.0 };
            frame.stroke(&Path::circle(point(12,12), radius * scale), stroke);
        }
        vec![frame.into_geometry()]
    }
}

pub(super) struct Segment {
    pub slot: usize,
    pub share: f32,
    pub unknown: bool,
}

struct Ring(Vec<Segment>);

pub(super) fn dial(segments: Vec<Segment>, diameter: f32) -> Element<'static, Message> {
    Canvas::new(Ring(segments)).width(diameter).height(diameter).into()
}

impl Program<Message> for Ring {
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
        let ticks = Path::new(|b| {
            for i in 0..160 {
                let turn = i as f32 / 160.0;
                b.move_to(at(turn, 92.0));
                b.line_to(at(turn, 96.0));
            }
        });
        frame.stroke(&ticks, stroke(Color { a: 0.48, ..p.ink }, 0.4));
        for i in 0..40 {
            let major = i % 10 == 0;
            if !major && i % 4 != 0 { continue; }
            let turn = i as f32 / 40.0;
            let tick = Path::line(at(turn, 88.0), at(turn, if major { 96.0 } else { 92.0 }));
            frame.stroke(&tick, if major { stroke(p.ink, 1.5) } else { stroke(p.quiet, 0.7) });
        }
        if self.0.is_empty() {
            // The empty track in preview.css is dashed, not an allocation.
            let track = Path::new(|b| {
                for i in 0..60 {
                    let start = i as f32 / 60.0;
                    b.move_to(at(start, 76.0));
                    b.line_to(at(start + 0.00625, 76.0));
                }
            });
            frame.stroke(&track, stroke(p.rule, 15.0));
        } else {
            frame.stroke(&Path::circle(c, 76.0 * scale), stroke(p.rule, 15.0));
            let hover = cursor.position_in(bounds).and_then(|pt| {
                let (x,y) = (pt.x - c.x, c.y - pt.y);
                (68.0..=84.0).contains(&(x.hypot(y) / scale)).then(|| (x.atan2(y) / TAU).rem_euclid(1.0))
            });
            let mut start = 0.0;
            for segment in &self.0 {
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
                frame.stroke(&arc(76.0), stroke(color, 15.0));
                if hot { frame.stroke(&arc(67.0), stroke(p.ink, 1.6)); }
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
        vec![frame.into_geometry()]
    }
}

// EFdial.drawDial: equal, numbered outer plates act as legend keys. Only the
// inner arcs encode share, so a small policy is not rounded up to a large one.
struct PolicyWheel(Vec<Segment>);

pub(super) fn policy_wheel(segments: Vec<Segment>) -> Element<'static, Message> {
    Canvas::new(PolicyWheel(segments)).width(260).height(260).into()
}

impl Program<Message> for PolicyWheel {
    type State = ();
    fn draw(&self, _: &(), renderer: &Renderer, theme: &Theme, bounds: Rectangle,
            _: mouse::Cursor) -> Vec<Geometry> {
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
        let mut start = 0.0;
        for (i, slice) in self.0.iter().enumerate() {
            let mid = i as f32 * sector;
            let edge = mid - sector/2.0 + 0.004;
            let color = p.data[slice.slot];
            if self.0.len() <= 20 {
                let plate = arc(edge, sector - 0.008, 111.0);
                frame.stroke(&plate, stroke(29.0, p.quiet));
                frame.stroke(&plate, stroke(27.0, p.panel));
                frame.stroke(&arc(edge, sector - 0.008, 99.0), stroke(3.0, color));
                let pt = at(mid, 111.0);
                frame.fill_text(iced::widget::canvas::Text {
                    content: format!("{:02}", i+1), position: Point::new(pt.x-7.0, pt.y-8.0),
                    font: ui::DISPLAY, color: p.ink, size: 12.0.into(), ..Default::default()
                });
            }
            let gap = 0.004_f32.min(slice.share*0.25);
            frame.stroke(&arc(start + gap/2.0, slice.share-gap, 86.0), stroke(4.0, color));
            start += slice.share;
        }
        vec![frame.into_geometry()]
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
        vec![frame.into_geometry()]
    }
}

pub(super) fn hatch() -> Element<'static, Message> {
    Canvas::new(Hatch).width(Length::Fill).height(14).into()
}
