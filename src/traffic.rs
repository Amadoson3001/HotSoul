use crate::{Dashboard, speed};
use slint::{ComponentHandle, Image, Rgba8Pixel, SharedPixelBuffer};
use std::{
    cell::RefCell,
    rc::Rc,
    time::{Duration, Instant},
};
use tiny_skia::{
    Color, FillRule, GradientStop, LinearGradient, Paint, PathBuilder, PixmapMut, SpreadMode,
    Stroke, Transform,
};

#[derive(Clone, Copy)]
struct Sample {
    rates: [f32; 2],
    time: Instant,
}

// Keep one extra sample for the scroll transition.
pub(super) struct TrafficGraph {
    raw: std::collections::VecDeque<Sample>,
    light: bool,
    samples: Rc<RefCell<[Option<Sample>; 62]>>,
    pub smoothed_max: f32,
    pub was_flat: bool,
    buffers: [SharedPixelBuffer<Rgba8Pixel>; 2],
    next: usize,
}
impl TrafficGraph {
    pub fn new(ui: &Dashboard) -> Self {
        let samples = Rc::new(RefCell::new([None::<Sample>; 62]));
        let history = samples.clone();
        ui.on_inspect(move |i| {
            let Some(sample) = history.borrow()[i.clamp(0, 60) as usize + 1] else {
                return "No sample".into();
            };
            format!(
                "{}s ago     ↓ {}     ↑ {}",
                sample.time.elapsed().as_secs(),
                speed(sample.rates[0]),
                speed(sample.rates[1])
            )
            .into()
        });
        Self {
            samples,
            raw: Default::default(),
            light: false,
            smoothed_max: 0.05,
            was_flat: false,
            buffers: std::array::from_fn(|_| SharedPixelBuffer::new(1, 1)),
            next: 0,
        }
    }
    pub fn push(&mut self, down: f32, up: f32) {
        if self.raw.len() >= 930 {
            self.raw.pop_front();
        }
        self.raw.push_back(Sample {
            rates: [down.max(0.), up.max(0.)],
            time: Instant::now(),
        });
    }
    pub fn demo_times(&mut self) {
        let now = Instant::now();
        for (i, s) in self.raw.iter_mut().rev().enumerate() {
            s.time = now - Duration::from_secs(i as u64);
        }
    }
    pub fn clear(&mut self) {
        self.raw.clear();
        self.samples.borrow_mut().fill(None);
        self.smoothed_max = 0.05;
    }
    pub fn render(&mut self, ui: &Dashboard, force: bool) -> Option<Image> {
        let span = ui.get_range_minutes().clamp(1, 15) as usize;
        let mut points = [None; 62];
        for (slot, group) in points
            .iter_mut()
            .rev()
            .zip(self.raw.make_contiguous().rchunks(span))
        {
            let mut rates = [0.; 2];
            for sample in group {
                for (v, r) in rates.iter_mut().zip(sample.rates) {
                    *v += r / group.len() as f32;
                }
            }
            *slot = Some(Sample {
                rates,
                time: group.last().unwrap().time,
            });
        }
        *self.samples.borrow_mut() = points;
        let samples = self.samples.borrow();
        let light = ui.get_light();
        let force = force || light != self.light;
        self.light = light;
        ui.set_sample_tick(ui.get_sample_tick().wrapping_add(1));
        let peak = samples
            .iter()
            .flatten()
            .flat_map(|s| s.rates)
            .fold(0f32, f32::max);
        let flat = peak <= 0.0001;
        // The first paint can precede the backend scale-factor event.
        let scale = ui.window().scale_factor().clamp(1., 4.);
        let w = (323.3 * scale).round() as u32;
        let h = (ui.get_plot_height() * scale).round().max(1.) as u32;
        let buf = &mut self.buffers[self.next];
        let resize = buf.width() != w || buf.height() != h;
        if flat && self.was_flat && !force && !resize {
            return None;
        }
        if resize {
            *buf = SharedPixelBuffer::new(w, h);
        }
        self.next ^= 1;
        self.was_flat = flat;
        let target = peak.max(0.05);
        self.smoothed_max = if flat {
            0.05
        } else {
            target.max(self.smoothed_max * 0.85 + target * 0.15)
        };
        let mut pix = PixmapMut::from_bytes(buf.make_mut_bytes(), w, h)?;
        pix.fill(if light {
            Color::WHITE
        } else {
            Color::from_rgba8(23, 28, 35, 255)
        });
        let (w, h) = (w as f32, h as f32);
        let mut paint = Paint::default();
        if light {
            paint.set_color_rgba8(221, 228, 236, 255);
        } else {
            paint.set_color_rgba8(37, 44, 53, 255);
        }
        for i in 1..4 {
            pix.fill_rect(
                tiny_skia::Rect::from_xywh(0., (h * i as f32 / 4.).floor(), w, 1.)?,
                &paint,
                Transform::identity(),
                None,
            );
        }
        let bottom = h - 4. * scale;
        for (channel, rgb, weight) in [(0, [101, 173, 255], 1.85), (1, [180, 192, 210], 1.45)] {
            let rgb = if light {
                [[21, 99, 166], [88, 111, 135]][channel]
            } else {
                rgb
            };
            let mut path = PathBuilder::new();
            let step = w / 61.;
            let points = samples.map(|sample| {
                let value = sample.map_or(0., |s| s.rates[channel]);
                bottom - value / self.smoothed_max * (bottom - 5. * scale)
            });
            path.move_to(0., points[0]);
            let mut slope = 0.;
            for i in 1..points.len() {
                let x = step * i as f32;
                let y = points[i];
                let next = tangent(points[i - 1], y, points[(i + 1).min(61)]);
                path.cubic_to(
                    x - 2. * step / 3.,
                    points[i - 1] + slope / 3.,
                    x - step / 3.,
                    y - next / 3.,
                    x,
                    y,
                );
                slope = next;
            }
            if channel == 0 && !flat {
                let mut area = path.clone();
                area.line_to(w, bottom);
                area.line_to(0., bottom);
                area.close();
                let (r, g, b) = if light {
                    (21, 99, 166)
                } else {
                    (101, 173, 255)
                };
                paint.shader = LinearGradient::new(
                    tiny_skia::Point::from_xy(0., 0.),
                    tiny_skia::Point::from_xy(0., bottom),
                    vec![
                        GradientStop::new(0., Color::from_rgba8(r, g, b, 62)),
                        GradientStop::new(1., Color::from_rgba8(r, g, b, 3)),
                    ],
                    SpreadMode::Pad,
                    Transform::identity(),
                )?;
                pix.fill_path(
                    &area.finish()?,
                    &paint,
                    FillRule::Winding,
                    Transform::identity(),
                    None,
                );
            }
            if channel == 1 && samples.iter().flatten().all(|s| s.rates[1] == 0.) {
                continue;
            }
            paint.set_color_rgba8(rgb[0], rgb[1], rgb[2], 255);
            pix.stroke_path(
                &path.finish()?,
                &paint,
                &Stroke {
                    width: weight * scale,
                    ..Default::default()
                },
                Transform::identity(),
                None,
            );
        }
        Some(Image::from_rgba8(buf.clone()))
    }
}

// Monotone cubic interpolation preserves peaks and never invents negative rates.
fn tangent(a: f32, b: f32, c: f32) -> f32 {
    let (left, right) = (b - a, c - b);
    if left * right <= 0. {
        0.
    } else {
        2. * left * right / (left + right)
    }
}

#[test]
fn traffic_tangent_preserves_extrema() {
    assert_eq!(tangent(0., 3., 0.), 0.);
    assert_eq!(tangent(3., 0., 2.), 0.);
    assert_eq!(tangent(0., 0., 1.), 0.);
    assert_eq!(tangent(1., 2., 3.), 1.);
}
