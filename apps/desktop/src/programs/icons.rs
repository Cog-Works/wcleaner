//! Only mounted Programs rows, grid cards and the focused inspector request
//! icons. A dedicated worker must never starve inventory or approval tasks.
use super::monogram;
use std::{cell::RefCell, collections::HashSet, rc::Rc, sync::Arc};
use zgx::{
    background::BackgroundPool,
    compose::{View, component, div, image, switch},
    image::ImageData,
    image_cache::{ImageCache, ImageRequest},
    style::Styled,
};

const BYTE_BUDGET: usize = 2 * 1024 * 1024;
const MAX_MISSES: usize = 256;

#[derive(Clone)]
pub(crate) struct ProgramIcons {
    pool: BackgroundPool,
    cache: ImageCache,
    misses: Rc<RefCell<HashSet<String>>>,
}

impl ProgramIcons {
    pub(crate) fn new() -> Option<Self> {
        Some(Self {
            pool: BackgroundPool::new(1, 256).ok()?,
            cache: ImageCache::new(BYTE_BUDGET),
            misses: Rc::default(),
        })
    }

    // ZGX deduplicates in-flight requests and LRU-bounds pixels and keys.
    // Also remember inaccessible files, but only until inventory refresh.
    fn request(
        &self,
        key: String,
        resolve: impl FnOnce() -> Option<ImageData> + Send + 'static,
    ) -> ImageRequest {
        let pool = self.pool.clone();
        let misses = self.misses.clone();
        self.cache.load(key.clone(), move || async move {
            if misses.borrow().contains(&key) {
                return Err("no program icon".into());
            }
            let work = pool.spawn(resolve).map_err(|_| "icon worker busy")?;
            if let Some(data) = work.await.map_err(|_| "icon worker unavailable")? {
                return Ok(Arc::new(data));
            }
            let mut misses = misses.borrow_mut();
            if misses.len() >= MAX_MISSES {
                misses.clear();
            }
            misses.insert(key);
            Err("no program icon".into())
        })
    }

    #[cfg(windows)]
    pub(super) fn tile(
        &self,
        revision: u64,
        raw: Option<&str>,
        entry: &wcleaner_core::InstallEntry,
        large: bool,
    ) -> View {
        let fallback = wcleaner_windows::has_program_icon_fallback(entry);
        // A fallback is scoped to the exact inventory row and revision, not to
        // a display name or virtual list index. Explicit-only icons dedupe.
        let key = if fallback {
            format!("{revision}:row:{}:{raw:?}", entry.stable_id)
        } else {
            format!("{revision}:resource:{raw:?}")
        };
        let raw = raw.map(str::to_owned);
        let entry = entry.clone();
        self.render(key, entry.display_name.clone(), large, move || {
            let bytes = wcleaner_windows::program_icon_for_entry(&entry, raw.as_deref())?;
            let size = wcleaner_windows::PROGRAM_ICON_SIZE;
            ImageData::new_premultiplied(size, size, bytes).ok()
        })
    }

    fn render(
        &self,
        key: String,
        name: String,
        large: bool,
        resolve: impl FnOnce() -> Option<ImageData> + Send + 'static,
    ) -> View {
        let icons = self.clone();
        let tile = if large { 46. } else { 38. };
        let size = if large { 40. } else { 32. };
        // Reserve exactly the monogram geometry throughout loading. The
        // containing button/row already owns all semantics and interactions.
        div()
            .size(tile, tile)
            .shrink_0()
            .pointer_events(false)
            .accessible_hidden()
            .items_center()
            .justify_center()
            .child(component(move |cx| {
                let loaded = cx.state(None);
                let pixels = loaded.clone();
                let request = icons.request(key, resolve);
                // Component tasks drop their request on unmount. No completion
                // can update a different app in a reused list position.
                cx.tasks().spawn(async move {
                    if let Ok(data) = request.await {
                        pixels.set(Some(data));
                    }
                });
                switch(
                    move || loaded.get(),
                    move |data, _| match data {
                        Some(data) => image("", data)
                            .size(size, size)
                            .pointer_events(false)
                            .accessible_hidden(),
                        None => monogram(&name, large),
                    },
                )
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
        time::{Duration, Instant},
    };
    use zgx::{
        compose::{TaskRunner, prelude::*},
        scene::NodeKind,
        task::LocalExecutor,
        widgets::Ui,
    };

    fn pixels(red: u8) -> Option<ImageData> {
        ImageData::new(1, 1, [red, 0, 0, 255].to_vec()).ok()
    }

    fn finish(mut request: ImageRequest) -> Option<Arc<ImageData>> {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            let mut cx = Context::from_waker(Waker::noop());
            if let Poll::Ready(result) = Pin::new(&mut request).poll(&mut cx) {
                return result.ok();
            }
            assert!(Instant::now() < until, "icon worker did not settle");
            std::thread::yield_now();
        }
    }

    #[test]
    fn off_thread_deduplication_negative_caching_and_refresh() {
        let icons = ProgramIcons::new().unwrap();
        let ui = std::thread::current().id();
        let count = Arc::new(AtomicUsize::new(0));
        let calls = count.clone();
        let resolve = move || {
            assert_ne!(std::thread::current().id(), ui);
            calls.fetch_add(1, Ordering::Relaxed);
            pixels(44)
        };
        let row = icons.request("1:a.exe,1".into(), resolve.clone());
        let inspector = icons.request("1:a.exe,1".into(), resolve.clone());
        assert!(Arc::ptr_eq(
            &finish(row).unwrap(),
            &finish(inspector).unwrap()
        ));
        assert_eq!(count.load(Ordering::Relaxed), 1);
        assert_eq!(icons.cache.bytes(), 4);
        assert!(finish(icons.request("1:a.exe,2".into(), || None)).is_none());
        assert!(finish(icons.request("1:a.exe,2".into(), resolve.clone())).is_none());
        assert!(finish(icons.request("2:a.exe,2".into(), resolve)).is_some());
        assert_eq!(count.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn old_row_cannot_repaint_a_recycled_slot_and_dimensions_never_jump() {
        let icons = ProgramIcons::new().unwrap();
        let mut ui = Ui::new(120., 80.);
        let executor = Rc::new(RefCell::new(LocalExecutor::new()));
        let host = |key: &str, resolve: fn() -> Option<ImageData>| {
            provide(
                TaskRunner::from_executor(executor.clone()),
                column()
                    .items_start()
                    .child(
                        icons
                            .render(key.into(), "Same name".into(), false, resolve)
                            .id("tile"),
                    )
                    .child(text("below").id("below")),
            )
        };
        let first = ui.mount(host("1:first", || pixels(1)));
        executor.borrow_mut().tick();
        first.unmount();
        let second = ui.mount(host("1:second", || pixels(2)));
        ui.prepare_frame();
        let geometry = |ui: &Ui| {
            let scene = ui.scene.borrow();
            (
                scene.bounds(second.find("tile").unwrap()),
                scene.bounds(second.find("below").unwrap()).y,
            )
        };
        let before = geometry(&ui);
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            executor.borrow_mut().tick();
            ui.prepare_frame();
            let image = ui
                .scene
                .borrow()
                .paint_items()
                .find_map(|item| match item.kind {
                    NodeKind::Image(data) => {
                        Some((data.pixels()[0], item.bounds.width, item.bounds.height))
                    }
                    _ => None,
                });
            if let Some(image) = image {
                assert_eq!(image, (2, 32., 32.));
                break;
            }
            assert!(Instant::now() < until, "program icon did not paint");
            std::thread::yield_now();
        }
        assert_eq!(before, geometry(&ui));
        assert_eq!((before.0.width, before.0.height, before.1), (38., 38., 38.));
    }
}
