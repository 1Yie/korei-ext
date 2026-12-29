//! Window-addressed input has no dependency on the foreground application.
//! Look up only the bound WindowServer ID, including during observation.
use anyhow::{ensure, Context, Result};
use core_foundation::{
    boolean::CFBoolean, dictionary::CFDictionary, number::CFNumber, string::CFString,
};
use core_graphics::{geometry::CGRect, window::*};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Target {
    pid: u32,
    id: u32,
}

struct Surface {
    owner: Target,
    visible: bool,
}

impl Target {
    pub(crate) fn begin(pid: u32, window: u64) -> Result<Self> {
        let id = u32::try_from(window).context("Invalid background window ID")?;
        ensure!(pid > 0 && id > 0, "Missing background input target");
        let target = Self { pid, id };
        target.check()?;
        Ok(target)
    }

    fn read(self) -> Result<Option<Surface>> {
        let ids = create_window_list(kCGWindowListOptionIncludingWindow, self.id)
            .context("Cannot inspect the background window")?;
        if ids.is_empty() {
            // Distinguish a closed sheet from an offscreen or inaccessible one.
            ensure!(
                copy_window_info(kCGWindowListOptionIncludingWindow, self.id)
                    .is_some_and(|list| list.is_empty()),
                "Cannot confirm background window closure"
            );
            return Ok(None);
        }
        let rows = create_description_from_array(ids).context("Missing window metadata")?;
        ensure!(rows.len() == 1, "Cannot identify the background window");
        let row = rows.get(0).context("Missing background window")?;
        let number = |key: &str| row.find(CFString::new(key))?.downcast::<CFNumber>();
        let integer = |key| number(key)?.to_i64();
        let owner = Self {
            pid: u32::try_from(integer("kCGWindowOwnerPID").context("Missing window owner")?)?,
            id: u32::try_from(integer("kCGWindowNumber").context("Missing window ID")?)?,
        };
        let frame = row
            .find(CFString::new("kCGWindowBounds"))
            .and_then(|v| v.downcast::<CFDictionary>())
            .and_then(|v| CGRect::from_dict_representation(&v))
            .context("Missing window bounds")?;
        let visible = row
            .find(CFString::new("kCGWindowIsOnscreen"))
            .and_then(|v| v.downcast::<CFBoolean>())
            .is_some_and(bool::from)
            && integer("kCGWindowLayer") == Some(0)
            && frame.size.width >= 50.
            && frame.size.height >= 50.
            && number("kCGWindowAlpha")
                .and_then(|v| v.to_f64())
                .is_some_and(|a| a > 0.);
        Ok(Some(Surface { owner, visible }))
    }

    pub(crate) fn check(self) -> Result<()> {
        self.verify(self.read()?, false)
    }

    pub(crate) fn check_after(self) -> Result<()> {
        // A dispatched click may have dismissed a sheet. The observation
        // code separately verifies its original parent before following it.
        self.verify(self.read()?, true)
    }

    fn verify(self, current: Option<Surface>, allow_closed: bool) -> Result<()> {
        match current {
            Some(window) => {
                ensure!(window.owner == self, "Background window identity changed");
                ensure!(window.visible, "Background target is no longer visible");
            }
            None => ensure!(allow_closed, "Background target has closed"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BROWSER: Target = Target { pid: 2, id: 89 };

    #[test]
    fn session_82_foreground_changes_and_reordering_keep_the_same_target() {
        let chat = Target { pid: 1, id: 11 };
        let editor = Target { pid: 3, id: 42 };
        // WindowServer returns just the requested window, wherever it ranks.
        for windows in [
            [chat, editor, BROWSER],
            [editor, chat, BROWSER],
            [editor, BROWSER, chat],
        ] {
            let lookup = || {
                windows
                    .iter()
                    .find(|w| w.id == BROWSER.id)
                    .map(|&owner| Surface {
                        owner,
                        visible: true,
                    })
            };
            BROWSER.verify(lookup(), false).unwrap();
            BROWSER.verify(lookup(), true).unwrap();
        }
    }

    #[test]
    fn hidden_replaced_or_missing_windows_cannot_receive_input() {
        let reused = Target { pid: 3, ..BROWSER };
        let sibling = Target { id: 90, ..BROWSER };
        for allow_closed in [false, true] {
            for (owner, visible) in [(BROWSER, false), (reused, true), (sibling, true)] {
                assert!(BROWSER
                    .verify(Some(Surface { owner, visible }), allow_closed)
                    .is_err());
            }
        }
        assert!(BROWSER.verify(None, false).is_err());
        assert!(BROWSER.verify(None, true).is_ok());
    }

    #[test]
    #[ignore = "requires the isolated background HuskTileFixture"]
    fn live_background_target() -> Result<()> {
        use computer_use::{AppInfo, Delivery, InputTarget};
        ensure!(std::env::var("HUSK_TEST_PANEL_APP")? == "HuskTileFixture");
        let pid = std::env::var("HUSK_TEST_PID")?.parse()?;
        let window = std::env::var("HUSK_TEST_PARENT_ID")?.parse()?;
        let target = Target::begin(pid, window)?;
        ensure!(Target::begin(std::process::id(), window).is_err());
        let app = AppInfo::new("HuskTileFixture").with_pid(pid);
        let win = crate::appkit::sheet::stack(pid)
            .into_iter()
            .find(|w| w.id == Some(window))
            .context("Missing test window")?;
        let check = |delivery, stopped| {
            crate::appkit::pointer::check_target(
                InputTarget {
                    app: &app,
                    window: Some(&win),
                    delivery,
                },
                stopped,
            )
        };
        check(Delivery::Background, false)?;
        ensure!(check(Delivery::Background, true).is_err());
        ensure!(check(Delivery::Global, false).is_err());
        target.check()?;
        target.check_after()
    }
}
