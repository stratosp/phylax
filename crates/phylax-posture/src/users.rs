//! The home directories of the people who use this computer. The logic lives in
//! [`phylax_core::users`]; this wraps it for checks that hold a [`Context`].

use std::io;

pub(crate) use phylax_core::users::Home;

use crate::Context;

/// Root's home, then the home of every ordinary user.
///
/// # Errors
/// If `<etc>/passwd` cannot be read.
pub(crate) fn homes(ctx: &Context) -> Result<(Home, Vec<Home>), io::Error> {
    phylax_core::users::homes(&ctx.roots)
}
